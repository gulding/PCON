use crate::config::RelayAgentConfig;
use crate::server::{AppState, handle_relay_envelope};
use anyhow::{Context, Result, bail};
use futures_util::{SinkExt, StreamExt};
use pcon_protocol::{HEADER_RELAY_TOKEN, RelayEnvelope};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tracing::{debug, info, warn};

const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(45);
const PONG_TIMEOUT: Duration = Duration::from_secs(10);
const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(15);

pub fn build_agent_ws_url(base_url: &str, room_id: &str) -> Result<String> {
    let trimmed = base_url.trim().trim_end_matches('/');
    let ws_base = if let Some(rest) = trimmed.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if trimmed.starts_with("wss://") || trimmed.starts_with("ws://") {
        trimmed.to_string()
    } else {
        bail!("relay URL must start with https:// (or wss://): {trimmed}");
    };
    Ok(format!("{ws_base}/v1/room/{room_id}/agent"))
}

/// Maintains an outbound, auto-reconnecting TLS WebSocket to the blind Cloudflare Workers relay.
/// Zero inbound router ports are ever opened.
pub async fn run_relay_loop(
    state: Arc<AppState>,
    relay_cfg: RelayAgentConfig,
    mut stop_rx: watch::Receiver<bool>,
) {
    let ws_url = match build_agent_ws_url(&relay_cfg.url, &relay_cfg.room_id) {
        Ok(u) => u,
        Err(err) => {
            warn!(%err, "invalid cloud relay URL; relay client disabled");
            return;
        }
    };

    info!(
        relay_url = %relay_cfg.url,
        room_id = %relay_cfg.room_id,
        "starting outbound zero-trust cloud relay client"
    );

    let mut backoff = INITIAL_BACKOFF;

    loop {
        if *stop_rx.borrow() {
            break;
        }

        let started_at = Instant::now();
        match connect_and_serve(
            Arc::clone(&state),
            &ws_url,
            &relay_cfg.room_id,
            &relay_cfg.agent_token,
            &mut stop_rx,
        )
        .await
        {
            Ok(()) => {
                info!("cloud relay client stopped gracefully");
                break;
            }
            Err(err) => {
                if *stop_rx.borrow() {
                    break;
                }
                if started_at.elapsed() > Duration::from_secs(10) {
                    backoff = INITIAL_BACKOFF;
                }
                warn!(
                    %err,
                    retry_secs = backoff.as_secs(),
                    "cloud relay disconnected; reconnecting"
                );
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
        }

        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

async fn connect_and_serve(
    state: Arc<AppState>,
    ws_url: &str,
    room_id: &str,
    agent_token: &str,
    stop_rx: &mut watch::Receiver<bool>,
) -> Result<()> {
    let mut request = ws_url
        .into_client_request()
        .context("failed to build WebSocket upgrade request")?;
    request.headers_mut().insert(
        HEADER_RELAY_TOKEN,
        HeaderValue::from_str(agent_token).context("invalid agent token header value")?,
    );

    let (ws_stream, _resp) = connect_async(request)
        .await
        .context("failed to connect outbound WebSocket to cloud relay")?;

    info!(%room_id, "connected to cloud relay");

    let (mut ws_tx, mut ws_rx) = ws_stream.split();
    let (out_tx, mut out_rx) = mpsc::channel::<Message>(64);

    let mut ping_ticker = tokio::time::interval(KEEPALIVE_INTERVAL);
    ping_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // First tick fires immediately; consume it so we ping after KEEPALIVE_INTERVAL.
    ping_ticker.tick().await;

    // Armed ONLY while waiting for a pong so the process sleeps completely between 45s pings.
    let mut pong_deadline: Option<tokio::time::Instant> = None;

    loop {
        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    let _ = ws_tx.send(Message::Close(None)).await;
                    return Ok(());
                }
            }

            Some(msg) = out_rx.recv() => {
                ws_tx.send(msg).await.context("failed sending relay frame")?;
            }

            _ = ping_ticker.tick() => {
                // Uses text "ping" so Cloudflare's WebSocket Auto-Response answers "pong"
                // at the edge without waking or billing the Durable Object!
                ws_tx.send(Message::Text("ping".into())).await.context("failed sending relay keepalive ping")?;
                pong_deadline = Some(tokio::time::Instant::now() + PONG_TIMEOUT);
                debug!("sent relay keepalive ping");
            }

            _ = async {
                if let Some(deadline) = pong_deadline {
                    tokio::time::sleep_until(deadline).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                let _ = ws_tx.send(Message::Close(None)).await;
                bail!("keepalive pong timed out after {}s", PONG_TIMEOUT.as_secs());
            }

            incoming = ws_rx.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        let s = text.as_str();
                        if s == "pong" {
                            pong_deadline = None;
                            debug!("received relay keepalive pong");
                            continue;
                        }
                        if s == "ping" {
                            let _ = out_tx.try_send(Message::Text("pong".into()));
                            continue;
                        }
                        match serde_json::from_str::<RelayEnvelope>(s) {
                            Ok(envelope) => {
                                let state_clone = Arc::clone(&state);
                                let room_owned = room_id.to_string();
                                let reply_tx = out_tx.clone();
                                tokio::spawn(async move {
                                    if let Some(resp_env) = handle_relay_envelope(&state_clone, &room_owned, envelope).await
                                        && let Ok(json) = serde_json::to_string(&resp_env)
                                    {
                                        let _ = reply_tx.send(Message::Text(json.into())).await;
                                    }
                                });
                            }
                            Err(err) => {
                                warn!(%err, "ignored malformed envelope from cloud relay");
                            }
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        let _ = out_tx.try_send(Message::Pong(payload));
                    }
                    Some(Ok(Message::Pong(_))) => {
                        pong_deadline = None;
                    }
                    Some(Ok(Message::Close(frame))) => {
                        bail!("cloud relay closed WebSocket: {frame:?}");
                    }
                    Some(Ok(_)) => {}
                    Some(Err(err)) => {
                        return Err(err).context("cloud relay WebSocket read error");
                    }
                    None => {
                        bail!("cloud relay WebSocket stream ended");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_wss_url_from_https_base() {
        assert_eq!(
            build_agent_ws_url("https://pcon-relay.example.workers.dev/", "abcdef0123456789")
                .unwrap(),
            "wss://pcon-relay.example.workers.dev/v1/room/abcdef0123456789/agent"
        );
        assert_eq!(
            build_agent_ws_url("http://127.0.0.1:8787", "abcdef0123456789").unwrap(),
            "ws://127.0.0.1:8787/v1/room/abcdef0123456789/agent"
        );
        assert!(build_agent_ws_url("ftp://bad.example", "abcdef0123456789").is_err());
    }
}
