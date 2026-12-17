import { DurableObject } from "cloudflare:workers";

export interface Env {
  PCON_ROOM: DurableObjectNamespace<PconRoom>;
  /**
   * 256-bit (64 hex char) secret configured via `npx wrangler secret put PCON_RELAY_SECRET`.
   * Used only at the Cloudflare edge to derive per-room HMAC tokens (`agent:<roomId>` and `client:<roomId>`)
   * so unauthorized scanners are rejected before ever waking a Durable Object.
   *
   * This secret NEVER encrypts or decrypts PCON payloads — payloads are end-to-end encrypted with
   * per-device AES-256-GCM keys and signed with hardware Android Keystore ECDSA P-256 keys.
   */
  PCON_RELAY_SECRET?: string;
}

const MAX_RPC_BODY_BYTES = 64 * 1024;
const RPC_TIMEOUT_MS = 8_000;
const ROOM_ID_RE = /^[a-f0-9]{16,64}$/;
const HEADER_RELAY_TOKEN = "x-pcon-relay-token";

interface OuterEnvelopeShape {
  v: number;
  req_id: string;
  device_id: string;
  nonce_b64: string;
  ct_b64: string;
}

interface PendingRpc {
  ws: WebSocket;
  resolve: (responseJson: string) => void;
  reject: (err: RpcError) => void;
  timer: ReturnType<typeof setTimeout>;
}

class RpcError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string
  ) {
    super(message);
  }
}

function jsonResponse(status: number, body: Record<string, unknown>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

function hexToBytes(hex: string): Uint8Array | null {
  const clean = hex.trim().toLowerCase();
  if (clean.length !== 64 || !/^[a-f0-9]{64}$/.test(clean)) {
    return null;
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Constant-time HMAC-SHA256 verification matching Rust `pcon_protocol::derive_relay_token`.
 * Message format: `${role}:${roomId}` where role is `"agent"` or `"client"`.
 */
async function verifyEdgeToken(
  secret: string,
  role: "agent" | "client",
  roomId: string,
  providedHex: string | null
): Promise<boolean> {
  if (!providedHex) return false;
  const sigBytes = hexToBytes(providedHex);
  if (!sigBytes) return false;

  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"]
  );
  return crypto.subtle.verify(
    "HMAC",
    key,
    sigBytes,
    enc.encode(`${role}:${roomId}`)
  );
}

function validateEnvelope(raw: unknown): OuterEnvelopeShape | null {
  if (!raw || typeof raw !== "object") return null;
  const obj = raw as Record<string, unknown>;
  if (obj.v !== 1) return null;
  if (typeof obj.req_id !== "string" || obj.req_id.length < 8 || obj.req_id.length > 128) {
    return null;
  }
  if (typeof obj.device_id !== "string" || obj.device_id.length < 1 || obj.device_id.length > 128) {
    return null;
  }
  if (typeof obj.nonce_b64 !== "string" || obj.nonce_b64.length < 12 || obj.nonce_b64.length > 64) {
    return null;
  }
  if (typeof obj.ct_b64 !== "string" || obj.ct_b64.length < 24 || obj.ct_b64.length > MAX_RPC_BODY_BYTES) {
    return null;
  }
  return {
    v: 1,
    req_id: obj.req_id,
    device_id: obj.device_id,
    nonce_b64: obj.nonce_b64,
    ct_b64: obj.ct_b64,
  };
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      const configured = Boolean(env.PCON_RELAY_SECRET && env.PCON_RELAY_SECRET.trim().length >= 32);
      return jsonResponse(200, {
        ok: true,
        service: "pcon-cloud-relay",
        version: 1,
        configured,
      });
    }

    const secret = env.PCON_RELAY_SECRET?.trim() ?? "";
    if (secret.length < 32) {
      return jsonResponse(503, {
        ok: false,
        code: "relay_not_configured",
        error: "Relay secret is not configured. Run: npx wrangler secret put PCON_RELAY_SECRET",
      });
    }

    // Match /v1/room/:roomId/(agent|rpc)
    const parts = url.pathname.split("/").filter(Boolean);
    if (parts.length !== 4 || parts[0] !== "v1" || parts[1] !== "room") {
      return jsonResponse(404, {
        ok: false,
        code: "not_found",
        error: "Not found",
      });
    }

    const roomId = parts[2];
    const action = parts[3];

    if (!ROOM_ID_RE.test(roomId)) {
      return jsonResponse(400, {
        ok: false,
        code: "invalid_room",
        error: "Invalid room identifier",
      });
    }

    const token = request.headers.get(HEADER_RELAY_TOKEN);

    if (action === "agent" && request.method === "GET") {
      if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
        return jsonResponse(426, {
          ok: false,
          code: "upgrade_required",
          error: "Expected Upgrade: websocket",
        });
      }
      const authorized = await verifyEdgeToken(secret, "agent", roomId, token);
      if (!authorized) {
        return jsonResponse(401, {
          ok: false,
          code: "unauthorized",
          error: "Invalid relay agent token",
        });
      }

      const stub = env.PCON_ROOM.get(env.PCON_ROOM.idFromName(roomId));
      return stub.fetch(new Request("https://pcon-room.internal/agent", request));
    }

    if (action === "rpc" && request.method === "POST") {
      const authorized = await verifyEdgeToken(secret, "client", roomId, token);
      if (!authorized) {
        return jsonResponse(401, {
          ok: false,
          code: "unauthorized",
          error: "Invalid relay client token",
        });
      }

      const contentLength = Number(request.headers.get("content-length") ?? "0");
      if (Number.isFinite(contentLength) && contentLength > MAX_RPC_BODY_BYTES) {
        return jsonResponse(413, {
          ok: false,
          code: "payload_too_large",
          error: "Envelope exceeds 64 KB limit",
        });
      }

      const rawText = await request.text();
      if (new TextEncoder().encode(rawText).byteLength > MAX_RPC_BODY_BYTES) {
        return jsonResponse(413, {
          ok: false,
          code: "payload_too_large",
          error: "Envelope exceeds 64 KB limit",
        });
      }

      let parsed: unknown;
      try {
        parsed = JSON.parse(rawText);
      } catch {
        return jsonResponse(400, {
          ok: false,
          code: "invalid_json",
          error: "Invalid JSON envelope",
        });
      }

      if (!validateEnvelope(parsed)) {
        return jsonResponse(400, {
          ok: false,
          code: "invalid_envelope",
          error: "Malformed PCON E2EE envelope",
        });
      }

      const stub = env.PCON_ROOM.get(env.PCON_ROOM.idFromName(roomId));
      return stub.fetch(
        new Request("https://pcon-room.internal/rpc", {
          method: "POST",
          headers: { "content-type": "application/json; charset=utf-8" },
          body: rawText,
        })
      );
    }

    return jsonResponse(404, {
      ok: false,
      code: "not_found",
      error: "Not found",
    });
  },
} satisfies ExportedHandler<Env>;

/**
 * Blind Zero-Trust Relay Room using Cloudflare Durable Objects + WebSocket Hibernation.
 *
 * - Keeps the PC's outbound WebSocket open at the Cloudflare edge while hibernating in memory
 *   (zero compute duration billing when idle).
 * - Answers "ping" frames with "pong" at the edge without waking the Durable Object.
 * - Forwards opaque AES-256-GCM envelopes between Android RPC callers and the PC agent.
 */
export class PconRoom extends DurableObject<Env> {
  private readonly pending = new Map<string, PendingRpc>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    // Keep NAT mappings alive without ever waking up or billing the Durable Object!
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/agent") {
      if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
        return jsonResponse(426, {
          ok: false,
          code: "upgrade_required",
          error: "Expected Upgrade: websocket",
        });
      }

      // Close any previous stale agent sockets cleanly
      for (const existing of this.ctx.getWebSockets("agent")) {
        this.rejectPendingForSocket(
          existing,
          new RpcError(503, "agent_reconnected", "PC agent reconnected; please retry")
        );
        try {
          existing.close(1000, "Replaced by newer agent session");
        } catch {
          // Ignore already-closed sockets
        }
      }

      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      this.ctx.acceptWebSocket(server, ["agent"]);

      return new Response(null, {
        status: 101,
        webSocket: client,
      });
    }

    if (url.pathname === "/rpc" && request.method === "POST") {
      const sockets = this.ctx.getWebSockets("agent");
      const agentWs = sockets.length > 0 ? sockets[sockets.length - 1] : null;
      if (!agentWs) {
        return jsonResponse(503, {
          ok: false,
          code: "agent_offline",
          error: "PC agent is offline or not connected to relay",
        });
      }

      const rawText = await request.text();
      let envelope: OuterEnvelopeShape | null = null;
      try {
        envelope = validateEnvelope(JSON.parse(rawText));
      } catch {
        envelope = null;
      }
      if (!envelope) {
        return jsonResponse(400, {
          ok: false,
          code: "invalid_envelope",
          error: "Malformed PCON E2EE envelope",
        });
      }

      if (this.pending.has(envelope.req_id)) {
        return jsonResponse(409, {
          ok: false,
          code: "duplicate_req_id",
          error: "Duplicate in-flight request ID",
        });
      }

      try {
        const responseJson = await new Promise<string>((resolve, reject) => {
          const timer = setTimeout(() => {
            this.pending.delete(envelope.req_id);
            reject(new RpcError(504, "agent_timeout", "Timed out waiting for PC agent response"));
          }, RPC_TIMEOUT_MS);

          this.pending.set(envelope.req_id, {
            ws: agentWs,
            resolve,
            reject,
            timer,
          });

          try {
            agentWs.send(rawText);
          } catch {
            clearTimeout(timer);
            this.pending.delete(envelope.req_id);
            try {
              agentWs.close(1011, "Send failed");
            } catch {
              // Ignore
            }
            reject(new RpcError(503, "agent_offline", "PC agent connection lost"));
          }
        });

        return new Response(responseJson, {
          status: 200,
          headers: {
            "content-type": "application/json; charset=utf-8",
            "cache-control": "no-store",
          },
        });
      } catch (err) {
        if (err instanceof RpcError) {
          return jsonResponse(err.status, {
            ok: false,
            code: err.code,
            error: err.message,
          });
        }
        return jsonResponse(502, {
          ok: false,
          code: "relay_error",
          error: "Unexpected relay failure",
        });
      }
    }

    return jsonResponse(404, {
      ok: false,
      code: "not_found",
      error: "Not found",
    });
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    const text =
      typeof message === "string"
        ? message
        : new TextDecoder().decode(message);

    if (text.length > MAX_RPC_BODY_BYTES) {
      return;
    }

    let parsed: OuterEnvelopeShape | null = null;
    try {
      parsed = validateEnvelope(JSON.parse(text));
    } catch {
      return;
    }
    if (!parsed) return;

    const entry = this.pending.get(parsed.req_id);
    if (!entry || entry.ws !== ws) return;

    clearTimeout(entry.timer);
    this.pending.delete(parsed.req_id);
    entry.resolve(text);
  }

  async webSocketClose(ws: WebSocket, code: number): Promise<void> {
    this.rejectPendingForSocket(
      ws,
      new RpcError(503, "agent_offline", "PC agent disconnected")
    );
    try {
      ws.close(code, "Durable Object closing socket");
    } catch {
      // Ignore already-closed sockets
    }
  }

  async webSocketError(ws: WebSocket): Promise<void> {
    this.rejectPendingForSocket(
      ws,
      new RpcError(503, "agent_offline", "PC agent connection error")
    );
    try {
      ws.close(1011, "WebSocket error");
    } catch {
      // Ignore
    }
  }

  private rejectPendingForSocket(ws: WebSocket, err: RpcError): void {
    for (const [reqId, entry] of this.pending.entries()) {
      if (entry.ws === ws) {
        clearTimeout(entry.timer);
        this.pending.delete(reqId);
        entry.reject(err);
      }
    }
  }
}
