use anyhow::{Context, Result};
use p256::ecdsa::VerifyingKey;
use pcon_protocol::{
    PairedDeviceInfo, constant_time_eq, generate_e2ee_key_b64, now_unix_secs,
    parse_public_key_spki_b64, random_hex_token,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use uuid::Uuid;

pub const PAIRING_WINDOW_SECS: i64 = 60;
const RATE_LIMIT_WINDOW_SECS: i64 = 300;
const RATE_LIMIT_MAX_FAILURES: u32 = 10;
const RATE_LIMIT_BAN_SECS: i64 = 300;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredDevice {
    pub device_id: String,
    pub device_name: String,
    pub public_key_spki_b64: String,
    pub paired_at_unix: i64,
    pub last_seen_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_e2ee_key_b64: Option<String>,
}

impl StoredDevice {
    pub fn to_info(&self) -> PairedDeviceInfo {
        PairedDeviceInfo {
            device_id: self.device_id.clone(),
            device_name: self.device_name.clone(),
            paired_at_unix: self.paired_at_unix,
            last_seen_unix: self.last_seen_unix,
        }
    }
}

pub struct PairedDeviceStore {
    file_path: PathBuf,
    // Stores parsed VerifyingKey alongside metadata so hot-path auth avoids repeated Base64/ASN.1 decoding.
    devices: Mutex<HashMap<String, (StoredDevice, VerifyingKey)>>,
}

impl PairedDeviceStore {
    pub fn load(data_dir: &Path) -> Result<Self> {
        fs::create_dir_all(data_dir)?;
        let file_path = data_dir.join("paired_devices.json");
        let mut map = HashMap::new();
        if file_path.exists() {
            let raw = fs::read_to_string(&file_path)?;
            let list: Vec<StoredDevice> =
                serde_json::from_str(&raw).context("failed to parse paired_devices.json")?;
            for dev in list {
                if let Ok(vk) = parse_public_key_spki_b64(&dev.public_key_spki_b64) {
                    map.insert(dev.device_id.clone(), (dev, vk));
                }
            }
        }
        Ok(Self {
            file_path,
            devices: Mutex::new(map),
        })
    }

    fn persist_locked(&self, map: &HashMap<String, (StoredDevice, VerifyingKey)>) -> Result<()> {
        let mut list: Vec<&StoredDevice> = map.values().map(|(d, _)| d).collect();
        list.sort_by_key(|d| d.paired_at_unix);
        let raw = serde_json::to_string_pretty(&list)?;
        let tmp_path = self.file_path.with_extension("json.tmp");
        fs::write(&tmp_path, raw)?;
        fs::rename(&tmp_path, &self.file_path)?;
        Ok(())
    }

    pub fn add_device(
        &self,
        device_name: String,
        public_key_spki_b64: String,
    ) -> Result<StoredDevice> {
        let vk = parse_public_key_spki_b64(&public_key_spki_b64)?;

        let dev = StoredDevice {
            device_id: Uuid::new_v4().to_string(),
            device_name: sanitize_device_name(&device_name),
            public_key_spki_b64,
            paired_at_unix: now_unix_secs(),
            last_seen_unix: Some(now_unix_secs()),
            relay_e2ee_key_b64: Some(generate_e2ee_key_b64()),
        };

        let mut map = self.devices.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(dev.device_id.clone(), (dev.clone(), vk));
        self.persist_locked(&map)?;
        Ok(dev)
    }

    pub fn get_verifying_key(&self, device_id: &str) -> Option<(String, VerifyingKey)> {
        let map = self.devices.lock().unwrap_or_else(|e| e.into_inner());
        let (dev, vk) = map.get(device_id)?;
        Some((dev.device_name.clone(), *vk))
    }

    pub fn get_device_with_e2ee(
        &self,
        device_id: &str,
    ) -> Option<(String, VerifyingKey, Option<String>)> {
        let map = self.devices.lock().unwrap_or_else(|e| e.into_inner());
        let (dev, vk) = map.get(device_id)?;
        Some((
            dev.device_name.clone(),
            *vk,
            dev.relay_e2ee_key_b64.clone(),
        ))
    }

    /// Returns this device's per-device AES-256-GCM relay key, lazily generating and persisting one
    /// for devices paired before v0.4.0 so existing phones never need to re-pair.
    pub fn get_or_create_e2ee_key(&self, device_id: &str) -> Result<Option<String>> {
        let mut map = self.devices.lock().unwrap_or_else(|e| e.into_inner());
        let Some((dev, _)) = map.get_mut(device_id) else {
            return Ok(None);
        };
        if let Some(existing) = dev
            .relay_e2ee_key_b64
            .as_ref()
            .filter(|k| !k.trim().is_empty())
        {
            return Ok(Some(existing.clone()));
        }
        let fresh = generate_e2ee_key_b64();
        dev.relay_e2ee_key_b64 = Some(fresh.clone());
        self.persist_locked(&map)?;
        Ok(Some(fresh))
    }

    pub fn touch_last_seen(&self, device_id: &str) {
        let mut map = self.devices.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((dev, _)) = map.get_mut(device_id) {
            let now = now_unix_secs();
            // Throttle disk writes to at most once every 60 seconds per device
            let should_persist = dev
                .last_seen_unix
                .map(|prev| now - prev >= 60)
                .unwrap_or(true);
            dev.last_seen_unix = Some(now);
            if should_persist {
                let _ = self.persist_locked(&map);
            }
        }
    }

    pub fn list(&self) -> Vec<PairedDeviceInfo> {
        let map = self.devices.lock().unwrap_or_else(|e| e.into_inner());
        let mut list: Vec<PairedDeviceInfo> = map.values().map(|(d, _)| d.to_info()).collect();
        list.sort_by_key(|d| d.paired_at_unix);
        list
    }

    pub fn revoke(&self, device_id: &str) -> Result<bool> {
        let mut map = self.devices.lock().unwrap_or_else(|e| e.into_inner());
        let removed = map.remove(device_id).is_some();
        if removed {
            self.persist_locked(&map)?;
        }
        Ok(removed)
    }
}

fn sanitize_device_name(name: &str) -> String {
    let trimmed: String = name
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    if trimmed.is_empty() {
        "Android Phone".to_string()
    } else {
        trimmed
    }
}

struct PairingSession {
    token: String,
    expires_at_unix: i64,
    completed_device: Option<PairedDeviceInfo>,
}

pub struct PairingManager {
    session: Mutex<Option<PairingSession>>,
}

impl Default for PairingManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PairingManager {
    pub fn new() -> Self {
        Self {
            session: Mutex::new(None),
        }
    }

    pub fn start_session(&self) -> (String, u64) {
        let token = random_hex_token(16); // 128-bit single-use token
        let expires_at_unix = now_unix_secs() + PAIRING_WINDOW_SECS;
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(PairingSession {
            token: token.clone(),
            expires_at_unix,
            completed_device: None,
        });
        (token, PAIRING_WINDOW_SECS as u64)
    }

    pub fn verify_and_consume(&self, candidate_token: &str) -> bool {
        let now = now_unix_secs();
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sess) = guard.as_mut() else {
            return false;
        };
        if sess.completed_device.is_some() || sess.token.is_empty() || now > sess.expires_at_unix {
            return false;
        }
        if constant_time_eq(sess.token.as_bytes(), candidate_token.trim().as_bytes()) {
            // Invalidate token immediately so it cannot be reused
            sess.token.clear();
            true
        } else {
            false
        }
    }

    pub fn mark_completed(&self, info: PairedDeviceInfo) {
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sess) = guard.as_mut() {
            sess.completed_device = Some(info);
        }
    }

    pub fn status(&self) -> (bool, Option<PairedDeviceInfo>) {
        let now = now_unix_secs();
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(sess) => {
                let active = sess.completed_device.is_none()
                    && !sess.token.is_empty()
                    && now <= sess.expires_at_unix;
                (active, sess.completed_device.clone())
            }
            None => (false, None),
        }
    }
}

struct RateRecord {
    failures: u32,
    window_start: i64,
    banned_until: Option<i64>,
}

pub struct AuthRateLimiter {
    entries: Mutex<HashMap<String, RateRecord>>,
}

impl Default for AuthRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthRateLimiter {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub fn is_banned(&self, ip: IpAddr) -> bool {
        self.is_banned_key(&ip.to_string())
    }

    pub fn record_failure(&self, ip: IpAddr) {
        self.record_failure_key(&ip.to_string());
    }

    pub fn record_success(&self, ip: IpAddr) {
        self.record_success_key(&ip.to_string());
    }

    pub fn is_banned_key(&self, key: &str) -> bool {
        let now = now_unix_secs();
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.get(key)
            .and_then(|r| r.banned_until)
            .map(|until| now < until)
            .unwrap_or(false)
    }

    pub fn record_failure_key(&self, key: &str) {
        let now = now_unix_secs();
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        // Bound table size
        if map.len() > 2048 {
            map.retain(|_, r| {
                r.banned_until.is_some_and(|u| now < u)
                    || now - r.window_start <= RATE_LIMIT_WINDOW_SECS
            });
        }
        let rec = map.entry(key.to_string()).or_insert(RateRecord {
            failures: 0,
            window_start: now,
            banned_until: None,
        });
        if now - rec.window_start > RATE_LIMIT_WINDOW_SECS {
            rec.failures = 0;
            rec.window_start = now;
            rec.banned_until = None;
        }
        rec.failures += 1;
        if rec.failures >= RATE_LIMIT_MAX_FAILURES {
            rec.banned_until = Some(now + RATE_LIMIT_BAN_SECS);
        }
    }

    pub fn record_success_key(&self, key: &str) {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_token_is_single_use_and_rejects_empty_token_after_consume() {
        let mgr = PairingManager::new();
        let (tok, _) = mgr.start_session();
        assert!(!tok.is_empty());

        // Wrong or empty token fails
        assert!(!mgr.verify_and_consume(""));
        assert!(!mgr.verify_and_consume("wrong"));

        // Valid token succeeds once
        assert!(mgr.verify_and_consume(&tok));

        // Even before mark_completed(), empty token and original token MUST both fail
        assert!(!mgr.verify_and_consume(""));
        assert!(!mgr.verify_and_consume(&tok));
    }
}
