use crate::models::{RELAY_ENVELOPE_VERSION, RelayEnvelope};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use hmac::{Hmac, Mac};
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::{DecodePublicKey, EncodePublicKey};
use rand::RngCore;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ECDSA_P256_SHA256};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

pub const MAX_TIMESTAMP_SKEW_SECS: i64 = 30;
pub const NONCE_TTL_SECS: i64 = 60;
const MAX_NONCE_CACHE_ENTRIES: usize = 8192;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid base64 encoding: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("invalid SPKI public key: {0}")]
    InvalidPublicKey(String),
    #[error("invalid DER signature: {0}")]
    InvalidSignature(String),
    #[error("signature verification failed")]
    VerificationFailed,
    #[error("timestamp outside allowed skew window")]
    TimestampSkew,
    #[error("replayed or invalid nonce")]
    NonceReplayed,
    #[error("TLS certificate generation failed: {0}")]
    TlsCert(String),
    #[error("invalid symmetric E2EE key: {0}")]
    InvalidSymmetricKey(String),
    #[error("E2EE encryption failed")]
    EncryptionFailed,
    #[error("E2EE decryption or authentication failed")]
    DecryptionFailed,
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

pub fn random_hex_token(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Constant-time equality check for secret tokens.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Canonical UTF-8 payload signed by Android Keystore (`SHA256withECDSA`) and verified by Rust.
pub fn canonical_signing_payload(
    method: &str,
    path_and_query: &str,
    timestamp: i64,
    nonce: &str,
    body: &[u8],
) -> Vec<u8> {
    let body_hash = sha256_hex(body);
    format!(
        "{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        path_and_query,
        timestamp,
        nonce,
        body_hash
    )
    .into_bytes()
}

pub fn parse_public_key_spki_b64(spki_b64: &str) -> Result<VerifyingKey, CryptoError> {
    let der = BASE64.decode(spki_b64.trim())?;
    let pk = p256::PublicKey::from_public_key_der(&der)
        .map_err(|e| CryptoError::InvalidPublicKey(e.to_string()))?;
    Ok(VerifyingKey::from(&pk))
}

pub fn encode_public_key_spki_b64(vk: &VerifyingKey) -> Result<String, CryptoError> {
    let der = vk
        .to_public_key_der()
        .map_err(|e| CryptoError::InvalidPublicKey(e.to_string()))?;
    Ok(BASE64.encode(der.as_bytes()))
}

pub fn sign_request(
    sk: &SigningKey,
    method: &str,
    path_and_query: &str,
    timestamp: i64,
    nonce: &str,
    body: &[u8],
) -> String {
    let payload = canonical_signing_payload(method, path_and_query, timestamp, nonce, body);
    let sig: Signature = sk.sign(&payload);
    BASE64.encode(sig.to_der().as_bytes())
}

/// Verifies an ASN.1 DER `SHA256withECDSA` signature (normalizing high-S for full Java/Android Keystore interop).
pub fn verify_request_signature(
    vk: &VerifyingKey,
    method: &str,
    path_and_query: &str,
    timestamp: i64,
    nonce: &str,
    body: &[u8],
    signature_b64: &str,
) -> Result<(), CryptoError> {
    let sig_der = BASE64.decode(signature_b64.trim())?;
    let parsed =
        Signature::from_der(&sig_der).map_err(|e| CryptoError::InvalidSignature(e.to_string()))?;
    // Java/Android Keystore may emit high-S ECDSA signatures; normalize_s ensures seamless interop.
    let normalized = parsed.normalize_s().unwrap_or(parsed);
    let payload = canonical_signing_payload(method, path_and_query, timestamp, nonce, body);
    vk.verify(&payload, &normalized)
        .map_err(|_| CryptoError::VerificationFailed)
}

pub struct ReplayGuard {
    seen: Mutex<HashMap<String, i64>>,
}

impl Default for ReplayGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayGuard {
    pub fn new() -> Self {
        Self {
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// Validates timestamp freshness and ensures the nonce has not been used before.
    pub fn check_and_record(&self, timestamp: i64, nonce: &str) -> Result<(), CryptoError> {
        self.check_and_record_at(timestamp, nonce, now_unix_secs())
    }

    pub fn check_and_record_at(
        &self,
        timestamp: i64,
        nonce: &str,
        now: i64,
    ) -> Result<(), CryptoError> {
        if nonce.len() < 8 || nonce.len() > 128 {
            return Err(CryptoError::NonceReplayed);
        }
        if (now - timestamp).abs() > MAX_TIMESTAMP_SKEW_SECS {
            return Err(CryptoError::TimestampSkew);
        }

        let mut map = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        // Prune expired nonces
        map.retain(|_, &mut seen_at| now - seen_at <= NONCE_TTL_SECS);

        if map.contains_key(nonce) {
            return Err(CryptoError::NonceReplayed);
        }
        if map.len() >= MAX_NONCE_CACHE_ENTRIES {
            // Evict oldest entry to stay bounded under burst traffic
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, v)| **v)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
        map.insert(nonce.to_string(), now);
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct GeneratedTlsCert {
    pub cert_pem: String,
    pub key_pem: String,
    pub fingerprint_sha256: String,
}

/// Generates a long-lived self-signed ECDSA P-256 TLS certificate and returns its DER SHA-256 fingerprint.
pub fn generate_self_signed_tls(pc_name: &str) -> Result<GeneratedTlsCert, CryptoError> {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| CryptoError::TlsCert(e.to_string()))?;

    let mut params = CertificateParams::new(vec![
        "localhost".to_string(),
        pc_name.to_string(),
        format!("{pc_name}.local"),
    ])
    .map_err(|e| CryptoError::TlsCert(e.to_string()))?;

    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, format!("PCON Agent ({pc_name})"));
    dn.push(DnType::OrganizationName, "PCON");
    params.distinguished_name = dn;

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| CryptoError::TlsCert(e.to_string()))?;

    let fingerprint_sha256 = sha256_hex(cert.der().as_ref());

    Ok(GeneratedTlsCert {
        cert_pem: cert.pem(),
        key_pem: key_pair.serialize_pem(),
        fingerprint_sha256,
    })
}

/// Computes the lowercase hex SHA-256 fingerprint of a PEM-encoded X.509 certificate.
pub fn cert_pem_fingerprint_sha256(cert_pem: &str) -> Result<String, CryptoError> {
    let body: String = cert_pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .map(str::trim)
        .collect();
    let der = BASE64.decode(body)?;
    Ok(sha256_hex(&der))
}

/// Derives a role-scoped edge token (`HMAC-SHA256(secret, "{role}:{room_id}")`) matching the Cloudflare Worker.
pub fn derive_relay_token(secret: &str, role: &str, room_id: &str) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts keys of any size");
    mac.update(format!("{role}:{room_id}").as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Generates a fresh 256-bit AES-GCM key encoded as standard Base64.
pub fn generate_e2ee_key_b64() -> String {
    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    BASE64.encode(key)
}

/// Short non-secret fingerprint of relay routing settings so Android knows when to auto-sync over LAN.
pub fn relay_config_hash(relay_url: &str, room_id: &str, client_token: &str) -> String {
    let normalized_url = relay_url.trim().trim_end_matches('/');
    let material = format!(
        "{}|{}|{}",
        normalized_url,
        room_id.trim(),
        client_token.trim()
    );
    sha256_hex(material.as_bytes())[..16].to_string()
}

/// Canonical AAD binding direction ("req" or "res"), room_id, req_id, and device_id into the AES-256-GCM tag.
pub fn relay_aad(direction: &str, room_id: &str, req_id: &str, device_id: &str) -> Vec<u8> {
    format!("pcon-relay-v1|{direction}|{room_id}|{req_id}|{device_id}").into_bytes()
}

fn decode_aes256_key(e2ee_key_b64: &str) -> Result<[u8; 32], CryptoError> {
    let raw = BASE64.decode(e2ee_key_b64.trim())?;
    if raw.len() != 32 {
        return Err(CryptoError::InvalidSymmetricKey(format!(
            "expected 32 bytes, got {}",
            raw.len()
        )));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&raw);
    Ok(key)
}

/// Encrypts a relay payload using AES-256-GCM with a random 96-bit nonce and bound AAD.
pub fn encrypt_relay_envelope(
    e2ee_key_b64: &str,
    direction: &str,
    room_id: &str,
    req_id: &str,
    device_id: &str,
    plaintext: &[u8],
) -> Result<RelayEnvelope, CryptoError> {
    let key_bytes = decode_aes256_key(e2ee_key_b64)?;
    let cipher = Aes256Gcm::new_from_slice(&key_bytes)
        .map_err(|_| CryptoError::InvalidSymmetricKey("cipher init failed".into()))?;

    let mut iv = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut iv);
    let aad = relay_aad(direction, room_id, req_id, device_id);
    let nonce = Nonce::from(iv);

    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok(RelayEnvelope {
        v: RELAY_ENVELOPE_VERSION,
        req_id: req_id.to_string(),
        device_id: device_id.to_string(),
        nonce_b64: BASE64.encode(iv),
        ct_b64: BASE64.encode(ct),
    })
}

/// Decrypts and authenticates an AES-256-GCM relay envelope, verifying AAD and GCM authentication tag.
pub fn decrypt_relay_envelope(
    e2ee_key_b64: &str,
    direction: &str,
    room_id: &str,
    envelope: &RelayEnvelope,
) -> Result<Vec<u8>, CryptoError> {
    if envelope.v != RELAY_ENVELOPE_VERSION {
        return Err(CryptoError::DecryptionFailed);
    }
    let key_bytes = decode_aes256_key(e2ee_key_b64)?;
    let cipher = Aes256Gcm::new_from_slice(&key_bytes)
        .map_err(|_| CryptoError::InvalidSymmetricKey("cipher init failed".into()))?;

    let iv_vec = BASE64.decode(envelope.nonce_b64.trim())?;
    let iv: [u8; 12] = iv_vec
        .try_into()
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let nonce = Nonce::from(iv);
    let ct = BASE64.decode(envelope.ct_b64.trim())?;
    let aad = relay_aad(direction, room_id, &envelope.req_id, &envelope.device_id);

    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &ct,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_sign_and_verify() {
        let sk = SigningKey::random(&mut rand::rngs::OsRng);
        let vk = VerifyingKey::from(&sk);
        let spki = encode_public_key_spki_b64(&vk).unwrap();
        let parsed_vk = parse_public_key_spki_b64(&spki).unwrap();

        let body = br#"{"action":"sleep","delay_seconds":0}"#;
        let ts = now_unix_secs();
        let nonce = uuid::Uuid::new_v4().to_string();

        let sig = sign_request(&sk, "POST", "/api/v1/power", ts, &nonce, body);
        verify_request_signature(&parsed_vk, "POST", "/api/v1/power", ts, &nonce, body, &sig)
            .expect("valid signature should verify");

        // Tampered body must fail
        let tampered = br#"{"action":"shutdown","delay_seconds":0}"#;
        assert!(
            verify_request_signature(
                &parsed_vk,
                "POST",
                "/api/v1/power",
                ts,
                &nonce,
                tampered,
                &sig
            )
            .is_err()
        );
    }

    #[test]
    fn replay_guard_rejects_duplicates_and_stale_timestamps() {
        let guard = ReplayGuard::new();
        let now = 1_765_891_200;
        let nonce = "550e8400-e29b-41d4-a716-446655440000";

        guard.check_and_record_at(now, nonce, now).unwrap();
        assert!(matches!(
            guard.check_and_record_at(now, nonce, now + 5),
            Err(CryptoError::NonceReplayed)
        ));
        assert!(matches!(
            guard.check_and_record_at(now - 31, "another-nonce-1234", now),
            Err(CryptoError::TimestampSkew)
        ));
        // After TTL expires, old nonces are pruned and a fresh timestamp succeeds
        guard
            .check_and_record_at(now + 100, nonce, now + 100)
            .unwrap();
    }

    #[test]
    fn self_signed_cert_fingerprint_matches_pem() {
        let generated = generate_self_signed_tls("TEST-PC").unwrap();
        assert_eq!(generated.fingerprint_sha256.len(), 64);
        let from_pem = cert_pem_fingerprint_sha256(&generated.cert_pem).unwrap();
        assert_eq!(generated.fingerprint_sha256, from_pem);
    }

    #[test]
    fn relay_token_derivation_separates_roles_and_rooms() {
        let secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let room_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let room_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        let agent_a = derive_relay_token(secret, "agent", room_a);
        let client_a = derive_relay_token(secret, "client", room_a);
        let agent_b = derive_relay_token(secret, "agent", room_b);

        // Verified byte-for-byte against Cloudflare Workers WebCrypto HMAC-SHA256
        assert_eq!(
            agent_a,
            "d22c0ff51c40a25f90c3860fc1b1bb4f3e7c3591b8f2317e472c1410925870bd"
        );
        assert_eq!(agent_a.len(), 64);
        assert_eq!(client_a.len(), 64);
        assert_ne!(agent_a, client_a);
        assert_ne!(agent_a, agent_b);
    }

    #[test]
    fn relay_e2ee_envelope_roundtrip_and_aad_tamper_rejection() {
        let key = generate_e2ee_key_b64();
        let other_key = generate_e2ee_key_b64();
        let room = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let req_id = "req-12345678";
        let dev_id = "dev-550e8400";
        let msg = br#"{"method":"GET","path":"/api/v1/status"}"#;

        let env = encrypt_relay_envelope(&key, "req", room, req_id, dev_id, msg).unwrap();
        let plain = decrypt_relay_envelope(&key, "req", room, &env).unwrap();
        assert_eq!(plain, msg);

        // Wrong key fails
        assert!(decrypt_relay_envelope(&other_key, "req", room, &env).is_err());
        // Wrong direction (reflection attack) fails
        assert!(decrypt_relay_envelope(&key, "res", room, &env).is_err());
        // Wrong room fails
        assert!(decrypt_relay_envelope(&key, "req", "0000000000000000", &env).is_err());
        // Tampered device_id fails AAD check
        let mut tampered = env.clone();
        tampered.device_id = "dev-other".to_string();
        assert!(decrypt_relay_envelope(&key, "req", room, &tampered).is_err());
    }
}
