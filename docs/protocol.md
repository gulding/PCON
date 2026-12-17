# PCON Wire Protocol & Setup Specification (v1)

## 1. Overview

PCON connects an Android app (`com.pcon.app`) to a Windows background service (`pcon-agent`) and an optional LAN Wake-on-LAN relay (`pcon-wol-relay`).

- **Transport:** HTTPS (TLS 1.2 / 1.3 via `rustls` with the `ring` provider) on default TCP port `51820`.
- **Certificate Pinning:** On first run, `pcon-agent` generates a self-signed ECDSA P-256 leaf X.509 certificate. Its SHA-256 DER fingerprint (64 lowercase hex chars) is embedded in the pairing QR code and pinned by the Android client.
- **Discovery (LAN):** mDNS service `_pcon._tcp.local.` advertising `version=1`, `mac`, and `name`.
- **WAN Routing:** Built-in **Zero-Trust E2EE Cloudflare Workers Relay** (`cloud-relay/`, zero open ports, zero extra VPN apps), optional **Tailscale** (`100.x.y.z` / MagicDNS), plus built-in **Wake-on-WAN (DDNS + UDP)** and optional **`pcon-wol-relay`** for waking when offline.

---

## 2. Authentication & Replay Protection

Every authenticated request MUST include four HTTP headers:

| Header | Description |
| :--- | :--- |
| `X-Pcon-Device-Id` | UUID string assigned to the phone during `/api/v1/pair` |
| `X-Pcon-Timestamp` | Current UTC Unix timestamp in seconds (ASCII decimal) |
| `X-Pcon-Nonce` | Random UUID v4 unique to this request |
| `X-Pcon-Signature` | Standard Base64 of ASN.1 DER `SHA256withECDSA` signature (P-256 / `secp256r1`) |

### Canonical Signing Payload (UTF-8)

```text
{METHOD_UPPER}\n{PATH_AND_QUERY}\n{TIMESTAMP}\n{NONCE}\n{BODY_SHA256_LOWER_HEX}
```

- `METHOD_UPPER`: e.g., `GET`, `POST`, `DELETE`
- `PATH_AND_QUERY`: exact request URI path (and `?query` if present), e.g., `/api/v1/power`
- `TIMESTAMP`: exact value of `X-Pcon-Timestamp`
- `NONCE`: exact value of `X-Pcon-Nonce`
- `BODY_SHA256_LOWER_HEX`: lowercase hex SHA-256 of the raw HTTP request body bytes (for empty bodies: `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`)

### Verification Rules (Server)
1. Timestamp must satisfy `|server_now - timestamp| <= 30` seconds.
2. Nonce must not exist in the 60-second rolling seen-nonce cache (inserted on verification).
3. `device_id` must match an active, non-revoked entry in `paired_devices.json`.
4. Signature must verify against the device's stored X.509 SPKI DER ECDSA P-256 public key.
5. Per-IP rate limiter temporarily bans IPs after repeated auth failures.

---

## 3. Pairing QR Payload

Generated only when the user runs `pcon-agent pair` (valid for 60 seconds, single-use):

```json
{
  "v": 1,
  "name": "DESKTOP-PC",
  "host": "192.168.1.50",
  "wan": "100.64.0.10",
  "port": 51820,
  "mac": "AA:BB:CC:DD:EE:FF",
  "bcast": "192.168.1.255",
  "fp": "64-hex-char-sha256-leaf-cert-fingerprint",
  "tok": "32-hex-char-one-time-pairing-token"
}
```

---

## 4. API Endpoints

### `GET /api/v1/ping` (Unauthenticated)
Minimal liveness check for fast LAN/WAN reachability detection.
```json
{ "ok": true, "app": "pcon", "version": 1 }
```

### `POST /api/v1/pair` (One-Time Pairing Token)
Request:
```json
{
  "pairing_token": "32-hex-char-token",
  "device_name": "Pixel 9",
  "public_key_spki_b64": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE..."
}
```
Response:
```json
{
  "device_id": "550e8400-e29b-41d4-a716-446655440000",
  "pc_name": "DESKTOP-PC",
  "mac": "AA:BB:CC:DD:EE:FF",
  "broadcast": "192.168.1.255",
  "wan_host": "100.64.0.10",
  "capabilities": {
    "sleep": true,
    "hibernate": true,
    "uefi_restart": true,
    "dry_run": false
  }
}
```

### `GET /api/v1/status` (Authenticated)
Response:
```json
{
  "pc_name": "DESKTOP-PC",
  "uptime_seconds": 14320,
  "version": "0.4.0",
  "dry_run": false,
  "capabilities": {
    "sleep": true,
    "hibernate": true,
    "uefi_restart": true,
    "dry_run": false
  },
  "pending_action": {
    "action": "shutdown",
    "execute_at_unix": 1765893000,
    "remaining_seconds": 842
  },
  "telemetry": {
    "cpu_percent": 14.2,
    "ram_used_mb": 11640,
    "ram_total_mb": 32768
  }
}
```

### `POST /api/v1/power` (Authenticated)
Request:
```json
{
  "action": "shutdown",
  "delay_seconds": 0,
  "message": "Triggered by PCON"
}
```
Allowed `action` enum values:
- `shutdown`
- `force_shutdown`
- `restart`
- `restart_uefi`
- `sleep`
- `hibernate`
- `lock`
- `cancel_shutdown`

### `GET /api/v1/devices` & `DELETE /api/v1/devices/{device_id}` (Authenticated or Local Admin)
Manage and revoke paired phones.

### `GET /api/v1/relay-config` (Authenticated, Direct LAN Only)
Syncs the PC's zero-trust Cloud Relay routing parameters and this device's unique 256-bit AES-GCM E2EE key over pinned LAN TLS 1.3. Explicitly forbidden (`403`) over the Cloud Relay itself.
```json
{
  "enabled": true,
  "relay_url": "https://pcon-relay.example.workers.dev",
  "room_id": "0123456789abcdef0123456789abcdef",
  "client_token": "64-hex-char-hmac-sha256-client-token",
  "e2ee_key_b64": "base64-32-byte-per-device-aes-256-gcm-key",
  "config_hash": "16-hex-char-sync-fingerprint"
}
```

### Zero-Trust E2EE Cloud Relay (`cloud-relay/`)
- **Edge Auth:** `X-Pcon-Relay-Token` verified at the Cloudflare Worker edge via constant-time `HMAC-SHA256(PCON_RELAY_SECRET, "{role}:{room_id}")` (`role` is `"agent"` for `GET /v1/room/:roomId/agent` WebSocket and `"client"` for `POST /v1/room/:roomId/rpc`). Unauthorized traffic is rejected (`401`) before waking the Durable Object.
- **Hibernation Keepalive:** `PconRoom` uses SQLite-backed Durable Objects with WebSocket Hibernation and `setWebSocketAutoResponse("ping", "pong")` so idle connections accrue zero compute duration.
- **End-to-End Encryption:** Outer JSON envelope (`v`, `req_id`, `device_id`, `nonce_b64`, `ct_b64`) carries AES-256-GCM ciphertext authenticated with AAD `pcon-relay-v1|{req|res}|{room_id}|{req_id}|{device_id}`.
- **Inner Auth & Allowlist:** Inside the encrypted envelope, every RPC still carries the hardware-backed ECDSA P-256 signature and 30s timestamp + single-use nonce verified by `pcon-agent`. Only `GET /api/v1/status`, `POST /api/v1/power`, `GET /api/v1/devices`, and `DELETE /api/v1/devices/{id}` are permitted over the relay.

### `POST /api/v1/wake` (`pcon-wol-relay` Only, Authenticated)
```json
{
  "mac": "AA:BB:CC:DD:EE:FF",
  "broadcast": "192.168.1.255",
  "port": 9
}
```

---

## 5. Windows Wake-on-LAN & Router WAN Checklist

### Windows PC Setup (for Wake-on-LAN from Shutdown)
1. **BIOS / UEFI:** Enable *Wake on LAN* / *Power On by PCI-E* / *Resume by PCI-E Device*. Disable *ErP Ready* / *Deep Sleep* if WoL fails while powered off.
2. **Device Manager -> Network Adapters -> (Your Ethernet Adapter) -> Properties:**
   - **Power Management tab:** Check *Allow this device to wake the computer* and *Only allow a magic packet to wake the computer*.
   - **Advanced tab:** Enable *Wake on Magic Packet* and *Shutdown Wake-On-Lan* (if listed).
3. **Disable Windows Fast Startup:** Control Panel -> Power Options -> Choose what the power buttons do -> Change settings that are currently unavailable -> Uncheck *Turn on fast startup*.

### Checking Your Router for WAN Wake
1. Open your router admin page (commonly `http://192.168.1.1` or `http://192.168.0.1`).
2. **Best option:** Check if your router has a built-in **VPN Server (WireGuard / OpenVPN)** or **Wake-on-LAN** menu.
3. **Wake-on-WAN fallback:** Look for **DHCP Reservation** (give your PC a fixed LAN IP), **Static ARP / IP & MAC Binding**, **DDNS** (e.g., DuckDNS or router's built-in DDNS), and **Port Forwarding** (forward an external UDP port like `40009` to your PC's fixed LAN IP on UDP port `9`).
4. **Tailscale (for Shutdown / Restart / Sleep / Lock over WAN):** Install Tailscale on Windows + Android (free personal account) and enter your PC's `100.x.y.z` Tailscale IP in PCON's PC settings (auto-detected during pairing if Tailscale is already running).
