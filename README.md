# PCON — Secure LAN & WAN PC Power Control

Remote power control for your Windows PC from your Android phone: **Wake (WoL), Shutdown, Force Off, Restart, Restart to BIOS/UEFI, Sleep, Hibernate, Lock, and Scheduled Timers**.

- **Windows Agent (`pc-agent/`):** Lightweight Rust Windows Service + CLI (`pcon-agent.exe`), direct Win32 power APIs, TLS 1.3 with pinned leaf certificate, ECDSA P-256 request verification, timestamp + nonce replay protection, mDNS LAN discovery, outbound auto-reconnecting E2EE cloud relay client, and 60-second single-use QR pairing.
- **Zero-Trust Cloud Relay (`cloud-relay/`):** Free-tier Cloudflare Worker + SQLite Durable Object (WebSocket Hibernation) that relays opaque AES-256-GCM + ECDSA-signed envelopes with zero open router ports and zero third-party VPN apps.
- **Android App (`android-app/`):** Native Kotlin + Jetpack Compose Material 3 app with Android Keystore hardware-backed ECDSA P-256 keys, pinned TLS, CameraX/ZXing QR scanner, optional Biometric/PIN confirmation, Hide IP & MAC privacy mode, automatic LAN -> E2EE Cloud Relay failover, custom adaptive icon, 4×2 Tactical Home Screen Widget, and Quick Settings Wake Tile.
- **Optional LAN Relay (`pc-agent/crates/pcon-wol-relay`):** Tiny authenticated Rust relay for waking over WAN if you run an always-on LAN device (Raspberry Pi, NAS, Linux mini-PC, or OpenWrt router).

---

## Security & Resource Architecture

- **Zero open router ports** for remote control (outbound TLS 1.3 WebSocket to your personal Cloudflare Workers relay, or optional Tailscale mesh VPN)
- **Zero-trust end-to-end encryption (WAN)** — per-device **AES-256-GCM** (with bound AAD) transferred only over pinned local LAN TLS, plus edge HMAC-SHA256 role-separated tokens (`agent:<room>` vs `client:<room>`)
- **Certificate-pinned TLS 1.3 (LAN)** — self-signed ECDSA P-256 leaf cert pinned via SHA-256 fingerprint during QR pairing
- **Hardware-backed asymmetric auth** — Android Keystore ECDSA P-256 private key never leaves the phone; every LAN and relay request signs `METHOD\nPATH\nTIMESTAMP\nNONCE\nSHA256(BODY)`
- **Replay & brute-force protection** — 30-second clock skew window, 60-second rolling nonce deduplication, and per-IP / per-device rate limiting
- **Locked-down Windows Service** — `pcon-agent install` and `pcon-agent update-service` copy `pcon-agent.exe` into `%ProgramData%\PCON\` with strict NTFS ACLs (`SYSTEM` + `Administrators` only), Private-only Windows Firewall rules, and SCM auto-restart crash recovery
- **Ultra-low idle footprint** — capped 2-worker Tokio runtime, on-demand Win32 CPU/RAM telemetry (zero background polling loop when the app is closed), and Cloudflare WebSocket Hibernation with zero-tick idle keepalives (~2–3 MB private RAM, 0.0% idle CPU)
- **Locked-down pairing** — pairing is disabled by default and only opens for 60 seconds (single-use token) when you run `pcon-agent pair` (always blocked over the cloud relay)
- **No command injection surface** — typed Rust enum mapped directly to Win32 power APIs (`InitiateSystemShutdownExW`, `SetSuspendState`, `AbortSystemShutdownW`, `LockWorkStation` / `WTSDisconnectSession`)

See [docs/protocol.md](docs/protocol.md) for the full wire protocol and API specification.

---

## Quick Start (Home Wi-Fi / LAN)

### 1. Build the Windows Agent (Rust)
```powershell
cd pc-agent
cargo test --workspace
cargo build --release --workspace
```
Output binaries:
- `pc-agent\target\release\pcon-agent.exe`
- `pc-agent\target\release\pcon-wol-relay.exe`

### 2. Build the Android App (Kotlin + Jetpack Compose)
```powershell
cd android-app
.\gradlew.bat testDebugUnitTest assembleRelease
```
Output APK (R8-minified, ~2.7 MB):
- `android-app\app\build\outputs\apk\release\app-release.apk`

### 3. Test Safely (`--dry-run`) & Pair
```powershell
.\pc-agent\target\release\pcon-agent.exe run --dry-run --pair-on-start
```
Install `app-debug.apk` on your Android phone, open **PCON**, tap **Pair Windows PC via QR Code**, and scan the QR code printed in PowerShell.

### 4. Install (or Upgrade) as an Auto-Start Windows Service
Stop any `--dry-run` window (`Ctrl+C`), then open **PowerShell as Administrator**:
```powershell
.\pc-agent\target\release\pcon-agent.exe install
.\pc-agent\target\release\pcon-agent.exe pair
```
This copies `pcon-agent.exe` into `%ProgramData%\PCON\pcon-agent.exe`, locks `%ProgramData%\PCON` NTFS ACLs to `SYSTEM` and `Administrators` only, registers `PCONAgent` as an automatic Windows Service with crash auto-recovery (works even at the lock/login screen right after Wake-on-LAN), and adds a Private-profile Windows Firewall rule on TCP `51820`.

Upgrading an already-installed service after rebuilding `pcon-agent.exe` (Admin PowerShell, preserves all keys/devices/relay settings):
```powershell
.\pc-agent\target\release\pcon-agent.exe update-service
```

Manage paired devices or cloud relay anytime:
```powershell
.\pc-agent\target\release\pcon-agent.exe devices list
.\pc-agent\target\release\pcon-agent.exe devices revoke <device_id>
.\pc-agent\target\release\pcon-agent.exe relay status
```

---

## Away From Home (WAN) Setup

### Option A: Built-In Zero-Trust E2EE Cloud Relay *(Recommended — Zero Open Ports, Zero Extra Apps)*
1. Deploy the free Cloudflare Worker in [`cloud-relay/`](cloud-relay/README.md):
   ```powershell
   cd cloud-relay
   npm install
   npx wrangler login
   npx wrangler deploy
   ```
2. Generate a random 256-bit secret and upload it to Cloudflare via stdin:
   ```powershell
   $secret = node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
   Write-Output $secret
   Write-Output $secret | npx wrangler secret put PCON_RELAY_SECRET
   ```
3. Configure your Windows PCON Agent (**Admin PowerShell** if installed as a Windows Service):
   ```powershell
   .\pc-agent\target\release\pcon-agent.exe relay setup --url https://pcon-relay.<your-subdomain>.workers.dev --secret <your-secret>
   Restart-Service PCONAgent
   ```
4. Open **PCON** once on your home Wi-Fi — it automatically syncs the relay URL and your phone's unique AES-256-GCM E2EE key over pinned LAN TLS. When you switch to 4G/5G, PCON automatically connects as **`Online · Relay`**.

### Option B: Direct Tailscale WAN *(Alternative)*
1. Install **Tailscale** (free personal plan) on both your Windows PC and Android phone.
2. In the PCON Android app -> **Settings gear** -> enter your PC's Tailscale IP (`100.x.y.z`) under **Direct WAN / Tailscale IP**.

### Turning ON (Wake) over 4G/5G
- **Option A (Router VPN / Built-in WoL):** Use your router's built-in WireGuard/OpenVPN server or Wake-on-LAN feature if supported.
- **Option B (Router Wake-on-WAN):** Configure DHCP Reservation + Static ARP + DDNS + UDP port forward -> UDP port `9`, then choose **Router Wake-on-WAN** in PCON PC Settings.
- **Option C (Always-On LAN Helper):** Run `pcon-wol-relay` on a Raspberry Pi / NAS / Linux box joined to Tailscale and select **Home Relay** in PCON PC Settings.
