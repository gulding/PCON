# PCON — Secure LAN & WAN PC Power Control

Remote power control and live telemetry for your Windows PC from your Android phone — with **zero open router ports**, **zero third-party VPN apps**, and **hardware-backed end-to-end security**.

```text
                       Direct LAN (Pinned TLS 1.3 + Hardware ECDSA P-256)
┌──────────────────┐ ────────────────────────────────────────────────────────▶ ┌──────────────────────┐
│  Android PCON    │                                                           │  Windows pcon-agent  │
│  App & Widget    │ ──(HTTPS + AES-256-GCM E2EE)──▶ Cloudflare Relay ◀──WSS── │  (Locked Service)    │
└──────────────────┘         Away From Home / 4G / 5G (0 open ports)           └──────────────────────┘
```

---

## Features

- **Full Power Control:** Wake (WoL), Shutdown, Force Off, Restart, Restart to BIOS/UEFI, Sleep, Hibernate, Lock, and cancellable Scheduled Timers (15m / 30m / 1h / 2h / custom).
- **Live Telemetry & Tactical UI:** Real-time CPU % & RAM bars, live 1-second monotonic uptime & countdown tickers, draggable **Slide-to-Shutdown** (`Graceful | Force`), optional **Biometric/PIN** confirmation, and **Hide IP & MAC** privacy mode (with 5-second tap-to-peek).
- **Home Screen & Quick Settings:** 4×2 dark Tactical Home Screen Widget (live status, CPU/RAM bars, 1-tap Wake / Sleep / 30m Timer / 10s Cancelable Shutdown) plus an Android Quick Settings Wake Tile.
- **Automatic LAN → Cloud Relay Failover:** Uses direct local LAN on home Wi-Fi and seamlessly switches to your personal **Zero-Trust E2EE Cloudflare Relay** (`Online · Relay`) on 4G/5G — auto-synced over LAN with zero manual key entry.
- **Ultra-Light PC Service:** Runs as an ACL-locked Windows Service (`%ProgramData%\PCON\pcon-agent.exe`) with a capped 2-worker Tokio runtime, on-demand Win32 telemetry (zero background polling when idle), and Cloudflare WebSocket Hibernation (`~2–3 MB` private RAM, `0.0%` idle CPU).

---

## Project Layout

| Directory | Description |
| :--- | :--- |
| [`pc-agent/`](pc-agent/) | Rust workspace: `pcon-protocol` (wire models, ECDSA/AES-GCM crypto, WoL), `pcon-agent` (Windows Service + CLI), and `pcon-wol-relay` (optional always-on LAN WoL helper). |
| [`cloud-relay/`](cloud-relay/) | Free-tier Cloudflare Worker + SQLite Durable Object (`PconRoom`) using WebSocket Hibernation and edge HMAC-SHA256 auth. |
| [`android-app/`](android-app/) | Native Kotlin + Jetpack Compose Material 3 Android app (`com.pcon.app`), 4×2 Tactical Widget, and Quick Settings Tile. |
| [`docs/protocol.md`](docs/protocol.md) | Full wire protocol, cryptographic specification, API endpoints, and Windows Wake-on-LAN BIOS/OS checklist. |

---

## Security Architecture

- **Zero open router ports:** `pcon-agent` maintains an outbound TLS 1.3 WebSocket to your personal Cloudflare Worker; your router exposes nothing to internet scanners and works behind CGNAT.
- **Edge token gating:** Cloudflare rejects unauthorized traffic (`401`) at the edge via constant-time `HMAC-SHA256(PCON_RELAY_SECRET, "{role}:{room_id}")` (`agent` vs `client` roles) before waking any Durable Object.
- **Zero-trust E2EE (WAN):** Every relay request and response is encrypted end-to-end with a per-device **AES-256-GCM** key (random 96-bit IV + bound AAD `pcon-relay-v1|{req|res}|{room_id}|{req_id}|{device_id}`) transferred **only over pinned local LAN TLS**. Cloudflare only sees opaque ciphertext.
- **Certificate-pinned TLS 1.3 (LAN):** First-run self-signed ECDSA P-256 leaf cert pinned via SHA-256 fingerprint during QR pairing.
- **Hardware-backed auth & anti-replay:** Android Keystore ECDSA P-256 private key never leaves the phone; every LAN and relay request signs `METHOD\nPATH\nTIMESTAMP\nNONCE\nSHA256(BODY)` with a 30s clock window, 60s single-use nonce cache, and per-IP / per-device rate limiting.
- **Locked-down Windows Service:** `install` and `update-service` copy `pcon-agent.exe` into `%ProgramData%\PCON\` with strict NTFS ACLs (`SYSTEM` + `Administrators` only), Private-profile-only Windows Firewall rules (blocked on Public Wi-Fi), and SCM auto-restart crash recovery.
- **Strict endpoint allowlist & no shell injection:** Pairing (`pcon-agent pair`, 60s single-use token) and relay key sync are hard-blocked (`403`) over the cloud relay. Power actions map typed Rust enums directly to Win32 APIs (`InitiateSystemShutdownExW`, `SetSuspendState`, `AbortSystemShutdownW`, `LockWorkStation` / `WTSDisconnectSession`).

---

## Prerequisites

- **Windows Agent:** Rust **1.85+** (`edition = "2024"`, Windows GNU or MSVC linker)
- **Android App:** **JDK 17+** and **Android SDK 36** (`compileSdk = 36`, configured via `android-app/local.properties`)
- **Cloud Relay (optional WAN):** **Node.js 18+** and a free Cloudflare account (`npx wrangler`)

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

*(Signing note: `assembleRelease` signs with your local `~/.android/debug.keystore` for zero-setup sideloading so in-place APK upgrades keep your paired PCs and Android Keystore keys. Rebuilding on a different machine requires copying that keystore or re-pairing once.)*

### 3. Test Safely (`--dry-run`) & Pair
```powershell
.\pc-agent\target\release\pcon-agent.exe run --dry-run --pair-on-start
```
Install `app-release.apk` on your Android phone, open **PCON**, tap **Pair Windows PC via QR Code**, and scan the QR code printed in PowerShell.

### 4. Install (or Upgrade) as an Auto-Start Windows Service
Stop any `--dry-run` window (`Ctrl+C`), then open **PowerShell as Administrator**:
```powershell
.\pc-agent\target\release\pcon-agent.exe install
C:\ProgramData\PCON\pcon-agent.exe pair
```
This copies `pcon-agent.exe` into `C:\ProgramData\PCON\pcon-agent.exe`, locks `C:\ProgramData\PCON` NTFS ACLs to `SYSTEM` and `Administrators` only, registers `PCONAgent` as an automatic Windows Service with crash auto-recovery (works even at the lock/login screen right after Wake-on-LAN), and adds a Private-profile Windows Firewall rule on TCP `51820`.

After rebuilding `pcon-agent.exe`, upgrade the installed service in-place (**Admin PowerShell**, preserves all paired phones, TLS keys, and relay settings):
```powershell
.\pc-agent\target\release\pcon-agent.exe update-service
```

Manage paired devices, relay status, or uninstall anytime (**Admin PowerShell** — required because `C:\ProgramData\PCON` is locked to `SYSTEM` and `Administrators`):
```powershell
C:\ProgramData\PCON\pcon-agent.exe info
C:\ProgramData\PCON\pcon-agent.exe devices list
C:\ProgramData\PCON\pcon-agent.exe devices revoke <device_id>
C:\ProgramData\PCON\pcon-agent.exe relay status
C:\ProgramData\PCON\pcon-agent.exe relay disable
C:\ProgramData\PCON\pcon-agent.exe uninstall
C:\ProgramData\PCON\pcon-agent.exe wol AA:BB:CC:DD:EE:FF --broadcast 192.168.1.255
```

---

## Away From Home (WAN) Setup

### Zero-Trust E2EE Cloud Relay *(Free Tier, Zero Open Ports, Zero Extra Apps)*
Handles **live status, timers, Lock, Sleep, Hibernate, Restart, and Shutdown** over 4G/5G whenever your PC is online (for waking a fully powered-off PC remotely, see *Turning ON (Wake) Over 4G/5G* below).

1. Deploy the Cloudflare Worker in [`cloud-relay/`](cloud-relay/README.md):
   ```powershell
   cd cloud-relay
   npm install
   npx wrangler login
   npx wrangler deploy
   ```
2. Generate a random 256-bit secret and upload it to Cloudflare via stdin:
   ```powershell
   $secret = node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
   Write-Output $secret | npx wrangler secret put PCON_RELAY_SECRET
   Write-Output $secret
   ```
3. Link your Windows `PCONAgent` service (**Admin PowerShell** — setting `PCON_RELAY_SECRET` as a temporary env var avoids saving the secret in PowerShell command history; `--secret <value>` also works):
   ```powershell
   $env:PCON_RELAY_SECRET = "<paste-secret>"
   C:\ProgramData\PCON\pcon-agent.exe relay setup --url https://pcon-relay.<your-subdomain>.workers.dev
   Remove-Item Env:PCON_RELAY_SECRET
   Restart-Service PCONAgent
   ```
4. Open **PCON** once on your home Wi-Fi — it automatically syncs the relay URL and your phone's unique AES-256-GCM key over pinned LAN TLS. When you switch to 4G/5G, PCON automatically connects as **`Online · Relay`**.

*(Alternative: if you already run Tailscale, you can skip the Cloud Relay and enter your PC's `100.x.y.z` IP under **Direct WAN / Tailscale IP** in PC Settings.)*

### Turning ON (Wake) Over 4G/5G
Wake-on-LAN works out of the box on home Wi-Fi (see the BIOS/Windows checklist in [docs/protocol.md](docs/protocol.md)). Because Windows is not running when your PC is powered off, waking a powered-off PC from 4G/5G requires one of:
- **Router VPN / Built-in WoL:** Use your router's built-in WireGuard/OpenVPN server or Wake-on-LAN page.
- **Router Wake-on-WAN:** Configure DHCP Reservation + Static ARP + DDNS + UDP forward → port `9`, then select **Router Wake-on-WAN** in PCON PC Settings.
- **Always-On LAN Helper:** Run `pcon-wol-relay` on a low-power LAN device (Raspberry Pi / NAS / OpenWrt router) and select **Home Relay** in PCON PC Settings.
