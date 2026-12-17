# PCON — Secure LAN & WAN PC Power Control

Remote power control for your Windows PC from your Android phone: **Wake (WoL), Shutdown, Force Off, Restart, Restart to BIOS/UEFI, Sleep, Hibernate, Lock, and Scheduled Timers**.

- **Windows Agent (`pc-agent/`):** Lightweight Rust Windows Service + CLI (`pcon-agent.exe`), direct Win32 power APIs, TLS 1.3 with pinned leaf certificate, ECDSA P-256 request verification, timestamp + nonce replay protection, mDNS LAN discovery, and 60-second single-use QR pairing.
- **Android App (`android-app/`):** Native Kotlin + Jetpack Compose Material 3 app with Android Keystore hardware-backed ECDSA P-256 keys, pinned TLS, CameraX/ZXing QR scanner, optional Biometric/PIN confirmation, LAN -> WAN automatic failover, custom adaptive icon, and an Android Quick Settings Wake Tile.
- **Optional LAN Relay (`pc-agent/crates/pcon-wol-relay`):** Tiny authenticated Rust relay for waking over WAN if you run an always-on LAN device (Raspberry Pi, NAS, Linux mini-PC, or OpenWrt router).

---

## Security Architecture

- **Zero open router ports** for remote control (Tailscale mesh VPN for WAN)
- **Certificate-pinned TLS 1.3** — self-signed ECDSA P-256 leaf cert pinned via SHA-256 fingerprint during QR pairing
- **Hardware-backed asymmetric auth** — Android Keystore ECDSA P-256 private key never leaves the phone; every request signs `METHOD\nPATH\nTIMESTAMP\nNONCE\nSHA256(BODY)`
- **Replay & brute-force protection** — 30-second clock skew window, 60-second rolling nonce deduplication, and per-IP rate limiting
- **Locked-down pairing** — pairing is disabled by default and only opens for 60 seconds (single-use token) when you run `pcon-agent pair`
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

### 4. Install as an Auto-Start Windows Service
Stop the `--dry-run` window (`Ctrl+C`), then open **PowerShell as Administrator**:
```powershell
.\pc-agent\target\release\pcon-agent.exe install
.\pc-agent\target\release\pcon-agent.exe pair
```
This registers `PCONAgent` as an automatic Windows Service (works even at the lock/login screen right after Wake-on-LAN), adds a Private-profile Windows Firewall rule on TCP `51820`, and locks `%ProgramData%\PCON` NTFS ACLs to `SYSTEM` and `Administrators`.

Manage paired devices anytime:
```powershell
.\pc-agent\target\release\pcon-agent.exe devices list
.\pc-agent\target\release\pcon-agent.exe devices revoke <device_id>
```

---

## Away From Home (WAN) Setup

### Turning OFF / Restart / Sleep / Lock over 4G/5G (Zero Open Router Ports)
1. Install **Tailscale** (free personal plan) on both your Windows PC and Android phone.
2. In the PCON Android app -> **Settings gear** -> enter your PC's Tailscale IP (`100.x.y.z`) under **WAN / Tailscale IP** (or re-pair while Tailscale is running to auto-fill it).
3. PCON tries LAN first on home Wi-Fi and automatically switches to Tailscale when away from home.

### Turning ON (Wake) over 4G/5G
- **Option A (Router VPN / Built-in WoL):** Use your router's built-in WireGuard/OpenVPN server or Wake-on-LAN feature if supported.
- **Option B (Router Wake-on-WAN):** Configure DHCP Reservation + Static ARP + DDNS + UDP port forward -> UDP port `9`, then choose **Router Wake-on-WAN** in PCON PC Settings.
- **Option C (Always-On LAN Helper):** Run `pcon-wol-relay` on a Raspberry Pi / NAS / Linux box joined to Tailscale and select **Home Relay** in PCON PC Settings.
