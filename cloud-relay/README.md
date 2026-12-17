# PCON Zero-Trust E2EE Cloud Relay (Cloudflare Workers)

A tiny, blind Cloudflare Worker + SQLite Durable Object relay that lets the PCON Android app control your Windows PC from 4G/5G with **zero open router ports** and **zero third-party VPN apps**.

- **100% Free Tier Friendly:** Uses Cloudflare Durable Objects with **WebSocket Hibernation** and `setWebSocketAutoResponse("ping", "pong")` — zero compute duration burn while idle 24/7.
- **Zero-Trust Security:**
  - Every request is gated at Cloudflare's edge with per-room HMAC-SHA256 tokens (`agent:<roomId>` vs `client:<roomId>`) before touching a Durable Object.
  - All payloads and responses are end-to-end encrypted with per-device **AES-256-GCM** keys shared only over your local LAN.
  - Every command inside the encrypted envelope is still signed by your phone's **Android Keystore ECDSA P-256** hardware key with a 30s timestamp and single-use nonce.

## Deploy in 60 Seconds

```powershell
cd cloud-relay
npm install
npx wrangler login
npx wrangler deploy
```

Generate a random 64-hex-character secret and upload it to Cloudflare:

```powershell
# Generate a 256-bit random secret (works in Windows PowerShell 5.1 and PowerShell 7):
$secret = node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
Write-Output $secret

# Upload it to your Cloudflare Worker directly via stdin (avoids Windows PowerShell paste issues):
Write-Output $secret | npx wrangler secret put PCON_RELAY_SECRET
```

Then connect your Windows PCON Agent (**Admin PowerShell** if installed as a Windows Service — using `$env:PCON_RELAY_SECRET` keeps the secret out of PowerShell command history):

```powershell
$env:PCON_RELAY_SECRET = $secret
C:\ProgramData\PCON\pcon-agent.exe relay setup --url https://pcon-relay.<your-subdomain>.workers.dev
Remove-Item Env:PCON_RELAY_SECRET
Restart-Service PCONAgent
```
*(If running in foreground mode instead of as a Windows Service, use `..\pc-agent\target\release\pcon-agent.exe`.)*

Finally, open the **PCON** app once on your home Wi-Fi — it automatically syncs the relay URL and per-device AES-256-GCM key over pinned LAN TLS. Turn off Wi-Fi and test on 4G/5G!
