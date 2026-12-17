package com.pcon.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

@Composable
fun SetupGuideDialog(onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("PCON Setup & WAN Guide") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                GuideSection(
                    title = "1. Start PCON Agent on Windows",
                    body = "• Test safely first: pcon-agent run --dry-run --pair-on-start\n" +
                        "• For daily use (Admin PowerShell): pcon-agent install\n" +
                        "• Pair phone anytime: pcon-agent pair"
                )
                GuideSection(
                    title = "2. Windows Wake-on-LAN Checklist",
                    body = "• BIOS/UEFI: Enable Wake on LAN / Power On by PCI-E (disable ErP Ready if WoL fails).\n" +
                        "• Device Manager -> Ethernet Adapter -> Power Management: enable 'Allow this device to wake' + 'Only allow magic packet'.\n" +
                        "• Control Panel -> Power Options: Disable 'Turn on fast startup' so WoL works after full Shutdown."
                )
                GuideSection(
                    title = "3. Control Away From Home (Zero-Trust Cloud Relay)",
                    body = "• Zero open router ports and zero extra VPN apps.\n" +
                        "• Deploy the free Cloudflare Worker in cloud-relay/ (`npx wrangler deploy`) and run `pcon-agent relay setup --url <url> --secret <secret>` on Windows.\n" +
                        "• Open PCON once on home Wi-Fi to auto-sync your per-device AES-256-GCM key over LAN. On 4G/5G, PCON automatically switches to Online · Relay!\n" +
                        "• Optional alternative: Tailscale IP (100.x.y.z) is also supported under Direct WAN IP in PC Settings."
                )
                GuideSection(
                    title = "4. Turning PC ON Away From Home",
                    body = "• Open your router admin page (typically 192.168.0.1 or 192.168.1.1).\n" +
                        "• Check for a built-in VPN Server (WireGuard/OpenVPN) or Wake-on-LAN feature.\n" +
                        "• Or configure DHCP Reservation + Static ARP + DDNS + UDP port forward to port 9, then select 'Router Wake-on-WAN' in PCON PC Settings."
                )
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("Got it")
            }
        }
    )
}

@Composable
private fun GuideSection(title: String, body: String) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(
            text = title,
            style = MaterialTheme.typography.titleSmall,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.primary
        )
        Text(
            text = body,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}
