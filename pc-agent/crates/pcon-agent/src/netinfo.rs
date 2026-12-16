use crate::config::AgentConfig;
use network_interface::{Addr, NetworkInterface, NetworkInterfaceConfig};
use pcon_protocol::{format_mac, parse_mac};
use std::net::{Ipv4Addr, UdpSocket};

#[derive(Debug, Clone)]
pub struct DetectedNetworkInfo {
    pub lan_ip: String,
    pub mac: String,
    pub broadcast: String,
    pub wan_host: Option<String>,
}

/// Checks whether an IPv4 address falls inside Tailscale's CGNAT range (100.64.0.0/10).
fn is_tailscale_ip(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 100 && (octets[1] >= 64 && octets[1] <= 127)
}

fn is_usable_lan_ip(ip: Ipv4Addr) -> bool {
    !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified() && !is_tailscale_ip(ip)
}

fn probe_default_outbound_ipv4() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(v4) if is_usable_lan_ip(v4) => Some(v4),
        _ => None,
    }
}

fn compute_broadcast(ip: Ipv4Addr, netmask: Option<Ipv4Addr>) -> Ipv4Addr {
    match netmask {
        Some(mask) => {
            let ip_u32 = u32::from(ip);
            let mask_u32 = u32::from(mask);
            Ipv4Addr::from(ip_u32 | !mask_u32)
        }
        None => {
            let [a, b, c, _] = ip.octets();
            Ipv4Addr::new(a, b, c, 255)
        }
    }
}

pub fn detect_network_info(cfg: &AgentConfig) -> DetectedNetworkInfo {
    let preferred_ip = probe_default_outbound_ipv4();
    let ifaces = NetworkInterface::show().unwrap_or_default();

    let mut chosen_lan_ip: Option<Ipv4Addr> = None;
    let mut chosen_broadcast: Option<Ipv4Addr> = None;
    let mut chosen_mac: Option<String> = None;
    let mut tailscale_ip: Option<Ipv4Addr> = None;

    for iface in &ifaces {
        let normalized_mac = iface
            .mac_addr
            .as_deref()
            .and_then(|m| parse_mac(m).ok())
            .filter(|m| *m != [0u8; 6])
            .map(|m| format_mac(&m));

        for addr in &iface.addr {
            if let Addr::V4(v4) = addr {
                if is_tailscale_ip(v4.ip) && tailscale_ip.is_none() {
                    tailscale_ip = Some(v4.ip);
                }

                if !is_usable_lan_ip(v4.ip) {
                    continue;
                }

                let is_exact_preferred = preferred_ip == Some(v4.ip);
                if is_exact_preferred || chosen_lan_ip.is_none() {
                    chosen_lan_ip = Some(v4.ip);
                    chosen_broadcast = v4
                        .broadcast
                        .or_else(|| Some(compute_broadcast(v4.ip, v4.netmask)));
                    if normalized_mac.is_some() {
                        chosen_mac = normalized_mac.clone();
                    }
                    if is_exact_preferred {
                        // Keep scanning only to discover Tailscale IP if not found yet.
                        break;
                    }
                }
            }
        }
    }

    let lan_ip = cfg
        .lan_ip_override
        .clone()
        .or_else(|| chosen_lan_ip.map(|ip| ip.to_string()))
        .or_else(|| preferred_ip.map(|ip| ip.to_string()))
        .unwrap_or_else(|| "127.0.0.1".to_string());

    let broadcast = cfg
        .broadcast_override
        .clone()
        .or_else(|| chosen_broadcast.map(|ip| ip.to_string()))
        .unwrap_or_else(|| "255.255.255.255".to_string());

    let mac = cfg
        .mac_override
        .clone()
        .and_then(|m| parse_mac(&m).ok().map(|b| format_mac(&b)))
        .or(chosen_mac)
        .unwrap_or_else(|| "00:00:00:00:00:00".to_string());

    let wan_host = cfg
        .wan_host_override
        .clone()
        .or_else(|| tailscale_ip.map(|ip| ip.to_string()));

    DetectedNetworkInfo {
        lan_ip,
        mac,
        broadcast,
        wan_host,
    }
}
