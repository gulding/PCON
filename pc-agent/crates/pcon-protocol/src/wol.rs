use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum WolError {
    #[error("invalid MAC address format: {0}")]
    InvalidMac(String),
    #[error("UDP send error: {0}")]
    Io(#[from] std::io::Error),
}

/// Parses MAC addresses in `AA:BB:CC:DD:EE:FF`, `AA-BB-CC-DD-EE-FF`, or `AABBCCDDEEFF` formats.
pub fn parse_mac(mac: &str) -> Result<[u8; 6], WolError> {
    let cleaned: String = mac
        .trim()
        .chars()
        .filter(|c| *c != ':' && *c != '-' && *c != '.')
        .collect();

    if cleaned.len() != 12 {
        return Err(WolError::InvalidMac(mac.to_string()));
    }

    let bytes = hex::decode(&cleaned).map_err(|_| WolError::InvalidMac(mac.to_string()))?;
    let mut arr = [0u8; 6];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

pub fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Builds a standard 102-byte Wake-on-LAN Magic Packet (6x 0xFF + 16x MAC).
pub fn build_magic_packet(mac: [u8; 6]) -> [u8; 102] {
    let mut packet = [0u8; 102];
    packet[..6].fill(0xFF);
    for i in 0..16 {
        let offset = 6 + i * 6;
        packet[offset..offset + 6].copy_from_slice(&mac);
    }
    packet
}

/// Sends a Wake-on-LAN Magic Packet via UDP broadcast.
pub fn send_magic_packet(
    mac: [u8; 6],
    broadcast: Ipv4Addr,
    port: u16,
) -> Result<(), WolError> {
    let packet = build_magic_packet(mac);
    let socket = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?;
    socket.set_broadcast(true)?;
    let target = SocketAddrV4::new(broadcast, port);
    for _ in 0..3 {
        socket.send_to(&packet, target)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_various_mac_formats() {
        let expected = [0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33];
        assert_eq!(parse_mac("aa:bb:cc:11:22:33").unwrap(), expected);
        assert_eq!(parse_mac("AA-BB-CC-11-22-33").unwrap(), expected);
        assert_eq!(parse_mac("aabbcc112233").unwrap(), expected);
        assert_eq!(format_mac(&expected), "AA:BB:CC:11:22:33");
        assert!(parse_mac("not-a-mac").is_err());
    }

    #[test]
    fn builds_valid_102_byte_magic_packet() {
        let mac = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
        let pkt = build_magic_packet(mac);
        assert_eq!(pkt.len(), 102);
        assert_eq!(&pkt[..6], &[0xFF; 6]);
        for i in 0..16 {
            assert_eq!(&pkt[6 + i * 6..6 + (i + 1) * 6], &mac);
        }
    }
}
