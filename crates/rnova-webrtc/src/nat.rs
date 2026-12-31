// SPDX-License-Identifier: Apache-2.0
//! RFC 5389 / RFC 8489 STUN Binding codec, Two-STUN Symmetric NAT classifier,
//! dual-stack local candidate discovery, and TURN REST credential helpers.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
pub const STUN_BINDING_REQUEST: u16 = 0x0001;
pub const STUN_BINDING_SUCCESS: u16 = 0x0101;
pub const STUN_ATTR_MAPPED_ADDRESS: u16 = 0x0001;
pub const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("WebRTC error: {0}")]
    WebRtc(String),
    #[error("STUN error: {0}")]
    Stun(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] rnova_crypto::CryptoError),
    #[error("protocol error: {0}")]
    Proto(#[from] rnova_proto::ProtoError),
}

/// Classification produced by Two-STUN probing from a single local UDP socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NatType {
    /// Same mapped IP/port matches local address (public IP / static forward / DMZ).
    OpenInternet,
    /// Same external port returned by both STUN servers (hole-punch friendly).
    Cone,
    /// Different external ports returned by two STUN IPs (Symmetric NAT / CGNAT).
    SymmetricCgnat,
    /// No STUN responses received (UDP blocked or offline).
    UdpBlocked,
}

impl NatType {
    pub fn display_label(self) -> &'static str {
        match self {
            NatType::OpenInternet => "Open / Public IP",
            NatType::Cone => "Cone NAT (P2P friendly)",
            NatType::SymmetricCgnat => "Symmetric / CGNAT (use IPv6, UPnP, or TURN)",
            NatType::UdpBlocked => "UDP Blocked (try ICE-TCP or TURNS:443)",
        }
    }
}

/// Encode a minimal 20-byte RFC 8489 STUN Binding Request.
pub fn encode_stun_binding_request(tx_id: [u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes()); // length = 0
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(&tx_id);
    pkt
}

/// Parse a STUN Binding Request, returning its 12-byte transaction ID if valid.
pub fn decode_stun_binding_request(pkt: &[u8]) -> Option<[u8; 12]> {
    if pkt.len() < 20 || pkt.len() > 256 {
        return None;
    }
    let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
    let msg_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let cookie = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if msg_type != STUN_BINDING_REQUEST || cookie != STUN_MAGIC_COOKIE {
        return None;
    }
    if 20 + msg_len > pkt.len() {
        return None;
    }
    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&pkt[8..20]);
    Some(tx_id)
}

/// Encode an RFC 8489 STUN Binding Success Response with `XOR-MAPPED-ADDRESS`.
pub fn encode_stun_binding_response(tx_id: [u8; 12], mapped: SocketAddr) -> Vec<u8> {
    let attr_len: usize = match mapped.ip() {
        IpAddr::V4(_) => 8,
        IpAddr::V6(_) => 20,
    };
    let mut pkt = Vec::with_capacity(20 + 4 + attr_len);
    pkt.extend_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
    pkt.extend_from_slice(&((4 + attr_len) as u16).to_be_bytes());
    pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt.extend_from_slice(&tx_id);

    pkt.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    pkt.extend_from_slice(&(attr_len as u16).to_be_bytes());
    pkt.push(0); // reserved
    let x_port = mapped.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match mapped.ip() {
        IpAddr::V4(v4) => {
            pkt.push(0x01); // IPv4 family
            pkt.extend_from_slice(&x_port.to_be_bytes());
            let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
            let ip_bytes = v4.octets();
            for i in 0..4 {
                pkt.push(ip_bytes[i] ^ cookie_bytes[i]);
            }
        }
        IpAddr::V6(v6) => {
            pkt.push(0x02); // IPv6 family
            pkt.extend_from_slice(&x_port.to_be_bytes());
            let mut mask = [0u8; 16];
            mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..16].copy_from_slice(&tx_id);
            let ip_bytes = v6.octets();
            for i in 0..16 {
                pkt.push(ip_bytes[i] ^ mask[i]);
            }
        }
    }
    pkt
}

/// Decode `XOR-MAPPED-ADDRESS` (or fallback `MAPPED-ADDRESS`) from a STUN Binding Response.
pub fn decode_stun_binding_response(
    pkt: &[u8],
    expected_tx_id: [u8; 12],
) -> Result<SocketAddr, NetError> {
    if pkt.len() < 20 {
        return Err(NetError::Stun("response shorter than 20 bytes".into()));
    }
    let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
    let msg_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let cookie = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if msg_type != STUN_BINDING_SUCCESS || cookie != STUN_MAGIC_COOKIE {
        return Err(NetError::Stun("not a valid STUN Binding Success".into()));
    }
    if pkt[8..20] != expected_tx_id {
        return Err(NetError::Stun("transaction ID mismatch".into()));
    }
    let end = (20 + msg_len).min(pkt.len());
    let mut offset = 20;
    let mut fallback = None;

    while offset + 4 <= end {
        let attr_type = u16::from_be_bytes([pkt[offset], pkt[offset + 1]]);
        let attr_len = u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]) as usize;
        offset += 4;
        if offset + attr_len > end {
            break;
        }
        let val = &pkt[offset..offset + attr_len];
        offset += (attr_len + 3) & !3; // 4-byte padded

        if attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS && val.len() >= 8 {
            let family = val[1];
            let x_port = u16::from_be_bytes([val[2], val[3]]);
            let port = x_port ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            if family == 0x01 && val.len() >= 8 {
                let c = STUN_MAGIC_COOKIE.to_be_bytes();
                let ip = Ipv4Addr::new(val[4] ^ c[0], val[5] ^ c[1], val[6] ^ c[2], val[7] ^ c[3]);
                return Ok(SocketAddr::new(IpAddr::V4(ip), port));
            } else if family == 0x02 && val.len() >= 20 {
                let mut mask = [0u8; 16];
                mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
                mask[4..16].copy_from_slice(&expected_tx_id);
                let mut octets = [0u8; 16];
                for i in 0..16 {
                    octets[i] = val[4 + i] ^ mask[i];
                }
                return Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port));
            }
        } else if attr_type == STUN_ATTR_MAPPED_ADDRESS && val.len() >= 8 {
            let family = val[1];
            let port = u16::from_be_bytes([val[2], val[3]]);
            if family == 0x01 {
                let ip = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
                fallback = Some(SocketAddr::new(IpAddr::V4(ip), port));
            }
        }
    }
    fallback.ok_or_else(|| NetError::Stun("no mapped address attribute found".into()))
}

/// Perform a synchronous single-STUN probe on an existing UDP socket.
pub fn stun_probe(
    sock: &UdpSocket,
    server: SocketAddr,
    timeout: Duration,
) -> Result<SocketAddr, NetError> {
    let mut tx_id = [0u8; 12];
    let r = rand::random::<[u8; 12]>();
    tx_id.copy_from_slice(&r);
    let req = encode_stun_binding_request(tx_id);
    let prev = sock.read_timeout()?;
    sock.set_read_timeout(Some(timeout))?;
    sock.send_to(&req, server)?;
    let mut buf = [0u8; 512];
    let res = sock.recv_from(&mut buf);
    let _ = sock.set_read_timeout(prev);
    let (n, _) = res?;
    decode_stun_binding_response(&buf[..n], tx_id)
}

/// Two-STUN Symmetric NAT classifier from a single local socket.
pub fn detect_nat_type(
    primary: SocketAddr,
    secondary: SocketAddr,
    timeout: Duration,
) -> (NatType, Option<SocketAddr>, Option<SocketAddr>) {
    let sock = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(_) => return (NatType::UdpBlocked, None, None),
    };
    let local = sock.local_addr().ok();
    let r1 = stun_probe(&sock, primary, timeout).ok();
    let r2 = stun_probe(&sock, secondary, timeout).ok();
    let nat = match (r1, r2) {
        (None, None) => NatType::UdpBlocked,
        (Some(a), Some(b)) if a.port() == b.port() => {
            if local.is_some_and(|l| l.ip() == a.ip()) {
                NatType::OpenInternet
            } else {
                NatType::Cone
            }
        }
        (Some(_), Some(_)) => NatType::SymmetricCgnat,
        (Some(_), None) | (None, Some(_)) => NatType::Cone,
    };
    (nat, r1, r2)
}

/// Enumerate usable non-loopback IPv4 and global IPv6 local interface addresses.
pub fn gather_local_ips() -> Vec<IpAddr> {
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for iface in ifaces {
        if iface.is_loopback() {
            continue;
        }
        let ip = iface.ip();
        match ip {
            IpAddr::V4(v4) if !v4.is_link_local() && !v4.is_unspecified() => out.push(ip),
            IpAddr::V6(v6) => {
                // Exclude link-local fe80::/10 and unspecified ::
                let seg0 = v6.segments()[0];
                let is_link_local = (seg0 & 0xffc0) == 0xfe80;
                if !is_link_local && !v6.is_unspecified() {
                    out.push(ip);
                }
            }
            _ => {}
        }
    }
    out
}

/// Time-limited TURN REST credentials compatible with `coturn` (`use-auth-secret`) and `eturnal`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnRestCredentials {
    pub username: String,
    pub credential: String,
    pub ttl_secs: u64,
}

/// Mint HMAC-SHA1 TURN REST credentials (`username = "<unix_expiry>:<session_id>"`).
pub fn mint_turn_rest_credentials(
    shared_secret: &str,
    session_id: &str,
    now_unix: u64,
    ttl_secs: u64,
) -> TurnRestCredentials {
    let expiry = now_unix.saturating_add(ttl_secs);
    let username = format!("{expiry}:{session_id}");
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(shared_secret.as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(username.as_bytes());
    let credential = STANDARD.encode(mac.finalize().into_bytes());
    TurnRestCredentials {
        username,
        credential,
        ttl_secs,
    }
}
