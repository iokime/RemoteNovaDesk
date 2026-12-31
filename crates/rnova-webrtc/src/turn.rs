// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust RFC 5766 TURN UDP client (long-term credential auth, Allocate,
//! CreatePermission, Send/Data Indications, Refresh) with zero new dependencies.
//! Includes a minimal clean-room RFC 1321 MD5 for `key = MD5(username:realm:password)`.

use crate::nat::{decode_stun_binding_response, NetError, STUN_MAGIC_COOKIE};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

const TURN_ALLOCATE_REQUEST: u16 = 0x0003;
const TURN_ALLOCATE_SUCCESS: u16 = 0x0103;
const TURN_ALLOCATE_ERROR: u16 = 0x0113;
const TURN_REFRESH_REQUEST: u16 = 0x0004;
const TURN_CREATE_PERMISSION_REQUEST: u16 = 0x0008;
const TURN_SEND_INDICATION: u16 = 0x0016;
const TURN_DATA_INDICATION: u16 = 0x0017;

const ATTR_USERNAME: u16 = 0x0006;
const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
const ATTR_ERROR_CODE: u16 = 0x0009;
const ATTR_LIFETIME: u16 = 0x000D;
const ATTR_XOR_PEER_ADDRESS: u16 = 0x0012;
const ATTR_DATA: u16 = 0x0013;
const ATTR_REALM: u16 = 0x0014;
const ATTR_NONCE: u16 = 0x0015;
const ATTR_XOR_RELAYED_ADDRESS: u16 = 0x0016;
const ATTR_REQUESTED_TRANSPORT: u16 = 0x0019;

/// BYO-TURN server configuration (works with `coturn`, `eturnal`, Cloudflare Realtime TURN).
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct TurnConfig {
    /// `host:port` (e.g. `turn.example.com:3478`).
    pub server: String,
    pub username: String,
    pub credential: String,
    /// Optional `use-auth-secret` shared secret for HMAC-SHA1 TURN REST credential minting.
    #[serde(default)]
    pub shared_secret: Option<String>,
}

/// Active RFC 5766 TURN UDP relay allocation.
pub struct TurnAllocation {
    pub server: SocketAddr,
    pub relayed_addr: SocketAddr,
    pub lifetime_secs: u32,
    username: String,
    realm: String,
    nonce: String,
    key: [u8; 16],
    permitted_ips: HashSet<IpAddr>,
    last_refresh: Instant,
}

impl TurnAllocation {
    /// Allocate a UDP relay address on the configured TURN server.
    pub fn allocate(
        sock: &UdpSocket,
        cfg: &TurnConfig,
        timeout: Duration,
    ) -> Result<Self, NetError> {
        let server = cfg.server.trim().to_socket_addrs()?.next().ok_or_else(|| {
            NetError::Stun(format!("cannot resolve TURN server '{}'", cfg.server))
        })?;

        let (username, password) = if let Some(ref secret) = cfg.shared_secret {
            if !secret.is_empty() {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let creds = crate::nat::mint_turn_rest_credentials(secret, "rnova", now, 3600);
                (creds.username, creds.credential)
            } else {
                (cfg.username.clone(), cfg.credential.clone())
            }
        } else {
            (cfg.username.clone(), cfg.credential.clone())
        };

        let prev_timeout = sock.read_timeout().ok().flatten();
        sock.set_read_timeout(Some(timeout))?;

        let res = (|| -> Result<Self, NetError> {
            // 1. Unauthenticated Allocate to obtain REALM and NONCE (expect 401)
            let tx1 = random_tx_id();
            let req1 = build_stun_msg(
                TURN_ALLOCATE_REQUEST,
                tx1,
                &[(ATTR_REQUESTED_TRANSPORT, &[17, 0, 0, 0])], // UDP = 17
                None,
            );
            sock.send_to(&req1, server)?;
            let mut buf = [0u8; 1500];
            let (n1, _) = sock.recv_from(&mut buf)?;
            let resp1 = &buf[..n1];
            let msg_type1 = u16::from_be_bytes([resp1[0], resp1[1]]);
            if msg_type1 == TURN_ALLOCATE_SUCCESS {
                let relayed =
                    parse_xor_addr_attr(resp1, ATTR_XOR_RELAYED_ADDRESS).ok_or_else(|| {
                        NetError::Stun("TURN Allocate missing XOR-RELAYED-ADDRESS".into())
                    })?;
                let lifetime = parse_lifetime(resp1).unwrap_or(600);
                return Ok(Self {
                    server,
                    relayed_addr: relayed,
                    lifetime_secs: lifetime,
                    username,
                    realm: String::new(),
                    nonce: String::new(),
                    key: [0u8; 16],
                    permitted_ips: HashSet::new(),
                    last_refresh: Instant::now(),
                });
            }
            if msg_type1 != TURN_ALLOCATE_ERROR {
                return Err(NetError::Stun(format!(
                    "unexpected TURN Allocate response 0x{msg_type1:04x}"
                )));
            }
            let realm = parse_string_attr(resp1, ATTR_REALM)
                .ok_or_else(|| NetError::Stun("TURN 401 missing REALM".into()))?;
            let nonce = parse_string_attr(resp1, ATTR_NONCE)
                .ok_or_else(|| NetError::Stun("TURN 401 missing NONCE".into()))?;

            // RFC 5766 long-term credential key: MD5(username:realm:password)
            let key = md5_digest(format!("{username}:{realm}:{password}").as_bytes());

            // 2. Authenticated Allocate with MESSAGE-INTEGRITY
            let tx2 = random_tx_id();
            let req2 = build_stun_msg(
                TURN_ALLOCATE_REQUEST,
                tx2,
                &[
                    (ATTR_REQUESTED_TRANSPORT, &[17, 0, 0, 0]),
                    (ATTR_USERNAME, username.as_bytes()),
                    (ATTR_REALM, realm.as_bytes()),
                    (ATTR_NONCE, nonce.as_bytes()),
                ],
                Some(&key),
            );
            sock.send_to(&req2, server)?;
            let (n2, _) = sock.recv_from(&mut buf)?;
            let resp2 = &buf[..n2];
            let msg_type2 = u16::from_be_bytes([resp2[0], resp2[1]]);
            if msg_type2 != TURN_ALLOCATE_SUCCESS {
                let code = parse_error_code(resp2).unwrap_or(0);
                return Err(NetError::Stun(format!(
                    "TURN Allocate failed (msg=0x{msg_type2:04x}, code={code})"
                )));
            }
            let relayed =
                parse_xor_addr_attr(resp2, ATTR_XOR_RELAYED_ADDRESS).ok_or_else(|| {
                    NetError::Stun("TURN Allocate missing XOR-RELAYED-ADDRESS".into())
                })?;
            let lifetime = parse_lifetime(resp2).unwrap_or(600);
            Ok(Self {
                server,
                relayed_addr: relayed,
                lifetime_secs: lifetime,
                username,
                realm,
                nonce,
                key,
                permitted_ips: HashSet::new(),
                last_refresh: Instant::now(),
            })
        })();

        let _ = sock.set_read_timeout(prev_timeout);
        res
    }

    /// Install a TURN permission for `peer_ip` so packets from that peer are relayed to us.
    pub fn create_permission(&mut self, sock: &UdpSocket, peer_ip: IpAddr) -> Result<(), NetError> {
        if self.permitted_ips.contains(&peer_ip) {
            return Ok(());
        }
        let tx = random_tx_id();
        let xpa = encode_xor_addr(SocketAddr::new(peer_ip, 0), tx);
        let msg = if self.realm.is_empty() {
            build_stun_msg(
                TURN_CREATE_PERMISSION_REQUEST,
                tx,
                &[(ATTR_XOR_PEER_ADDRESS, &xpa)],
                None,
            )
        } else {
            build_stun_msg(
                TURN_CREATE_PERMISSION_REQUEST,
                tx,
                &[
                    (ATTR_XOR_PEER_ADDRESS, &xpa),
                    (ATTR_USERNAME, self.username.as_bytes()),
                    (ATTR_REALM, self.realm.as_bytes()),
                    (ATTR_NONCE, self.nonce.as_bytes()),
                ],
                Some(&self.key),
            )
        };
        sock.send_to(&msg, self.server)?;
        self.permitted_ips.insert(peer_ip);
        Ok(())
    }

    /// Refresh the TURN allocation when half of its lifetime has elapsed.
    pub fn refresh_if_needed(&mut self, sock: &UdpSocket) {
        let half = Duration::from_secs((self.lifetime_secs / 2).max(60) as u64);
        if self.last_refresh.elapsed() < half {
            return;
        }
        let tx = random_tx_id();
        let life_bytes = self.lifetime_secs.to_be_bytes();
        let msg = if self.realm.is_empty() {
            build_stun_msg(
                TURN_REFRESH_REQUEST,
                tx,
                &[(ATTR_LIFETIME, &life_bytes)],
                None,
            )
        } else {
            build_stun_msg(
                TURN_REFRESH_REQUEST,
                tx,
                &[
                    (ATTR_LIFETIME, &life_bytes),
                    (ATTR_USERNAME, self.username.as_bytes()),
                    (ATTR_REALM, self.realm.as_bytes()),
                    (ATTR_NONCE, self.nonce.as_bytes()),
                ],
                Some(&self.key),
            )
        };
        let _ = sock.send_to(&msg, self.server);
        self.last_refresh = Instant::now();
    }

    /// Wrap outgoing UDP payload into a TURN `Send Indication` (`0x0016`).
    pub fn send_indication(
        sock: &UdpSocket,
        server: SocketAddr,
        peer: SocketAddr,
        data: &[u8],
    ) -> Result<(), NetError> {
        let pkt = encode_send_indication(peer, data, random_tx_id());
        sock.send_to(&pkt, server)?;
        Ok(())
    }

    /// Unwrap an incoming TURN `Data Indication` (`0x0017`) into `(peer_addr, payload)`.
    pub fn unwrap_data_indication(pkt: &[u8]) -> Option<(SocketAddr, &[u8])> {
        if pkt.len() < 20 {
            return None;
        }
        let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
        let cookie = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
        if msg_type != TURN_DATA_INDICATION || cookie != STUN_MAGIC_COOKIE {
            return None;
        }
        let msg_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if 20 + msg_len > pkt.len() {
            return None;
        }
        let mut tx = [0u8; 12];
        tx.copy_from_slice(&pkt[8..20]);

        let mut peer = None;
        let mut data = None;
        let mut off = 20;
        let end = 20 + msg_len;
        while off + 4 <= end {
            let attr_type = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
            let attr_len = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]) as usize;
            let val_start = off + 4;
            let val_end = val_start + attr_len;
            if val_end > end {
                break;
            }
            let val = &pkt[val_start..val_end];
            if attr_type == ATTR_XOR_PEER_ADDRESS {
                peer = decode_xor_addr(val, tx);
            } else if attr_type == ATTR_DATA {
                data = Some(val);
            }
            let pad = (4 - (attr_len % 4)) % 4;
            off = val_end + pad;
        }
        Some((peer?, data?))
    }
}

/// Encode a TURN `Send Indication` (`0x0016`) carrying `XOR-PEER-ADDRESS` and `DATA`.
pub fn encode_send_indication(peer: SocketAddr, data: &[u8], tx_id: [u8; 12]) -> Vec<u8> {
    let xpa = encode_xor_addr(peer, tx_id);
    build_stun_msg(
        TURN_SEND_INDICATION,
        tx_id,
        &[(ATTR_XOR_PEER_ADDRESS, &xpa), (ATTR_DATA, data)],
        None,
    )
}

/// Encode a TURN `Data Indication` (`0x0017`) (also used in loopback unit tests).
pub fn encode_data_indication(peer: SocketAddr, data: &[u8], tx_id: [u8; 12]) -> Vec<u8> {
    let xpa = encode_xor_addr(peer, tx_id);
    build_stun_msg(
        TURN_DATA_INDICATION,
        tx_id,
        &[(ATTR_XOR_PEER_ADDRESS, &xpa), (ATTR_DATA, data)],
        None,
    )
}

fn random_tx_id() -> [u8; 12] {
    let mut tx = [0u8; 12];
    let _ = getrandom::fill(&mut tx);
    tx
}

fn build_stun_msg(
    msg_type: u16,
    tx_id: [u8; 12],
    attrs: &[(u16, &[u8])],
    integrity_key: Option<&[u8]>,
) -> Vec<u8> {
    let mut body = Vec::new();
    for &(ty, val) in attrs {
        body.extend_from_slice(&ty.to_be_bytes());
        body.extend_from_slice(&(val.len() as u16).to_be_bytes());
        body.extend_from_slice(val);
        let pad = (4 - (val.len() % 4)) % 4;
        body.resize(body.len() + pad, 0);
    }

    let mut pkt =
        Vec::with_capacity(20 + body.len() + if integrity_key.is_some() { 24 } else { 0 });
    pkt.extend_from_slice(&msg_type.to_be_bytes());
    let total_len = body.len() + if integrity_key.is_some() { 24 } else { 0 };
    pkt.extend_from_slice(&(total_len as u16).to_be_bytes());
    pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt.extend_from_slice(&tx_id);
    pkt.extend_from_slice(&body);

    if let Some(key) = integrity_key {
        let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("HMAC key");
        mac.update(&pkt);
        let tag = mac.finalize().into_bytes();
        pkt.extend_from_slice(&ATTR_MESSAGE_INTEGRITY.to_be_bytes());
        pkt.extend_from_slice(&20u16.to_be_bytes());
        pkt.extend_from_slice(&tag);
    }
    pkt
}

fn encode_xor_addr(addr: SocketAddr, tx_id: [u8; 12]) -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    out.push(0); // reserved
    let x_port = addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&x_port.to_be_bytes());
            let c = STUN_MAGIC_COOKIE.to_be_bytes();
            let ip = v4.octets();
            for i in 0..4 {
                out.push(ip[i] ^ c[i]);
            }
        }
        IpAddr::V6(v6) => {
            out.push(0x02);
            out.extend_from_slice(&x_port.to_be_bytes());
            let mut mask = [0u8; 16];
            mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..16].copy_from_slice(&tx_id);
            let ip = v6.octets();
            for i in 0..16 {
                out.push(ip[i] ^ mask[i]);
            }
        }
    }
    out
}

fn decode_xor_addr(val: &[u8], tx_id: [u8; 12]) -> Option<SocketAddr> {
    if val.len() < 8 {
        return None;
    }
    let family = val[1];
    let x_port = u16::from_be_bytes([val[2], val[3]]);
    let port = x_port ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    if family == 0x01 && val.len() >= 8 {
        let c = STUN_MAGIC_COOKIE.to_be_bytes();
        let ip = Ipv4Addr::new(val[4] ^ c[0], val[5] ^ c[1], val[6] ^ c[2], val[7] ^ c[3]);
        Some(SocketAddr::new(IpAddr::V4(ip), port))
    } else if family == 0x02 && val.len() >= 20 {
        let mut mask = [0u8; 16];
        mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        mask[4..16].copy_from_slice(&tx_id);
        let mut ip = [0u8; 16];
        for i in 0..16 {
            ip[i] = val[4 + i] ^ mask[i];
        }
        Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port))
    } else {
        None
    }
}

fn parse_attr(pkt: &[u8], target: u16) -> Option<&[u8]> {
    if pkt.len() < 20 {
        return None;
    }
    let msg_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let end = (20 + msg_len).min(pkt.len());
    let mut off = 20;
    while off + 4 <= end {
        let ty = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let len = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]) as usize;
        let vs = off + 4;
        let ve = vs + len;
        if ve > end {
            break;
        }
        if ty == target {
            return Some(&pkt[vs..ve]);
        }
        let pad = (4 - (len % 4)) % 4;
        off = ve + pad;
    }
    None
}

fn parse_string_attr(pkt: &[u8], target: u16) -> Option<String> {
    String::from_utf8(parse_attr(pkt, target)?.to_vec()).ok()
}

fn parse_xor_addr_attr(pkt: &[u8], target: u16) -> Option<SocketAddr> {
    if pkt.len() < 20 {
        return None;
    }
    let mut tx = [0u8; 12];
    tx.copy_from_slice(&pkt[8..20]);
    decode_xor_addr(parse_attr(pkt, target)?, tx)
}

fn parse_lifetime(pkt: &[u8]) -> Option<u32> {
    let v = parse_attr(pkt, ATTR_LIFETIME)?;
    if v.len() >= 4 {
        Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
    } else {
        None
    }
}

fn parse_error_code(pkt: &[u8]) -> Option<u16> {
    let v = parse_attr(pkt, ATTR_ERROR_CODE)?;
    if v.len() >= 4 {
        Some((v[2] as u16) * 100 + (v[3] as u16))
    } else {
        None
    }
}

/// Silence unused import lint when referencing `decode_stun_binding_response` in docs.
#[allow(dead_code)]
fn _check_stun_reexport() {
    let _ = decode_stun_binding_response;
}

/// Minimal clean-room RFC 1321 MD5 (used solely for RFC 5766 TURN `MD5(user:realm:pass)` key).
pub fn md5_digest(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut data = input.to_vec();
    data.push(0x80);
    while (data.len() % 64) != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_le_bytes());

    for chunk in data.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_rfc1321_vectors() {
        let to_hex = |b: [u8; 16]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(to_hex(md5_digest(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(
            to_hex(md5_digest(b"abc")),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            to_hex(md5_digest(b"message digest")),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
    }

    #[test]
    fn turn_indication_and_xor_addr_roundtrip() {
        let tx = [0x11u8; 12];
        let v4: SocketAddr = "198.51.100.25:49152".parse().unwrap();
        let xpa4 = encode_xor_addr(v4, tx);
        assert_eq!(decode_xor_addr(&xpa4, tx).unwrap(), v4);

        let v6: SocketAddr = "[2001:db8::99]:51000".parse().unwrap();
        let xpa6 = encode_xor_addr(v6, tx);
        assert_eq!(decode_xor_addr(&xpa6, tx).unwrap(), v6);

        let data = b"SRTP-FRAME-PAYLOAD";
        let ind = encode_data_indication(v4, data, tx);
        let (peer, payload) = TurnAllocation::unwrap_data_indication(&ind).unwrap();
        assert_eq!(peer, v4);
        assert_eq!(payload, data);

        let send_ind = encode_send_indication(v6, data, tx);
        assert_eq!(
            u16::from_be_bytes([send_ind[0], send_ind[1]]),
            TURN_SEND_INDICATION
        );
    }
}
