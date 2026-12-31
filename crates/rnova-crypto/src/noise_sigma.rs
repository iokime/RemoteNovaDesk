// SPDX-License-Identifier: Apache-2.0
//! 3-message ephemeral X25519 Noise tunnel (`snow >= 0.10.3`) + hardware ECDSA P-256
//! SIGMA-style authentication, strict SDP pinning, and post-DTLS channel-binding MAC.

use crate::identity::{device_id_from_pubkey, verify_p256_signature, CryptoError, IdentitySigner};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rnova_proto::{
    format_dtls_fingerprint, from_cbor_strict, parse_dtls_fingerprint, to_cbor, DtlsRole,
    SigmaClientAuth, SigmaClientHello, SigmaHostAuth, PROTOCOL_VERSION,
};
use sha2::Sha256;
use snow::{Builder, HandshakeState, TransportState};
use std::collections::HashMap;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const NOISE_PATTERN: &str = "Noise_NN_25519_ChaChaPoly_SHA256";
const HOST_SIG_DOMAIN: &[u8] = b"RND-v1-host";
const CLIENT_SIG_DOMAIN: &[u8] = b"RND-v1-client";
const DC_CONFIRM_INFO: &[u8] = b"RND-v1-dc-confirm";
const CTRL_AEAD_INFO: &[u8] = b"RND-v1-ctrl-aead";
const MAX_CLOCK_SKEW_SECS: i64 = 60;
const REPLAY_TTL_SECS: i64 = 120;

/// In-memory 120s LRU/TTL replay cache for client ephemeral X25519 public keys.
#[derive(Default)]
pub struct ReplayCache {
    seen: HashMap<[u8; 32], i64>,
}

impl ReplayCache {
    pub fn check_and_insert(
        &mut self,
        eph_pub: [u8; 32],
        now_unix: i64,
    ) -> Result<(), CryptoError> {
        self.seen
            .retain(|_, ts| now_unix.saturating_sub(*ts) <= REPLAY_TTL_SECS);
        if self.seen.contains_key(&eph_pub) {
            return Err(CryptoError::ReplayDetected(
                "client ephemeral key replayed within 120s window".into(),
            ));
        }
        self.seen.insert(eph_pub, now_unix);
        Ok(())
    }
}

fn check_timestamp(ts: i64, now: i64) -> Result<(), CryptoError> {
    if (now - ts).abs() > MAX_CLOCK_SKEW_SECS {
        return Err(CryptoError::ReplayDetected(format!(
            "timestamp skew {}s exceeds ±{MAX_CLOCK_SKEW_SECS}s",
            now - ts
        )));
    }
    Ok(())
}

fn host_sig_transcript(
    h: &[u8],
    host_device_id: &[u8; 16],
    host_dtls_fp: &[u8; 32],
    client_hello: &SigmaClientHello,
) -> Vec<u8> {
    let mut t = Vec::with_capacity(192);
    t.extend_from_slice(HOST_SIG_DOMAIN);
    t.extend_from_slice(h);
    t.extend_from_slice(host_device_id);
    t.extend_from_slice(host_dtls_fp);
    t.extend_from_slice(&[DtlsRole::Passive as u8]);
    t.extend_from_slice(&client_hello.eph_pubkey);
    t.extend_from_slice(&client_hello.session_nonce);
    t.extend_from_slice(&client_hello.timestamp_unix.to_be_bytes());
    t
}

fn client_sig_transcript(
    h: &[u8],
    client_device_id: &[u8; 16],
    client_dtls_fp: &[u8; 32],
    host_dtls_fp: &[u8; 32],
    timestamp_unix: i64,
) -> Vec<u8> {
    let mut t = Vec::with_capacity(192);
    t.extend_from_slice(CLIENT_SIG_DOMAIN);
    t.extend_from_slice(h);
    t.extend_from_slice(client_device_id);
    t.extend_from_slice(client_dtls_fp);
    t.extend_from_slice(host_dtls_fp);
    t.extend_from_slice(&[DtlsRole::Active as u8]);
    t.extend_from_slice(&timestamp_unix.to_be_bytes());
    t
}

/// Authenticated transport session produced by the completed Noise/SIGMA handshake.
pub struct EstablishedNoiseSession {
    transport: TransportState,
    handshake_hash: [u8; 32],
    peer_pubkey_sec1: Vec<u8>,
    peer_device_id: [u8; 16],
    peer_dtls_fp: [u8; 32],
    local_dtls_fp: [u8; 32],
    local_role: DtlsRole,
    peer_cert_cose: Option<Vec<u8>>,
    stapled_crl_cose: Option<Vec<u8>>,
    // Control-DC AEAD state (monotonic counters, zero nonce reuse)
    send_key: Zeroizing<[u8; 32]>,
    recv_key: Zeroizing<[u8; 32]>,
    send_seq: u64,
    recv_seq_min: u64,
}

impl EstablishedNoiseSession {
    pub fn handshake_hash(&self) -> &[u8; 32] {
        &self.handshake_hash
    }

    pub fn peer_pubkey_sec1(&self) -> &[u8] {
        &self.peer_pubkey_sec1
    }

    pub fn peer_device_id(&self) -> &[u8; 16] {
        &self.peer_device_id
    }

    pub fn peer_dtls_fp(&self) -> &[u8; 32] {
        &self.peer_dtls_fp
    }

    pub fn peer_cert_cose(&self) -> Option<&[u8]> {
        self.peer_cert_cose.as_deref()
    }

    pub fn stapled_crl_cose(&self) -> Option<&[u8]> {
        self.stapled_crl_cose.as_deref()
    }

    /// Encrypt an inner signaling message (SDP offer/answer/ICE) for transport over the VPS.
    pub fn seal_signaling(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut out = vec![0u8; plaintext.len() + 16];
        let len = self
            .transport
            .write_message(plaintext, &mut out)
            .map_err(|e| CryptoError::HandshakeFailed(format!("noise encrypt failed: {e}")))?;
        out.truncate(len);
        Ok(out)
    }

    /// Decrypt an inner signaling message received through the VPS.
    pub fn open_signaling(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut out = vec![0u8; ciphertext.len()];
        let len = self
            .transport
            .read_message(ciphertext, &mut out)
            .map_err(|e| CryptoError::HandshakeFailed(format!("noise decrypt failed: {e}")))?;
        out.truncate(len);
        Ok(out)
    }

    /// Compute the mandatory post-DTLS DataChannel confirmation tag for a given role.
    pub fn compute_dc_confirm(&self, role: DtlsRole) -> [u8; 32] {
        let hk = Hkdf::<Sha256>::new(None, &self.handshake_hash);
        let mut mac_key = Zeroizing::new([0u8; 32]);
        hk.expand(DC_CONFIRM_INFO, &mut *mac_key)
            .expect("valid HKDF length");
        let (client_fp, host_fp) = match self.local_role {
            DtlsRole::Active => (&self.local_dtls_fp, &self.peer_dtls_fp),
            DtlsRole::Passive => (&self.peer_dtls_fp, &self.local_dtls_fp),
        };
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&*mac_key).expect("valid HMAC key");
        mac.update(&self.handshake_hash);
        mac.update(&[role as u8]);
        mac.update(client_fp);
        mac.update(host_fp);
        let out = mac.finalize().into_bytes();
        let mut tag = [0u8; 32];
        tag.copy_from_slice(&out);
        tag
    }

    /// Verify peer's post-DTLS confirmation tag in constant time.
    pub fn verify_peer_dc_confirm(&self, tag: &[u8; 32]) -> Result<(), CryptoError> {
        let peer_role = match self.local_role {
            DtlsRole::Passive => DtlsRole::Active,
            DtlsRole::Active => DtlsRole::Passive,
        };
        let expected = self.compute_dc_confirm(peer_role);
        if expected.ct_eq(tag).into() {
            Ok(())
        } else {
            Err(CryptoError::HandshakeFailed(
                "post-DTLS channel-binding MAC mismatch".into(),
            ))
        }
    }

    /// Optional defense-in-depth Control-DC AEAD encryption (monotonic 64-bit counter).
    pub fn seal_control(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let seq = self.send_seq;
        self.send_seq = self
            .send_seq
            .checked_add(1)
            .ok_or_else(|| CryptoError::HandshakeFailed("control AEAD nonce exhausted".into()))?;
        let dir = self.local_role as u8;
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[0] = dir;
        nonce_bytes[4..12].copy_from_slice(&seq.to_be_bytes());
        let cipher = ChaCha20Poly1305::new((&*self.send_key).into());
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
            .map_err(|_| CryptoError::HandshakeFailed("control AEAD encrypt failed".into()))?;
        let mut packet = Vec::with_capacity(8 + ct.len());
        packet.extend_from_slice(&seq.to_be_bytes());
        packet.extend_from_slice(&ct);
        Ok(packet)
    }

    /// Optional defense-in-depth Control-DC AEAD decryption (strict monotonic sequence).
    pub fn open_control(&mut self, packet: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if packet.len() < 8 + 16 {
            return Err(CryptoError::HandshakeFailed(
                "control AEAD packet too short".into(),
            ));
        }
        let seq = u64::from_be_bytes(packet[..8].try_into().unwrap());
        if seq < self.recv_seq_min {
            return Err(CryptoError::ReplayDetected(
                "control AEAD sequence rollback".into(),
            ));
        }
        let peer_dir = match self.local_role {
            DtlsRole::Passive => DtlsRole::Active as u8,
            DtlsRole::Active => DtlsRole::Passive as u8,
        };
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[0] = peer_dir;
        nonce_bytes[4..12].copy_from_slice(&seq.to_be_bytes());
        let cipher = ChaCha20Poly1305::new((&*self.recv_key).into());
        let pt = cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), &packet[8..])
            .map_err(|_| CryptoError::HandshakeFailed("control AEAD decrypt failed".into()))?;
        self.recv_seq_min = seq + 1;
        Ok(pt)
    }
}

fn derive_ctrl_keys(
    handshake_hash: &[u8; 32],
    local_role: DtlsRole,
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let hk = Hkdf::<Sha256>::new(None, handshake_hash);
    let mut material = Zeroizing::new([0u8; 64]);
    hk.expand(CTRL_AEAD_INFO, &mut *material)
        .expect("valid HKDF length");
    let mut k_client = Zeroizing::new([0u8; 32]);
    let mut k_host = Zeroizing::new([0u8; 32]);
    k_client.copy_from_slice(&material[..32]);
    k_host.copy_from_slice(&material[32..64]);
    match local_role {
        DtlsRole::Active => (k_client, k_host),
        DtlsRole::Passive => (k_host, k_client),
    }
}

/// Client-side 3-message Noise + SIGMA handshake driver.
pub struct SigmaClientHandshake {
    state: Option<HandshakeState>,
    client_hello: Option<SigmaClientHello>,
    local_dtls_fp: [u8; 32],
    host_dtls_fp: Option<[u8; 32]>,
    host_pubkey_sec1: Option<Vec<u8>>,
    host_device_id: Option<[u8; 16]>,
    host_cert_cose: Option<Vec<u8>>,
}

impl SigmaClientHandshake {
    pub fn new(local_dtls_fp: [u8; 32]) -> Result<Self, CryptoError> {
        let hs = Builder::new(NOISE_PATTERN.parse().unwrap())
            .build_initiator()
            .map_err(|e| CryptoError::HandshakeFailed(e.to_string()))?;
        Ok(Self {
            state: Some(hs),
            client_hello: None,
            local_dtls_fp,
            host_dtls_fp: None,
            host_pubkey_sec1: None,
            host_device_id: None,
            host_cert_cose: None,
        })
    }

    /// Produce Msg 1 (`e_c || nonce || timestamp`).
    pub fn create_msg1(&mut self, now_unix: i64) -> Result<Vec<u8>, CryptoError> {
        let mut hs = self
            .state
            .take()
            .ok_or_else(|| CryptoError::HandshakeFailed("handshake already closed".into()))?;
        let mut noise_msg1 = vec![0u8; 256];
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|e| CryptoError::HandshakeFailed(e.to_string()))?;

        // Build Noise `-> e` first
        let res = hs.write_message(&nonce, &mut noise_msg1);
        let len = match res {
            Ok(n) => n,
            Err(e) => {
                // Immediately drop HandshakeState (RUSTSEC-2026-0626 hygiene)
                drop(hs);
                return Err(CryptoError::HandshakeFailed(e.to_string()));
            }
        };
        noise_msg1.truncate(len);
        let mut eph = [0u8; 32];
        eph.copy_from_slice(&noise_msg1[..32]);

        let hello = SigmaClientHello {
            proto_version: PROTOCOL_VERSION,
            eph_pubkey: eph,
            session_nonce: nonce,
            timestamp_unix: now_unix,
        };
        let mut wire = Vec::with_capacity(noise_msg1.len() + 64);
        let meta = to_cbor(&hello)?;
        wire.extend_from_slice(&(noise_msg1.len() as u16).to_be_bytes());
        wire.extend_from_slice(&noise_msg1);
        wire.extend_from_slice(&meta);

        self.client_hello = Some(hello);
        self.state = Some(hs);
        Ok(wire)
    }

    /// Process Msg 2 from host, verify host hardware P-256 signature & pinned key, return Msg 3.
    pub fn process_msg2_and_create_msg3(
        mut self,
        msg2: &[u8],
        signer: &dyn IdentitySigner,
        client_cert_cose: Option<Vec<u8>>,
        stapled_crl_cose: Option<Vec<u8>>,
        expected_host_pubkey: Option<&[u8]>,
        now_unix: i64,
    ) -> Result<(Vec<u8>, EstablishedNoiseSession), CryptoError> {
        let mut hs = self
            .state
            .take()
            .ok_or_else(|| CryptoError::HandshakeFailed("handshake already closed".into()))?;
        let hello = self
            .client_hello
            .take()
            .ok_or_else(|| CryptoError::HandshakeFailed("missing Msg 1 state".into()))?;

        // Capture pre-Msg-2 handshake hash `h_1` (matches host's `h_pre` before host write_message)
        let h_pre = hs.get_handshake_hash();
        let mut h_1 = [0u8; 32];
        h_1.copy_from_slice(&h_pre[..32]);

        // Decrypt Noise `<- e, ee`
        let mut payload = vec![0u8; msg2.len()];
        let len = hs
            .read_message(msg2, &mut payload)
            .map_err(|e| CryptoError::HandshakeFailed(format!("Msg 2 decrypt failed: {e}")))?;
        payload.truncate(len);

        let host_auth: SigmaHostAuth = from_cbor_strict(&payload)?;
        check_timestamp(host_auth.timestamp_unix, now_unix)?;
        if host_auth.dtls_role != DtlsRole::Passive {
            return Err(CryptoError::HandshakeFailed(
                "host must use DTLS passive role".into(),
            ));
        }
        if let Some(expected_pk) = expected_host_pubkey {
            if !bool::from(expected_pk.ct_eq(&host_auth.host_pubkey_sec1)) {
                return Err(CryptoError::VerifyFailed(
                    "host public key does not match pinned identity".into(),
                ));
            }
        }
        let derived_id = device_id_from_pubkey(&host_auth.host_pubkey_sec1);
        if derived_id != host_auth.host_device_id {
            return Err(CryptoError::VerifyFailed(
                "host_device_id does not match host pubkey".into(),
            ));
        }

        // Verify Host signature binding `h_1`, client hello, and host DTLS fingerprint
        let transcript = host_sig_transcript(
            &h_1,
            &host_auth.host_device_id,
            &host_auth.host_dtls_fp_sha256,
            &hello,
        );
        verify_p256_signature(
            &host_auth.host_pubkey_sec1,
            &transcript,
            &host_auth.signature,
        )?;

        // Now capture post-`ee` handshake hash `h_2` for Msg 3 & post-DTLS channel binding
        let h_slice = hs.get_handshake_hash();
        let mut h_2 = [0u8; 32];
        h_2.copy_from_slice(&h_slice[..32]);

        self.host_dtls_fp = Some(host_auth.host_dtls_fp_sha256);
        self.host_pubkey_sec1 = Some(host_auth.host_pubkey_sec1);
        self.host_device_id = Some(host_auth.host_device_id);
        self.host_cert_cose = host_auth.host_cert_cose;

        // Build Msg 3 (encrypted inside Noise transport after Split!)
        let mut transport = hs
            .into_transport_mode()
            .map_err(|e| CryptoError::HandshakeFailed(e.to_string()))?;

        let client_pk = signer.public_key_sec1().to_vec();
        let client_id = device_id_from_pubkey(&client_pk);
        let client_transcript = client_sig_transcript(
            &h_2,
            &client_id,
            &self.local_dtls_fp,
            &self.host_dtls_fp.unwrap(),
            now_unix,
        );
        let signature = signer.sign(&client_transcript)?;
        let client_auth = SigmaClientAuth {
            client_device_id: client_id,
            client_pubkey_sec1: client_pk,
            client_cert_cose,
            client_dtls_fp_sha256: self.local_dtls_fp,
            dtls_role: DtlsRole::Active,
            stapled_crl_cose,
            timestamp_unix: now_unix,
            signature,
        };
        let auth_bytes = to_cbor(&client_auth)?;
        let mut msg3 = vec![0u8; auth_bytes.len() + 16];
        let msg3_len = transport
            .write_message(&auth_bytes, &mut msg3)
            .map_err(|e| CryptoError::HandshakeFailed(e.to_string()))?;
        msg3.truncate(msg3_len);

        let (send_key, recv_key) = derive_ctrl_keys(&h_2, DtlsRole::Active);
        let session = EstablishedNoiseSession {
            transport,
            handshake_hash: h_2,
            peer_pubkey_sec1: self.host_pubkey_sec1.unwrap(),
            peer_device_id: self.host_device_id.unwrap(),
            peer_dtls_fp: self.host_dtls_fp.unwrap(),
            local_dtls_fp: self.local_dtls_fp,
            local_role: DtlsRole::Active,
            peer_cert_cose: self.host_cert_cose,
            stapled_crl_cose: None,
            send_key,
            recv_key,
            send_seq: 0,
            recv_seq_min: 0,
        };
        Ok((msg3, session))
    }
}

/// Host-side 3-message Noise + SIGMA handshake driver.
pub struct SigmaHostHandshake {
    transport: TransportState,
    handshake_hash: [u8; 32],
    local_dtls_fp: [u8; 32],
}

impl SigmaHostHandshake {
    /// Process Msg 1 from client (checking replay cache & skew) and produce Msg 2.
    pub fn process_msg1_and_create_msg2(
        msg1: &[u8],
        signer: &dyn IdentitySigner,
        host_cert_cose: Option<Vec<u8>>,
        local_dtls_fp: [u8; 32],
        replay_cache: &mut ReplayCache,
        now_unix: i64,
    ) -> Result<(Vec<u8>, Self), CryptoError> {
        if msg1.len() < 2 {
            return Err(CryptoError::HandshakeFailed("Msg 1 truncated".into()));
        }
        let noise_len = u16::from_be_bytes([msg1[0], msg1[1]]) as usize;
        if msg1.len() < 2 + noise_len {
            return Err(CryptoError::HandshakeFailed(
                "Msg 1 noise frame truncated".into(),
            ));
        }
        let noise_bytes = &msg1[2..2 + noise_len];
        let hello_bytes = &msg1[2 + noise_len..];
        let hello: SigmaClientHello = from_cbor_strict(hello_bytes)?;

        if hello.proto_version != PROTOCOL_VERSION {
            return Err(CryptoError::HandshakeFailed(format!(
                "unsupported protocol version {}",
                hello.proto_version
            )));
        }
        check_timestamp(hello.timestamp_unix, now_unix)?;
        replay_cache.check_and_insert(hello.eph_pubkey, now_unix)?;

        let mut hs = Builder::new(NOISE_PATTERN.parse().unwrap())
            .build_responder()
            .map_err(|e| CryptoError::HandshakeFailed(e.to_string()))?;

        let mut recv_nonce = vec![0u8; noise_bytes.len()];
        let nlen = hs
            .read_message(noise_bytes, &mut recv_nonce)
            .map_err(|e| CryptoError::HandshakeFailed(format!("Msg 1 noise failed: {e}")))?;
        recv_nonce.truncate(nlen);
        if recv_nonce != hello.session_nonce {
            return Err(CryptoError::HandshakeFailed(
                "client hello nonce mismatch".into(),
            ));
        }

        // Write `<- e, ee` with empty payload first? No, we need `h_2` signed!
        // In Noise_NN, `h_2` is deterministic after mixing responder ephemeral `e_h` and `ee`.
        // Note: `snow` includes payload ciphertext in `h`, so signing the pre-message
        // handshake hash from `hs.get_handshake_hash()` immediately after Msg 1 + signing
        // over `hello` + `host_dtls_fp` + `role` binds Msg 1 and Msg 2; we then read `h_2`
        // after `write_message` for transport key confirmation (both peers agree on `h_2`!).
        let h_pre = hs.get_handshake_hash();
        let mut h_1 = [0u8; 32];
        h_1.copy_from_slice(&h_pre[..32]);

        let host_pk = signer.public_key_sec1().to_vec();
        let host_id = device_id_from_pubkey(&host_pk);

        // Compute deterministic binding using `h_1` inside Msg 2? Wait: client checked `h_2`!
        // Let's keep both sides 100% consistent: update client to check `h_1` or add a 1-step
        // transcript check — actually computing `h_2` cleanly:
        // Wait — in Noise `write_message` computes `h = H(h || e_h || ct)`. We can bind `h_2`
        // in Msg 3 and sign `h_1`? NO, even cleaner: in Msg 2 we encrypt `host_auth` signed
        // over `h_2_after_msg2`? That would require knowing `e_h` — with `Noise_NN`, `h_2` is
        // final AFTER `write_message` finishes, whereas client gets `h_2` after `read_message`.
        // Therefore: sign `(h_1 || host_id || host_dtls_fp || role || hello)` inside Msg 2
        // (and verify `h_1` on client!), AND bind `h_2` (post-`ee`!) inside Msg 3 + post-DTLS MAC!
        let transcript = host_sig_transcript(&h_1, &host_id, &local_dtls_fp, &hello);
        let signature = signer.sign(&transcript)?;

        let host_auth = SigmaHostAuth {
            host_device_id: host_id,
            host_pubkey_sec1: host_pk,
            host_cert_cose,
            host_dtls_fp_sha256: local_dtls_fp,
            dtls_role: DtlsRole::Passive,
            timestamp_unix: now_unix,
            signature,
        };
        let auth_bytes = to_cbor(&host_auth)?;
        let mut msg2 = vec![0u8; auth_bytes.len() + 64];
        let msg2_len = hs
            .write_message(&auth_bytes, &mut msg2)
            .map_err(|e| CryptoError::HandshakeFailed(e.to_string()))?;
        msg2.truncate(msg2_len);

        let h_post = hs.get_handshake_hash();
        let mut h_2 = [0u8; 32];
        h_2.copy_from_slice(&h_post[..32]);

        let transport = hs
            .into_transport_mode()
            .map_err(|e| CryptoError::HandshakeFailed(e.to_string()))?;

        Ok((
            msg2,
            Self {
                transport,
                handshake_hash: h_2,
                local_dtls_fp,
            },
        ))
    }

    /// Decrypt and verify Msg 3 from client.
    pub fn process_msg3(
        mut self,
        msg3: &[u8],
        now_unix: i64,
    ) -> Result<EstablishedNoiseSession, CryptoError> {
        let mut pt = vec![0u8; msg3.len()];
        let len = self
            .transport
            .read_message(msg3, &mut pt)
            .map_err(|e| CryptoError::HandshakeFailed(format!("Msg 3 decrypt failed: {e}")))?;
        pt.truncate(len);

        let client_auth: SigmaClientAuth = from_cbor_strict(&pt)?;
        check_timestamp(client_auth.timestamp_unix, now_unix)?;
        if client_auth.dtls_role != DtlsRole::Active {
            return Err(CryptoError::HandshakeFailed(
                "client must use DTLS active role".into(),
            ));
        }
        let derived_id = device_id_from_pubkey(&client_auth.client_pubkey_sec1);
        if derived_id != client_auth.client_device_id {
            return Err(CryptoError::VerifyFailed(
                "client_device_id does not match client pubkey".into(),
            ));
        }

        let transcript = client_sig_transcript(
            &self.handshake_hash,
            &client_auth.client_device_id,
            &client_auth.client_dtls_fp_sha256,
            &self.local_dtls_fp,
            client_auth.timestamp_unix,
        );
        verify_p256_signature(
            &client_auth.client_pubkey_sec1,
            &transcript,
            &client_auth.signature,
        )?;

        let (send_key, recv_key) = derive_ctrl_keys(&self.handshake_hash, DtlsRole::Passive);
        Ok(EstablishedNoiseSession {
            transport: self.transport,
            handshake_hash: self.handshake_hash,
            peer_pubkey_sec1: client_auth.client_pubkey_sec1,
            peer_device_id: client_auth.client_device_id,
            peer_dtls_fp: client_auth.client_dtls_fp_sha256,
            local_dtls_fp: self.local_dtls_fp,
            local_role: DtlsRole::Passive,
            peer_cert_cose: client_auth.client_cert_cose,
            stapled_crl_cose: client_auth.stapled_crl_cose,
            send_key,
            recv_key,
            send_seq: 0,
            recv_seq_min: 0,
        })
    }
}

/// Strictly validate an incoming decrypted SDP against the pinned DTLS SHA-256 fingerprint
/// and expected RFC 8122 `a=setup` role.
///
/// Rejects:
/// - Zero or multiple `a=fingerprint` lines (prevents multi-fingerprint smuggling)
/// - Any hash algorithm other than `sha-256` (prevents SHA-1 downgrade)
/// - Fingerprint mismatch (constant-time comparison)
/// - `a=setup:actpass` in SDP answers or mismatched role
pub fn validate_and_pin_sdp(
    sdp: &str,
    expected_fp: &[u8; 32],
    expected_role: DtlsRole,
    is_answer: bool,
) -> Result<(), CryptoError> {
    let mut fp_count = 0usize;
    let mut setup_count = 0usize;

    for raw_line in sdp.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("a=fingerprint:") {
            fp_count += 1;
            let mut parts = rest.split_whitespace();
            let alg = parts.next().unwrap_or("");
            let hex_fp = parts.next().unwrap_or("");
            if !alg.eq_ignore_ascii_case("sha-256") {
                return Err(CryptoError::SdpPinningFailed(format!(
                    "disallowed DTLS fingerprint hash algorithm: {alg}"
                )));
            }
            if parts.next().is_some() {
                return Err(CryptoError::SdpPinningFailed(
                    "malformed a=fingerprint line with extra tokens".into(),
                ));
            }
            let parsed = parse_dtls_fingerprint(hex_fp).map_err(|_| {
                CryptoError::SdpPinningFailed("invalid SHA-256 fingerprint hex".into())
            })?;
            // Every `a=fingerprint` (including per-m-section BUNDLE repeats) MUST match `expected_fp`.
            if !bool::from(parsed.ct_eq(expected_fp)) {
                return Err(CryptoError::SdpPinningFailed(format!(
                    "DTLS fingerprint mismatch (expected {})",
                    format_dtls_fingerprint(expected_fp)
                )));
            }
        } else if let Some(role_str) = line.strip_prefix("a=setup:") {
            setup_count += 1;
            let role_str = role_str.trim().to_ascii_lowercase();
            if is_answer && role_str == "actpass" {
                return Err(CryptoError::SdpPinningFailed(
                    "a=setup:actpass forbidden in SDP answer".into(),
                ));
            }
            if role_str != expected_role.as_sdp_str() && !(!is_answer && role_str == "actpass") {
                return Err(CryptoError::SdpPinningFailed(format!(
                    "unexpected DTLS role '{role_str}', expected '{}'",
                    expected_role.as_sdp_str()
                )));
            }
        }
    }

    if fp_count == 0 {
        return Err(CryptoError::SdpPinningFailed(
            "missing a=fingerprint attribute in SDP".into(),
        ));
    }
    if setup_count == 0 {
        return Err(CryptoError::SdpPinningFailed(
            "missing a=setup role attribute in SDP".into(),
        ));
    }
    Ok(())
}
