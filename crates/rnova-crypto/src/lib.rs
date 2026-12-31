// SPDX-License-Identifier: Apache-2.0
//! RemoteNovaDesk Zero-Trust Cryptography Layer.

pub mod audit;
pub mod identity;
pub mod noise_sigma;
pub mod pairing;
pub mod pki;
pub mod vault;

pub use audit::{AuditEntry, AuditLog};
pub use identity::{
    device_id_from_pubkey, host_routing_id, verify_p256_signature, CryptoError, IdentitySigner,
    InMemoryP256Signer, KeyProtectionLevel,
};
pub use noise_sigma::{
    validate_and_pin_sdp, EstablishedNoiseSession, ReplayCache, SigmaClientHandshake,
    SigmaHostHandshake,
};
pub use pairing::{
    generate_assist_code, generate_qr_secret, PairingGate, PairingQr, LOCKOUT_SECS,
    MAX_PAIRING_ATTEMPTS, PAIRING_TTL_SECS,
};
pub use pki::{AllowedHosts, DelegatedCert, HostTrustStore, OwnerRootKey, SignedCrlPayload};
pub use vault::{derive_webauthn_prf_key, EncryptedVault, KdfParams};

#[cfg(test)]
mod tests {
    use super::*;
    use rnova_proto::{format_dtls_fingerprint, CapabilityFlags, DeviceClass, DtlsRole};
    use std::collections::BTreeSet;

    fn now() -> i64 {
        1_767_170_000
    }

    #[test]
    fn full_noise_sigma_handshake_and_dc_confirm() {
        let host_signer = InMemoryP256Signer::generate().unwrap();
        let client_signer = InMemoryP256Signer::generate().unwrap();
        let host_fp = [0x11u8; 32];
        let client_fp = [0x22u8; 32];
        let mut replay = ReplayCache::default();

        let mut client_hs = SigmaClientHandshake::new(client_fp).unwrap();
        let msg1 = client_hs.create_msg1(now()).unwrap();

        let (msg2, host_hs) = SigmaHostHandshake::process_msg1_and_create_msg2(
            &msg1,
            &host_signer,
            None,
            host_fp,
            &mut replay,
            now(),
        )
        .unwrap();

        let (msg3, mut client_sess) = client_hs
            .process_msg2_and_create_msg3(
                &msg2,
                &client_signer,
                None,
                None,
                Some(host_signer.public_key_sec1()),
                now(),
            )
            .unwrap();

        let mut host_sess = host_hs.process_msg3(&msg3, now()).unwrap();

        assert_eq!(client_sess.handshake_hash(), host_sess.handshake_hash());
        assert_eq!(client_sess.peer_dtls_fp(), &host_fp);
        assert_eq!(host_sess.peer_dtls_fp(), &client_fp);

        // Signaling AEAD round-trip
        let sdp = b"v=0\r\na=fingerprint:sha-256 ...\r\n";
        let ct = client_sess.seal_signaling(sdp).unwrap();
        let pt = host_sess.open_signaling(&ct).unwrap();
        assert_eq!(pt, sdp);

        // Post-DTLS channel-binding confirmation MAC
        let c_tag = client_sess.compute_dc_confirm(DtlsRole::Active);
        let h_tag = host_sess.compute_dc_confirm(DtlsRole::Passive);
        host_sess.verify_peer_dc_confirm(&c_tag).unwrap();
        client_sess.verify_peer_dc_confirm(&h_tag).unwrap();
        assert!(host_sess.verify_peer_dc_confirm(&h_tag).is_err());

        // Control-DC AEAD + anti-replay
        let c_pkt = client_sess.seal_control(b"preset=G1").unwrap();
        assert_eq!(host_sess.open_control(&c_pkt).unwrap(), b"preset=G1");
        assert!(host_sess.open_control(&c_pkt).is_err());
    }

    #[test]
    fn attack_replay_msg1_rejected() {
        let host_signer = InMemoryP256Signer::generate().unwrap();
        let mut replay = ReplayCache::default();
        let mut client_hs = SigmaClientHandshake::new([0x22; 32]).unwrap();
        let msg1 = client_hs.create_msg1(now()).unwrap();
        assert!(SigmaHostHandshake::process_msg1_and_create_msg2(
            &msg1,
            &host_signer,
            None,
            [0x11; 32],
            &mut replay,
            now()
        )
        .is_ok());
        // Replay must fail!
        assert!(matches!(
            SigmaHostHandshake::process_msg1_and_create_msg2(
                &msg1,
                &host_signer,
                None,
                [0x11; 32],
                &mut replay,
                now()
            ),
            Err(CryptoError::ReplayDetected(_))
        ));
    }

    #[test]
    fn attack_stale_timestamp_rejected() {
        let host_signer = InMemoryP256Signer::generate().unwrap();
        let mut replay = ReplayCache::default();
        let mut client_hs = SigmaClientHandshake::new([0x22; 32]).unwrap();
        let msg1 = client_hs.create_msg1(now() - 120).unwrap();
        assert!(matches!(
            SigmaHostHandshake::process_msg1_and_create_msg2(
                &msg1,
                &host_signer,
                None,
                [0x11; 32],
                &mut replay,
                now()
            ),
            Err(CryptoError::ReplayDetected(_))
        ));
    }

    #[test]
    fn attack_untrusted_vps_mitm_wrong_host_key_rejected() {
        let real_host = InMemoryP256Signer::generate().unwrap();
        let attacker_host = InMemoryP256Signer::generate().unwrap();
        let client_signer = InMemoryP256Signer::generate().unwrap();
        let mut replay = ReplayCache::default();
        let mut client_hs = SigmaClientHandshake::new([0x22; 32]).unwrap();
        let msg1 = client_hs.create_msg1(now()).unwrap();
        let (msg2, _) = SigmaHostHandshake::process_msg1_and_create_msg2(
            &msg1,
            &attacker_host,
            None,
            [0x99; 32],
            &mut replay,
            now(),
        )
        .unwrap();
        assert!(client_hs
            .process_msg2_and_create_msg3(
                &msg2,
                &client_signer,
                None,
                None,
                Some(real_host.public_key_sec1()),
                now(),
            )
            .is_err());
    }

    #[test]
    fn attack_sdp_pinning_blocks_substitution_smuggling_downgrade_and_actpass() {
        let expected = [0xAAu8; 32];
        let attacker = [0xBBu8; 32];
        let good_sdp = format!(
            "v=0\r\na=fingerprint:sha-256 {}\r\na=setup:passive\r\n",
            format_dtls_fingerprint(&expected)
        );
        validate_and_pin_sdp(&good_sdp, &expected, DtlsRole::Passive, true).unwrap();

        let swapped = format!(
            "v=0\r\na=fingerprint:sha-256 {}\r\na=setup:passive\r\n",
            format_dtls_fingerprint(&attacker)
        );
        assert!(validate_and_pin_sdp(&swapped, &expected, DtlsRole::Passive, true).is_err());

        let smuggled = format!(
            "v=0\r\na=fingerprint:sha-256 {}\r\na=fingerprint:sha-256 {}\r\na=setup:passive\r\n",
            format_dtls_fingerprint(&expected),
            format_dtls_fingerprint(&attacker)
        );
        assert!(validate_and_pin_sdp(&smuggled, &expected, DtlsRole::Passive, true).is_err());

        let sha1 = "v=0\r\na=fingerprint:sha-1 AA:BB:CC\r\na=setup:passive\r\n";
        assert!(validate_and_pin_sdp(sha1, &expected, DtlsRole::Passive, true).is_err());

        let actpass_ans = format!(
            "v=0\r\na=fingerprint:sha-256 {}\r\na=setup:actpass\r\n",
            format_dtls_fingerprint(&expected)
        );
        assert!(validate_and_pin_sdp(&actpass_ans, &expected, DtlsRole::Passive, true).is_err());
    }

    #[test]
    fn fleet_pki_browser_caps_and_crl_anti_rollback() {
        let root = OwnerRootKey::generate().unwrap();
        let host_id = [0x01u8; 16];
        let client_key = InMemoryP256Signer::generate().unwrap();
        let mut store = HostTrustStore::new(host_id, root.public_key_sec1().to_vec());

        // Browser cert with ADMIN MUST be rejected at mint time
        let bad_browser = DelegatedCert {
            version: 1,
            cert_id: 1,
            subject_device_id: device_id_from_pubkey(client_key.public_key_sec1()),
            subject_pubkey_sec1: client_key.public_key_sec1().to_vec(),
            device_class: DeviceClass::BrowserPersistent,
            allowed_hosts: AllowedHosts::List(vec![host_id]),
            capabilities: CapabilityFlags::ADMIN | CapabilityFlags::VIDEO,
            not_before: now() - 10,
            not_after: now() + 3600,
            min_crl_epoch: 0,
        };
        assert!(root.sign_cert(&bad_browser).is_err());

        // Valid browser cert
        let good_browser = DelegatedCert {
            version: 1,
            cert_id: 42,
            subject_device_id: device_id_from_pubkey(client_key.public_key_sec1()),
            subject_pubkey_sec1: client_key.public_key_sec1().to_vec(),
            device_class: DeviceClass::BrowserPersistent,
            allowed_hosts: AllowedHosts::List(vec![host_id]),
            capabilities: CapabilityFlags::VIDEO | CapabilityFlags::INPUT,
            not_before: now() - 10,
            not_after: now() + 3600,
            min_crl_epoch: 1,
        };
        let cert_cose = root.sign_cert(&good_browser).unwrap();

        let crl_v2 = root
            .sign_crl(&SignedCrlPayload {
                owner_id: *root.owner_id(),
                epoch: 2,
                issued_at: now(),
                next_update: now() + 86_400,
                revoked_cert_ids: BTreeSet::new(),
                revoked_pubkeys_sec1: BTreeSet::new(),
            })
            .unwrap();
        let verified = store
            .verify_client_cert(
                &cert_cose,
                client_key.public_key_sec1(),
                Some(&crl_v2),
                now(),
            )
            .unwrap();
        assert_eq!(verified.cert_id, 42);

        // Stale CRL epoch 1 rollback MUST be rejected
        let crl_v1 = root
            .sign_crl(&SignedCrlPayload {
                owner_id: *root.owner_id(),
                epoch: 1,
                issued_at: now() - 100,
                next_update: now() + 86_400,
                revoked_cert_ids: BTreeSet::new(),
                revoked_pubkeys_sec1: BTreeSet::new(),
            })
            .unwrap();
        assert!(store.ingest_crl(&crl_v1).is_err());

        // Revoke cert 42 in epoch 3 via client-stapled CRL
        let mut rev = BTreeSet::new();
        rev.insert(42);
        let crl_v3 = root
            .sign_crl(&SignedCrlPayload {
                owner_id: *root.owner_id(),
                epoch: 3,
                issued_at: now(),
                next_update: now() + 86_400,
                revoked_cert_ids: rev,
                revoked_pubkeys_sec1: BTreeSet::new(),
            })
            .unwrap();
        assert!(store
            .verify_client_cert(
                &cert_cose,
                client_key.public_key_sec1(),
                Some(&crl_v3),
                now()
            )
            .is_err());
    }

    #[test]
    fn pairing_qr_and_lockout_after_three_failures() {
        let secret = generate_qr_secret().unwrap();
        let qr = PairingQr {
            host_id: "deadbeef".into(),
            relay_wss: "wss://signal.example.com/v1/ws".into(),
            secret_b64: secret,
            host_fp_prefix: "AABBCCDD".into(),
            is_assist: true,
        };
        let parsed = PairingQr::parse(&qr.to_uri()).unwrap();
        assert_eq!(parsed, qr);

        let code = generate_assist_code().unwrap();
        let mut gate = PairingGate::new(&code, now(), true);
        assert!(gate.verify_code("WRONG-111", now()).is_err());
        assert!(gate.verify_code("WRONG-222", now()).is_err());
        assert!(gate.verify_code("WRONG-333", now()).is_err());
        // Even the real code MUST fail while locked out!
        assert!(gate.verify_code(&code, now() + 10).is_err());

        let mut gate_ok = PairingGate::new(&code, now(), true);
        gate_ok
            .verify_code(&code.to_lowercase(), now() + 10)
            .unwrap();
        // Single-use: second attempt fails.
        assert!(gate_ok.verify_code(&code, now() + 11).is_err());
    }

    #[test]
    fn e2ee_vault_argon2id_and_webauthn_prf() {
        let secret_payload = br#"{"owner_root":"secret","macs":["AA:BB:CC:DD:EE:FF"]}"#;
        let vault = EncryptedVault::seal(
            "acct-123",
            1,
            "correct horse battery staple",
            KdfParams::for_tests(),
            secret_payload,
        )
        .unwrap();
        assert_eq!(
            vault
                .open("correct horse battery staple")
                .unwrap()
                .as_slice(),
            secret_payload
        );
        assert!(matches!(
            vault.open("wrong passphrase"),
            Err(CryptoError::VaultDecryptFailed)
        ));

        let prf_key = derive_webauthn_prf_key(&[0x77; 32], &[0x33; 16]);
        assert_eq!(prf_key.len(), 32);
    }

    #[test]
    fn audit_log_hash_chain_detects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let signer = InMemoryP256Signer::generate().unwrap();
        let mut log = AuditLog::open(&path).unwrap();
        log.append(
            now(),
            "auth_success",
            serde_json::json!({"cert_id": 7}),
            None,
        )
        .unwrap();
        log.append(
            now() + 5,
            "crl_updated",
            serde_json::json!({"epoch": 2}),
            Some(&signer),
        )
        .unwrap();
        assert_eq!(
            AuditLog::verify_chain(&path, Some(signer.public_key_sec1())).unwrap(),
            2
        );

        // Tamper with the log file and confirm detection
        let contents = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, contents.replace("epoch\":2", "epoch\":9")).unwrap();
        assert!(AuditLog::verify_chain(&path, Some(signer.public_key_sec1())).is_err());
    }
}
