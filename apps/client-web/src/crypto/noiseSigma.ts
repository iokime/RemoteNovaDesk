// SPDX-License-Identifier: Apache-2.0
/**
 * Wire-compatible TypeScript `Noise_NN_25519_ChaChaPoly_SHA256` + ECDSA P-256 SIGMA
 * handshake and HKDF-SHA256 channel-binding post-DTLS confirmation MAC
 * (byte-for-byte parity with Rust `crates/rnova-crypto/src/noise_sigma.rs`).
 */

import { chacha20poly1305 } from "@noble/ciphers/chacha";
import { x25519 } from "@noble/curves/ed25519";
import { p256 } from "@noble/curves/p256";
import { blake3 } from "@noble/hashes/blake3";
import { hkdf } from "@noble/hashes/hkdf";
import { hmac } from "@noble/hashes/hmac";
import { sha256 } from "@noble/hashes/sha256";
import { concatBytes } from "@noble/hashes/utils";
import { decodeCborStrict, encodeCbor } from "./cbor";
import type { DeviceIdentity } from "./keystore";

const NOISE_PROTOCOL_NAME = new TextEncoder().encode("Noise_NN_25519_ChaChaPoly_SHA256");
const HOST_SIG_DOMAIN = new TextEncoder().encode("RND-v1-host");
const CLIENT_SIG_DOMAIN = new TextEncoder().encode("RND-v1-client");
const DC_CONFIRM_INFO = new TextEncoder().encode("RND-v1-dc-confirm");
const PROTOCOL_VERSION = 1;
const MAX_CLOCK_SKEW_SECS = 60;

// NIST P-256 curve order n and n/2 for low-S normalization
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const P256_HALF_N = P256_N >> 1n;

function noiseNonce(n: bigint): Uint8Array {
  const out = new Uint8Array(12);
  new DataView(out.buffer).setBigUint64(4, n, true);
  return out;
}

function hkdf2(chainingKey: Uint8Array, ikm: Uint8Array): [Uint8Array, Uint8Array] {
  const okm = hkdf(sha256, ikm, chainingKey, new Uint8Array(0), 64);
  return [okm.slice(0, 32), okm.slice(32, 64)];
}

function i64BeBytes(val: number): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigInt64(0, BigInt(Math.trunc(val)), false);
  return out;
}

function bytesToBigInt(b: Uint8Array): bigint {
  let n = 0n;
  for (const byte of b) n = (n << 8n) | BigInt(byte);
  return n;
}

function bigIntTo32Bytes(n: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let v = n;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function cborBytesToU8(v: unknown, label: string): Uint8Array {
  if (v instanceof Uint8Array) return v;
  if (Array.isArray(v)) return Uint8Array.from(v as number[]);
  throw new Error(`expected CBOR bytes/array for ${label}`);
}

export function constantTimeEq(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** Derive 16-byte device routing ID using BLAKE3 (matches Rust `device_id_from_pubkey`). */
export function deviceIdFromPubkey(pubkeySec1: Uint8Array): Uint8Array {
  return blake3(pubkeySec1, { dkLen: 32 }).slice(0, 16);
}

/** Uncompress a 33-byte SEC1 P-256 public key into 65-byte uncompressed format. */
export function uncompressP256Point(sec1: Uint8Array): Uint8Array {
  if (sec1.length === 65 && sec1[0] === 0x04) return sec1;
  return p256.ProjectivePoint.fromHex(sec1).toRawBytes(false);
}

/** Normalize a 64-byte IEEE P1363 ECDSA P-256 signature (`r || s`) to canonical low-S. */
export function normalizeP256LowS(sig64: Uint8Array): Uint8Array {
  if (sig64.length !== 64) throw new Error("expected 64-byte P-256 signature");
  const r = sig64.slice(0, 32);
  const s = bytesToBigInt(sig64.slice(32, 64));
  const lowS = s > P256_HALF_N ? P256_N - s : s;
  return concatBytes(r, bigIntTo32Bytes(lowS));
}

export function isP256LowS(sig64: Uint8Array): boolean {
  if (sig64.length !== 64) return false;
  return bytesToBigInt(sig64.slice(32, 64)) <= P256_HALF_N;
}

function hostSigTranscript(
  h1: Uint8Array,
  hostDeviceId: Uint8Array,
  hostDtlsFp: Uint8Array,
  ephPubkey: Uint8Array,
  sessionNonce: Uint8Array,
  timestampUnix: number,
): Uint8Array {
  // DtlsRole::Passive = 0
  return concatBytes(
    HOST_SIG_DOMAIN,
    h1,
    hostDeviceId,
    hostDtlsFp,
    new Uint8Array([0]),
    ephPubkey,
    sessionNonce,
    i64BeBytes(timestampUnix),
  );
}

function clientSigTranscript(
  h2: Uint8Array,
  clientDeviceId: Uint8Array,
  clientDtlsFp: Uint8Array,
  hostDtlsFp: Uint8Array,
  timestampUnix: number,
): Uint8Array {
  // DtlsRole::Active = 1
  return concatBytes(
    CLIENT_SIG_DOMAIN,
    h2,
    clientDeviceId,
    clientDtlsFp,
    hostDtlsFp,
    new Uint8Array([1]),
    i64BeBytes(timestampUnix),
  );
}

export class NoiseCipherState {
  private n = 0n;
  constructor(private readonly key: Uint8Array) {}

  encryptWithAd(ad: Uint8Array, plaintext: Uint8Array): Uint8Array {
    const cipher = chacha20poly1305(this.key, noiseNonce(this.n++), ad);
    return cipher.encrypt(plaintext);
  }

  decryptWithAd(ad: Uint8Array, ciphertext: Uint8Array): Uint8Array {
    const cipher = chacha20poly1305(this.key, noiseNonce(this.n++), ad);
    return cipher.decrypt(ciphertext);
  }
}

export class NoiseSymmetricState {
  h: Uint8Array;
  ck: Uint8Array;

  constructor() {
    this.h = new Uint8Array(32);
    this.h.set(NOISE_PROTOCOL_NAME);
    this.ck = this.h.slice();
  }

  mixHash(data: Uint8Array): void {
    this.h = sha256(concatBytes(this.h, data));
  }

  mixKey(ikm: Uint8Array): Uint8Array {
    const [ck, k] = hkdf2(this.ck, ikm);
    this.ck = ck;
    return k;
  }

  split(): [NoiseCipherState, NoiseCipherState] {
    const [k1, k2] = hkdf2(this.ck, new Uint8Array(0));
    return [new NoiseCipherState(k1), new NoiseCipherState(k2)];
  }
}

/** Generate an ephemeral X25519 keypair for a single Noise handshake. */
export function generateNoiseEphemeral(): { priv: Uint8Array; pub: Uint8Array } {
  const priv = x25519.utils.randomPrivateKey();
  const pub = x25519.getPublicKey(priv);
  return { priv, pub };
}

/** Compute mandatory post-DTLS DataChannel confirmation HMAC (matches Rust `compute_dc_confirm`). */
export function computeDcConfirmTag(
  handshakeHash: Uint8Array,
  roleByte: number, // 0 = passive (host), 1 = active (client)
  clientDtlsFp: Uint8Array,
  hostDtlsFp: Uint8Array,
): Uint8Array {
  const macKey = hkdf(sha256, handshakeHash, new Uint8Array(0), DC_CONFIRM_INFO, 32);
  return hmac(sha256, macKey, concatBytes(handshakeHash, new Uint8Array([roleByte]), clientDtlsFp, hostDtlsFp));
}

export class EstablishedWebNoiseSession {
  constructor(
    private readonly sendState: NoiseCipherState,
    private readonly recvState: NoiseCipherState,
    public readonly handshakeHash: Uint8Array,
    public readonly localDtlsFp: Uint8Array,
    public readonly peerDtlsFp: Uint8Array,
    public readonly peerPubkeySec1: Uint8Array,
  ) {}

  sealSignaling(plaintext: Uint8Array): Uint8Array {
    return this.sendState.encryptWithAd(new Uint8Array(0), plaintext);
  }

  openSignaling(ciphertext: Uint8Array): Uint8Array {
    return this.recvState.decryptWithAd(new Uint8Array(0), ciphertext);
  }

  computeDcConfirm(roleByte: number): Uint8Array {
    return computeDcConfirmTag(this.handshakeHash, roleByte, this.localDtlsFp, this.peerDtlsFp);
  }

  verifyPeerDcConfirm(hostTag: Uint8Array): void {
    const expected = this.computeDcConfirm(0);
    if (!constantTimeEq(expected, hostTag)) {
      throw new Error("post-DTLS channel-binding MAC mismatch");
    }
  }
}

/**
 * Full 3-message browser Noise+SIGMA handshake initiator matching Rust `SigmaClientHandshake`.
 */
export class SigmaWebClientHandshake {
  private readonly sym = new NoiseSymmetricState();
  private readonly eph = generateNoiseEphemeral();
  private nonce = new Uint8Array(16);
  private timestampUnix = 0;

  constructor(private readonly localDtlsFp: Uint8Array) {}

  createMsg1(nowUnixSec: number = Math.floor(Date.now() / 1000)): Uint8Array {
    this.timestampUnix = nowUnixSec;
    this.nonce = crypto.getRandomValues(new Uint8Array(16));

    // Noise_NN Msg 1: -> e, payload = nonce
    this.sym.mixHash(this.eph.pub);
    this.sym.mixHash(this.nonce);
    const noiseMsg1 = concatBytes(this.eph.pub, this.nonce);

    const helloCbor = encodeCbor({
      proto_version: PROTOCOL_VERSION,
      eph_pubkey: Array.from(this.eph.pub),
      session_nonce: Array.from(this.nonce),
      timestamp_unix: nowUnixSec,
    });
    const out = new Uint8Array(2 + noiseMsg1.length + helloCbor.length);
    new DataView(out.buffer).setUint16(0, noiseMsg1.length, false);
    out.set(noiseMsg1, 2);
    out.set(helloCbor, 2 + noiseMsg1.length);
    return out;
  }

  async processMsg2AndCreateMsg3(
    msg2: Uint8Array,
    identity: DeviceIdentity,
    nowUnixSec: number = Math.floor(Date.now() / 1000),
    expectedHostPubkey?: Uint8Array,
  ): Promise<{ msg3: Uint8Array; session: EstablishedWebNoiseSession }> {
    if (msg2.length < 32 + 16) throw new Error("SIGMA Msg 2 truncated");
    const h1 = this.sym.h.slice();

    // Noise_NN Msg 2: <- e, ee, payload = cbor(SigmaHostAuth)
    const hostEphPub = msg2.subarray(0, 32);
    const ct = msg2.subarray(32);
    this.sym.mixHash(hostEphPub);
    const shared = x25519.getSharedSecret(this.eph.priv, hostEphPub);
    const k = this.sym.mixKey(shared);
    const cipher = new NoiseCipherState(k);
    const pt = cipher.decryptWithAd(this.sym.h, ct);
    this.sym.mixHash(ct);
    const h2 = this.sym.h.slice();

    const auth = decodeCborStrict(pt) as Record<string, unknown>;
    const hostTs = Number(auth.timestamp_unix);
    if (Math.abs(nowUnixSec - hostTs) > MAX_CLOCK_SKEW_SECS) {
      throw new Error(`host timestamp skew ${nowUnixSec - hostTs}s exceeds limit`);
    }
    if (auth.dtls_role !== "passive") {
      throw new Error("host must use DTLS passive role");
    }
    const hostPk = cborBytesToU8(auth.host_pubkey_sec1, "host_pubkey_sec1");
    if (expectedHostPubkey && !constantTimeEq(expectedHostPubkey, hostPk)) {
      throw new Error("host public key mismatch");
    }
    const hostId = cborBytesToU8(auth.host_device_id, "host_device_id");
    if (!constantTimeEq(deviceIdFromPubkey(hostPk), hostId)) {
      throw new Error("host_device_id does not match host pubkey");
    }
    const hostDtlsFp = cborBytesToU8(auth.host_dtls_fp_sha256, "host_dtls_fp_sha256");
    const hostSig = cborBytesToU8(auth.signature, "signature");
    if (!isP256LowS(hostSig)) {
      throw new Error("host ECDSA signature rejected (high-S)");
    }

    const hostTranscript = hostSigTranscript(
      h1,
      hostId,
      hostDtlsFp,
      this.eph.pub,
      this.nonce,
      this.timestampUnix,
    );
    const hostDigest = sha256(hostTranscript);
    const ok = p256.verify(hostSig, hostDigest, hostPk, { prehash: false, lowS: true });
    if (!ok) {
      throw new Error("host ECDSA P-256 signature verification failed");
    }

    const [sendState, recvState] = this.sym.split();

    const clientId = deviceIdFromPubkey(identity.pubkeySec1);
    const clientTranscript = clientSigTranscript(
      h2,
      clientId,
      this.localDtlsFp,
      hostDtlsFp,
      nowUnixSec,
    );
    const rawSig = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        identity.keyPair.privateKey,
        clientTranscript as BufferSource,
      ),
    );
    const clientSig = normalizeP256LowS(rawSig);
    const clientAuthCbor = encodeCbor({
      client_device_id: Array.from(clientId),
      client_pubkey_sec1: Array.from(identity.pubkeySec1),
      client_cert_cose: null,
      client_dtls_fp_sha256: Array.from(this.localDtlsFp),
      dtls_role: "active",
      stapled_crl_cose: null,
      timestamp_unix: nowUnixSec,
      signature: Array.from(clientSig),
    });

    const session = new EstablishedWebNoiseSession(
      sendState,
      recvState,
      h2,
      this.localDtlsFp,
      hostDtlsFp,
      hostPk,
    );
    const msg3 = session.sealSignaling(clientAuthCbor);
    return { msg3, session };
  }
}
