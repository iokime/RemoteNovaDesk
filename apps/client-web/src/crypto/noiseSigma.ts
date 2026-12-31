// SPDX-License-Identifier: Apache-2.0
/**
 * Pure-TypeScript `Noise_NN_25519_ChaChaPoly_SHA256` + HKDF-SHA256 channel-binding
 * post-DTLS confirmation MAC (wire-compatible with Rust `rnova-crypto`, audited `@noble/*` MIT).
 */

import { x25519 } from "@noble/curves/ed25519";
import { chacha20poly1305 } from "@noble/ciphers/chacha";
import { hkdf } from "@noble/hashes/hkdf";
import { hmac } from "@noble/hashes/hmac";
import { sha256 } from "@noble/hashes/sha256";
import { concatBytes } from "@noble/hashes/utils";

const NOISE_PROTOCOL_NAME = new TextEncoder().encode("Noise_NN_25519_ChaChaPoly_SHA256");
const DC_CONFIRM_INFO = new TextEncoder().encode("RND-v1-dc-confirm");

function noiseNonce(n: bigint): Uint8Array {
  const out = new Uint8Array(12);
  const view = new DataView(out.buffer);
  // Noise uses 4 zero bytes + little-endian 64-bit counter (ChaChaPoly)
  view.setBigUint64(4, n, true);
  return out;
}

function hkdf2(chainingKey: Uint8Array, ikm: Uint8Array): [Uint8Array, Uint8Array] {
  const okm = hkdf(sha256, ikm, chainingKey, new Uint8Array(0), 64);
  return [okm.slice(0, 32), okm.slice(32, 64)];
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
  const macKey = hkdf(sha256, handshakeHash, undefined, DC_CONFIRM_INFO, 32);
  return hmac(sha256, macKey, concatBytes(handshakeHash, new Uint8Array([roleByte]), clientDtlsFp, hostDtlsFp));
}
