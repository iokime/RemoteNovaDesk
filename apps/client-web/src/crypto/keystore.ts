// SPDX-License-Identifier: Apache-2.0
/**
 * Hardware-friendly browser key storage:
 * - ECDSA P-256 non-extractable CryptoKey persisted in IndexedDB
 * - WebAuthn PRF vault wrapping key derivation
 * - Ephemeral Kiosk Mode (RAM-only, never persisted, wiped on pagehide)
 */

export interface DeviceIdentity {
  keyPair: CryptoKeyPair;
  pubkeySec1: Uint8Array;
  ephemeral: boolean;
}

const DB_NAME = "remotenovadesk-keystore";
const STORE_NAME = "identities";

export async function generateEphemeralP256Identity(): Promise<DeviceIdentity> {
  const keyPair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    false, // non-extractable!
    ["sign", "verify"],
  );
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey));
  return { keyPair, pubkeySec1: compressP256Point(rawPub), ephemeral: true };
}

/** Compress a 65-byte uncompressed SEC1 P-256 point (0x04 || X || Y) to 33 bytes. */
export function compressP256Point(uncompressed: Uint8Array): Uint8Array {
  if (uncompressed.length === 33 && (uncompressed[0] === 0x02 || uncompressed[0] === 0x03)) {
    return uncompressed;
  }
  if (uncompressed.length !== 65 || uncompressed[0] !== 0x04) {
    throw new Error("expected 65-byte uncompressed P-256 public key");
  }
  const out = new Uint8Array(33);
  out[0] = (uncompressed[64] & 1) === 0 ? 0x02 : 0x03;
  out.set(uncompressed.subarray(1, 33), 1);
  return out;
}

/** Store non-extractable CryptoKeyPair inside IndexedDB (never localStorage!). */
export async function saveIdentityToIndexedDb(id: string, keyPair: CryptoKeyPair): Promise<void> {
  const db = await openDb();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");
    tx.objectStore(STORE_NAME).put(keyPair, id);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
  db.close();
}

export async function loadIdentityFromIndexedDb(id: string): Promise<DeviceIdentity | null> {
  const db = await openDb();
  const keyPair = await new Promise<CryptoKeyPair | undefined>((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readonly");
    const req = tx.objectStore(STORE_NAME).get(id);
    req.onsuccess = () => resolve(req.result as CryptoKeyPair | undefined);
    req.onerror = () => reject(req.error);
  });
  db.close();
  if (!keyPair) return null;
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey));
  return { keyPair, pubkeySec1: compressP256Point(rawPub), ephemeral: false };
}

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(STORE_NAME)) {
        req.result.createObjectStore(STORE_NAME);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

/** Feature-detect WebAuthn PRF extension support (2025/2026 Baseline check). */
export async function supportsWebAuthnPrf(): Promise<boolean> {
  const pc = window.PublicKeyCredential as unknown as {
    getClientCapabilities?: () => Promise<Record<string, boolean>>;
  };
  if (typeof pc?.getClientCapabilities === "function") {
    try {
      const caps = await pc.getClientCapabilities();
      return Boolean(caps["extension:prf"]);
    } catch {
      return false;
    }
  }
  return false;
}

/** Derive an AES-256-GCM wrapping key from WebAuthn PRF output using HKDF-SHA256. */
export async function deriveVaultKeyFromPrf(
  prfOutput: Uint8Array,
  salt: Uint8Array,
): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    prfOutput as BufferSource,
    "HKDF",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: salt as BufferSource,
      info: new TextEncoder().encode("RND-v1-browser-vault"),
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}
