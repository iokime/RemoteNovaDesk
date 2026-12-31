// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import {
  PRESETS,
  encodeMouseButton,
  encodeMouseMoveAbs,
  encodeMouseMoveRel,
  encodeMouseWheel,
  parseDtlsFingerprint,
  validateAndPinSdp,
} from "../src/crypto/protocol";
import { compressP256Point } from "../src/crypto/keystore";
import {
  WGSL_SPLIT_CHROMA_444_SHADER,
  buildGoogleStartUrl,
  normalizeHttpBase,
} from "../src/net/webrtcClient";
import { decodeCborStrict, encodeCbor } from "../src/crypto/cbor";
import {
  NoiseSymmetricState,
  computeDcConfirmTag,
  deviceIdFromPubkey,
  generateNoiseEphemeral,
  isP256LowS,
  normalizeP256LowS,
  uncompressP256Point,
} from "../src/crypto/noiseSigma";
import { domCodeToWindowsScancode } from "../src/input/inputManager";
import { p256 } from "@noble/curves/p256";

describe("SDP pinning & MITM protection", () => {
  const fpHex = "AA".repeat(32);
  const fpColon = Array(32).fill("AA").join(":");
  const fpBytes = parseDtlsFingerprint(fpColon);

  it("accepts exact pinned SHA-256 fingerprint across BUNDLE media sections", () => {
    const sdp = `v=0\r\na=fingerprint:sha-256 ${fpColon}\r\na=setup:passive\r\na=fingerprint:sha-256 ${fpColon}\r\n`;
    expect(() => validateAndPinSdp(sdp, fpBytes, "passive", true)).not.toThrow();
  });

  it("rejects swapped fingerprint (compromised VPS MITM)", () => {
    const bad = Array(32).fill("BB").join(":");
    const sdp = `v=0\r\na=fingerprint:sha-256 ${bad}\r\na=setup:passive\r\n`;
    expect(() => validateAndPinSdp(sdp, fpBytes, "passive", true)).toThrow(/mismatch/);
  });

  it("rejects multi-fingerprint smuggling, sha-1, and actpass answer", () => {
    const bad = Array(32).fill("BB").join(":");
    const smuggled = `v=0\r\na=fingerprint:sha-256 ${fpColon}\r\na=fingerprint:sha-256 ${bad}\r\na=setup:passive\r\n`;
    expect(() => validateAndPinSdp(smuggled, fpBytes, "passive", true)).toThrow(/mismatch/);

    const sha1 = `v=0\r\na=fingerprint:sha-1 ${fpHex}\r\na=setup:passive\r\n`;
    expect(() => validateAndPinSdp(sha1, fpBytes, "passive", true)).toThrow(/disallowed/);

    const actpass = `v=0\r\na=fingerprint:sha-256 ${fpColon}\r\na=setup:actpass\r\n`;
    expect(() => validateAndPinSdp(actpass, fpBytes, "passive", true)).toThrow(/actpass/);
  });
});

describe("Binary input-rt parity with Rust rnova-proto", () => {
  it("encodes MouseMoveAbs, MouseMoveRel, MouseButton, and MouseWheel", () => {
    expect(Array.from(encodeMouseMoveAbs(12345, 65535))).toEqual([0x01, 0x39, 0x30, 0xff, 0xff]);
    expect(Array.from(encodeMouseMoveRel(-42, 127))).toEqual([0x02, 0xd6, 0xff, 0x7f, 0x00]);
    expect(Array.from(encodeMouseButton(1, true))).toEqual([0x03, 0x01, 0x01]);
    expect(Array.from(encodeMouseWheel(-120, 240))).toEqual([0x04, 0x88, 0xff, 0xf0, 0x00]);
  });
});

describe("Presets & P-256 compression", () => {
  it("exposes all 5 presets including 4:4:4 office", () => {
    expect(PRESETS).toHaveLength(5);
    expect(PRESETS.some((p) => p.id === "o1_office_crisp" && p.chroma444 && p.vfr)).toBe(true);
  });

  it("compresses uncompressed SEC1 point cleanly", () => {
    const raw = new Uint8Array(65);
    raw[0] = 0x04;
    raw[1] = 0x12;
    raw[64] = 0x03; // odd Y -> 0x03 prefix
    const c = compressP256Point(raw);
    expect(c.length).toBe(33);
    expect(c[0]).toBe(0x03);
    expect(c[1]).toBe(0x12);
  });
});

describe("Signaling HTTP helpers & WebGPU Split-Chroma shader", () => {
  it("normalizes ws/wss signaling URLs to HTTP origins", () => {
    expect(normalizeHttpBase("wss://signal.example.com/v1/ws")).toBe("https://signal.example.com");
    expect(normalizeHttpBase("ws://127.0.0.1:8080/v1/ws")).toBe("http://127.0.0.1:8080");
  });

  it("builds Google OIDC start URL with PKCE challenge", () => {
    const url = buildGoogleStartUrl("wss://signal.example.com/v1/ws", "abc123", "xyz");
    expect(url).toBe(
      "https://signal.example.com/v1/auth/google/start?code_challenge=abc123&state=xyz",
    );
  });

  it("exposes Split-Chroma 4:4:4 WGSL fragment shader", () => {
    expect(WGSL_SPLIT_CHROMA_444_SHADER).toContain("fn fs_main");
    expect(WGSL_SPLIT_CHROMA_444_SHADER).toContain("textureSampleBaseClampToEdge");
  });
});

describe("Canonical CBOR & Noise_NN_25519_ChaChaPoly_SHA256", () => {
  it("encodes/decodes CBOR strictly and rejects trailing garbage", () => {
    const encoded = encodeCbor({ preset: "o1_office_crisp", fps: 60, ok: true });
    expect(decodeCborStrict(encoded)).toEqual({ preset: "o1_office_crisp", fps: 60, ok: true });
    const withTrail = new Uint8Array([...encoded, 0x00]);
    expect(() => decodeCborStrict(withTrail)).toThrow(/trailing/);
  });

  it("completes Noise symmetric state split and DC confirm HMAC", () => {
    const alice = new NoiseSymmetricState();
    const bob = new NoiseSymmetricState();
    const eA = generateNoiseEphemeral();
    const eB = generateNoiseEphemeral();
    alice.mixHash(eA.pub);
    bob.mixHash(eA.pub);
    alice.mixHash(eB.pub);
    bob.mixHash(eB.pub);
    const [aSend, aRecv] = alice.split();
    const [bSend, bRecv] = bob.split();
    const ct = aSend.encryptWithAd(new Uint8Array(0), new TextEncoder().encode("sdp-offer"));
    expect(new TextDecoder().decode(bSend.decryptWithAd(new Uint8Array(0), ct))).toBe("sdp-offer");
    const ct2 = bRecv.encryptWithAd(new Uint8Array(0), new TextEncoder().encode("sdp-answer"));
    expect(new TextDecoder().decode(aRecv.decryptWithAd(new Uint8Array(0), ct2))).toBe("sdp-answer");

    const tag = computeDcConfirmTag(alice.h, 1, new Uint8Array(32).fill(1), new Uint8Array(32).fill(2));
    expect(tag.length).toBe(32);
  });

  it("derives 16B BLAKE3 device ID, normalizes P-256 low-S, and maps DOM scancodes", () => {
    const priv = p256.utils.randomPrivateKey();
    const pubCompressed = p256.getPublicKey(priv, true);
    const pubUncompressed = uncompressP256Point(pubCompressed);
    expect(pubUncompressed.length).toBe(65);
    expect(pubUncompressed[0]).toBe(0x04);
    expect(deviceIdFromPubkey(pubCompressed).length).toBe(16);

    // High-S signature gets normalized to canonical low-S
    const highS = new Uint8Array(64);
    highS.fill(0xff, 32, 64);
    highS[32] = 0xff;
    expect(isP256LowS(highS)).toBe(false);
    // Use valid range n - 1
    const nMinus1 = new Uint8Array([
      0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
      0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x50,
    ]);
    const sig = new Uint8Array(64);
    sig.set(nMinus1, 32);
    const norm = normalizeP256LowS(sig);
    expect(isP256LowS(norm)).toBe(true);
    expect(norm[63]).toBe(1);

    expect(domCodeToWindowsScancode("KeyA")).toEqual({ code: 0x1e, extended: false });
    expect(domCodeToWindowsScancode("ArrowUp")).toEqual({ code: 0x48, extended: true });
    expect(domCodeToWindowsScancode("AltRight")).toEqual({ code: 0x38, extended: true });
    expect(domCodeToWindowsScancode("UnknownKey")).toBeNull();
  });
});
