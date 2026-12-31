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
