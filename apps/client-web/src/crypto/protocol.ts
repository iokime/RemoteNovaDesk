// SPDX-License-Identifier: Apache-2.0
/**
 * Strict SDP fingerprint pinning, preset definitions, and binary `"input-rt"`
 * framing (wire-identical to Rust `rnova-proto`).
 */

export type DtlsRole = "passive" | "active";

export type PresetId =
  | "g1_competitive"
  | "g2_balanced"
  | "g3_hdr_4k"
  | "o1_office_crisp"
  | "o2_office_low_bw";

export interface PresetSummary {
  id: PresetId;
  label: string;
  maxMbps: number;
  maxFps: number;
  vfr: boolean;
  chroma444: boolean;
}

export const PRESETS: PresetSummary[] = [
  { id: "g1_competitive", label: "G1: Competitive (1080p 144 FPS)", maxMbps: 50, maxFps: 144, vfr: false, chroma444: false },
  { id: "g2_balanced", label: "G2: Balanced (1440p 120 FPS)", maxMbps: 70, maxFps: 120, vfr: false, chroma444: false },
  { id: "g3_hdr_4k", label: "G3: 4K HDR Showcase (2160p 60–120)", maxMbps: 120, maxFps: 60, vfr: false, chroma444: false },
  { id: "o1_office_crisp", label: "O1: Office Crisp Text (4:4:4 VFR)", maxMbps: 25, maxFps: 60, vfr: true, chroma444: true },
  { id: "o2_office_low_bw", label: "O2: Office Low-BW / LTE (≤6 Mbps)", maxMbps: 6, maxFps: 30, vfr: true, chroma444: false },
];

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function parseDtlsFingerprint(fp: string): Uint8Array {
  const clean = fp.replace(/[:\s]/g, "");
  if (clean.length !== 64 || !/^[0-9a-fA-F]{64}$/.test(clean)) {
    throw new Error("invalid SHA-256 DTLS fingerprint hex");
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Validate decrypted SDP strictly against pinned DTLS SHA-256 fingerprint
 * and locked `a=setup` role (rejects multi-fingerprint smuggling, SHA-1, and actpass answers).
 */
export function validateAndPinSdp(
  sdp: string,
  expectedFp: Uint8Array,
  expectedRole: DtlsRole,
  isAnswer: boolean,
): void {
  let fpCount = 0;
  let setupCount = 0;

  for (const raw of sdp.split(/\r?\n/)) {
    const line = raw.trim();
    if (line.startsWith("a=fingerprint:")) {
      fpCount++;
      const parts = line.slice("a=fingerprint:".length).trim().split(/\s+/);
      if (parts.length !== 2 || parts[0].toLowerCase() !== "sha-256") {
        throw new Error(`disallowed DTLS fingerprint algorithm or format: ${line}`);
      }
      const parsed = parseDtlsFingerprint(parts[1]);
      // Every fingerprint line (including BUNDLE per-m-section repeats) MUST match expectedFp.
      if (!constantTimeEqual(parsed, expectedFp)) {
        throw new Error("DTLS fingerprint mismatch (possible signaling MITM)");
      }
    } else if (line.startsWith("a=setup:")) {
      setupCount++;
      const role = line.slice("a=setup:".length).trim().toLowerCase();
      if (isAnswer && role === "actpass") {
        throw new Error("a=setup:actpass forbidden in SDP answer");
      }
      if (role !== expectedRole && !(!isAnswer && role === "actpass")) {
        throw new Error(`unexpected DTLS role '${role}', expected '${expectedRole}'`);
      }
    }
  }

  if (fpCount === 0) {
    throw new Error("missing a=fingerprint attribute in SDP");
  }
  if (setupCount === 0) {
    throw new Error("missing a=setup role attribute in SDP");
  }
}

// ---------- Binary `"input-rt"` encoder/decoder (parity with Rust `rnova-proto`) ----------

export function encodeMouseMoveAbs(x: number, y: number): Uint8Array {
  const buf = new Uint8Array(5);
  const view = new DataView(buf.buffer);
  buf[0] = 0x01;
  view.setUint16(1, Math.max(0, Math.min(65535, Math.round(x))), true);
  view.setUint16(3, Math.max(0, Math.min(65535, Math.round(y))), true);
  return buf;
}

export function encodeMouseMoveRel(dx: number, dy: number): Uint8Array {
  const buf = new Uint8Array(5);
  const view = new DataView(buf.buffer);
  buf[0] = 0x02;
  view.setInt16(1, Math.max(-32768, Math.min(32767, Math.round(dx))), true);
  view.setInt16(3, Math.max(-32768, Math.min(32767, Math.round(dy))), true);
  return buf;
}

export function encodeMouseButton(button: number, down: boolean): Uint8Array {
  return new Uint8Array([0x03, button & 0xff, down ? 1 : 0]);
}

export function encodeMouseWheel(deltaX: number, deltaY: number): Uint8Array {
  const buf = new Uint8Array(5);
  const view = new DataView(buf.buffer);
  buf[0] = 0x04;
  view.setInt16(1, Math.round(deltaX), true);
  view.setInt16(3, Math.round(deltaY), true);
  return buf;
}
