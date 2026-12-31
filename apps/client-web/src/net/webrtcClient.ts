// SPDX-License-Identifier: Apache-2.0
/**
 * Full end-to-end browser signaling & WebRTC P2P transport client:
 * - Plane A HTTP helpers (Google OIDC, Email/SMS OTP, server `/v1/info`)
 * - Plane B WSS + 3-message Noise+SIGMA (`SigmaWebClientHandshake`) + strict SDP pinning
 *   + `PostDtlsConfirm` HMAC + live H.264/Opus track + CBOR control & binary `"input-rt"`.
 */

import { decodeCborStrict, encodeCbor, type CborValue } from "../crypto/cbor";
import type { DeviceIdentity } from "../crypto/keystore";
import {
  type EstablishedWebNoiseSession,
  SigmaWebClientHandshake,
} from "../crypto/noiseSigma";
import {
  type DtlsRole,
  type PresetId,
  parseDtlsFingerprint,
  validateAndPinSdp,
} from "../crypto/protocol";

export const WGSL_SPLIT_CHROMA_444_SHADER = `
// SPDX-License-Identifier: Apache-2.0
@group(0) @binding(0) var samp: sampler;
@group(0) @binding(1) var frameTex: texture_external;

@fragment
fn fs_main(@location(0) uv: vec2<f32>) -> @location(0) vec4<f32> {
    let baseUv = vec2<f32>(uv.x, uv.y * 0.5);
    let resUv = vec2<f32>(uv.x, 0.5 + uv.y * 0.5);
    let baseRgb = textureSampleBaseClampToEdge(frameTex, samp, baseUv).rgb;
    let resRgb = textureSampleBaseClampToEdge(frameTex, samp, resUv).rgb;
    let delta = (resRgb - vec3<f32>(0.5)) * 2.0;
    return vec4<f32>(clamp(baseRgb + delta * 0.5, vec3<f32>(0.0), vec3<f32>(1.0)), 1.0);
}
`.trim();

export interface ServerInfo {
  service: string;
  version: string;
  auth_mode: "none" | "accounts";
  google_oidc: boolean;
  sms_otp: boolean;
  emergency_turn: boolean;
  active_connections: number;
  online_hosts: number;
}

export interface OtpRequestResponse {
  challenge_id: string;
  message: string;
  ttl_secs: number;
  security_note: string;
}

export interface OtpVerifyResponse {
  account_id: string;
  session_token: string;
  plane: string;
}

export function normalizeHttpBase(relayWssUrl: string): string {
  const url = new URL(relayWssUrl);
  const scheme = url.protocol === "wss:" || url.protocol === "https:" ? "https:" : "http:";
  return `${scheme}//${url.host}`;
}

export function buildGoogleStartUrl(
  relayWssUrl: string,
  codeChallenge: string,
  state: string,
  redirectUri?: string,
): string {
  const base = normalizeHttpBase(relayWssUrl);
  const params = new URLSearchParams({ code_challenge: codeChallenge, state });
  if (redirectUri) params.set("redirect_uri", redirectUri);
  return `${base}/v1/auth/google/start?${params.toString()}`;
}

export async function fetchServerInfo(relayWssUrl: string): Promise<ServerInfo> {
  const res = await fetch(`${normalizeHttpBase(relayWssUrl)}/v1/info`);
  if (!res.ok) throw new Error(`server /v1/info returned HTTP ${res.status}`);
  return (await res.json()) as ServerInfo;
}

export async function requestOtp(
  relayWssUrl: string,
  channel: "email" | "sms",
  destination: string,
): Promise<OtpRequestResponse> {
  const res = await fetch(`${normalizeHttpBase(relayWssUrl)}/v1/auth/otp/request`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ channel, destination }),
  });
  if (!res.ok) throw new Error(`OTP request failed (HTTP ${res.status})`);
  return (await res.json()) as OtpRequestResponse;
}

export async function verifyOtp(
  relayWssUrl: string,
  challengeId: string,
  destination: string,
  code: string,
): Promise<OtpVerifyResponse> {
  const res = await fetch(`${normalizeHttpBase(relayWssUrl)}/v1/auth/otp/verify`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ challenge_id: challengeId, destination, code }),
  });
  if (!res.ok) throw new Error(`OTP verify failed (HTTP ${res.status})`);
  return (await res.json()) as OtpVerifyResponse;
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function extractSdpFingerprint(sdp: string): Uint8Array {
  for (const raw of sdp.split(/\r?\n/)) {
    const line = raw.trim();
    if (line.startsWith("a=fingerprint:sha-256 ")) {
      const hex = line.slice("a=fingerprint:sha-256 ".length).trim().split(/\s+/)[0];
      return parseDtlsFingerprint(hex);
    }
  }
  throw new Error("local SDP offer missing sha-256 fingerprint");
}

function waitForIceGathering(pc: RTCPeerConnection, timeoutMs = 1200): Promise<void> {
  if (pc.iceGatheringState === "complete") return Promise.resolve();
  return new Promise((resolve) => {
    const timer = window.setTimeout(() => {
      pc.removeEventListener("icegatheringstatechange", onState);
      resolve();
    }, timeoutMs);
    const onState = () => {
      if (pc.iceGatheringState === "complete") {
        window.clearTimeout(timer);
        pc.removeEventListener("icegatheringstatechange", onState);
        resolve();
      }
    };
    pc.addEventListener("icegatheringstatechange", onState);
  });
}

export interface WebRtcClientCallbacks {
  onStatus: (status: string) => void;
  onTrack?: (stream: MediaStream) => void;
  onConfirmed?: () => void;
  onControlMessage?: (data: ArrayBuffer) => void;
}

export class WebRtcSessionClient {
  private ws: WebSocket | null = null;
  private pc: RTCPeerConnection | null = null;
  private inputDc: RTCDataChannel | null = null;
  private controlDc: RTCDataChannel | null = null;
  private noiseSession: EstablishedWebNoiseSession | null = null;
  private confirmed = false;

  constructor(private readonly callbacks: WebRtcClientCallbacks) {}

  isConfirmed(): boolean {
    return this.confirmed;
  }

  async connectP2P(
    relayWssUrl: string,
    targetHostId: string,
    sessionId: string,
    identity: DeviceIdentity,
    iceServers: RTCIceServer[] = [{ urls: "stun:stun.cloudflare.com:3478" }],
  ): Promise<void> {
    this.close();
    const pc = await this.createPeerConnection(iceServers);
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    const localFp = extractSdpFingerprint(offer.sdp ?? "");
    const sigma = new SigmaWebClientHandshake(localFp);
    let nextSeq = 5;

    const ws = new WebSocket(relayWssUrl);
    this.ws = ws;

    const sendJson = (obj: unknown) => {
      if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(obj));
    };

    pc.onicecandidate = (ev) => {
      if (ev.candidate && this.noiseSession) {
        const line = `candidate:${ev.candidate.candidate.replace(/^candidate:/, "")}`;
        const sealed = this.noiseSession.sealSignaling(new TextEncoder().encode(line));
        sendJson({
          type: "cipher_envelope",
          session_id: sessionId,
          seq: nextSeq++,
          payload_b64: bytesToBase64(sealed),
        });
      }
    };

    ws.onopen = () => this.callbacks.onStatus("Signaling connected — awaiting Challenge…");
    ws.onerror = () => this.callbacks.onStatus("Signaling WebSocket error (check URL / TLS)");
    ws.onmessage = async (ev) => {
      if (typeof ev.data !== "string") return;
      try {
        const msg = JSON.parse(ev.data) as {
          type: string;
          session_id?: string;
          seq?: number;
          payload_b64?: string;
          message?: string;
        };
        if (msg.type === "challenge") {
          const isAssist = targetHostId.includes("-");
          sendJson({
            type: "session_open",
            target_host_id: targetHostId,
            session_id: sessionId,
            assist_room_id: isAssist ? targetHostId.toUpperCase() : undefined,
          });
          this.callbacks.onStatus("Opening Noise+SIGMA session…");
        } else if (msg.type === "session_opened") {
          const msg1 = sigma.createMsg1();
          sendJson({
            type: "cipher_envelope",
            session_id: sessionId,
            seq: 1,
            payload_b64: bytesToBase64(msg1),
          });
        } else if (msg.type === "cipher_envelope" && msg.payload_b64) {
          const bytes = base64ToBytes(msg.payload_b64);
          if (msg.seq === 2) {
            const { msg3, session } = await sigma.processMsg2AndCreateMsg3(bytes, identity);
            this.noiseSession = session;
            sendJson({
              type: "cipher_envelope",
              session_id: sessionId,
              seq: 3,
              payload_b64: bytesToBase64(msg3),
            });
            await waitForIceGathering(pc, 1200);
            const finalOffer = pc.localDescription?.sdp ?? offer.sdp ?? "";
            const sealedOffer = session.sealSignaling(new TextEncoder().encode(finalOffer));
            sendJson({
              type: "cipher_envelope",
              session_id: sessionId,
              seq: 4,
              payload_b64: bytesToBase64(sealedOffer),
            });
            this.callbacks.onStatus("Noise+SIGMA verified — awaiting pinned DTLS answer…");
          } else if (this.noiseSession) {
            const plain = this.noiseSession.openSignaling(bytes);
            const text = new TextDecoder().decode(plain);
            if (text.startsWith("candidate:")) {
              await pc.addIceCandidate({ candidate: text, sdpMid: "0", sdpMLineIndex: 0 });
            } else {
              await this.applyPinnedRemoteAnswer(text, this.noiseSession.peerDtlsFp, "passive");
              this.callbacks.onStatus("Pinned DTLS answer applied — establishing SRTP…");
            }
          }
        } else if (msg.type === "error") {
          this.callbacks.onStatus(`Signaling rejected: ${msg.message ?? "error"}`);
        }
      } catch (err) {
        this.callbacks.onStatus(`Session error: ${err instanceof Error ? err.message : String(err)}`);
      }
    };
  }

  connectSignaling(relayWssUrl: string, targetHostId: string, sessionId: string): void {
    this.close();
    this.ws = new WebSocket(relayWssUrl);
    this.ws.onopen = () => this.callbacks.onStatus("Signaling WebSocket connected — awaiting Challenge…");
    this.ws.onmessage = (ev) => {
      if (typeof ev.data !== "string") return;
      const msg = JSON.parse(ev.data) as { type: string };
      if (msg.type === "challenge") {
        this.ws?.send(JSON.stringify({ type: "session_open", target_host_id: targetHostId, session_id: sessionId }));
      }
    };
  }

  async createPeerConnection(iceServers: RTCIceServer[] = []): Promise<RTCPeerConnection> {
    const pc = new RTCPeerConnection({ iceServers });
    this.pc = pc;

    pc.addTransceiver("video", { direction: "recvonly" });
    pc.addTransceiver("audio", { direction: "recvonly" });

    this.inputDc = pc.createDataChannel("input-rt", { ordered: false, maxRetransmits: 0 });
    this.inputDc.binaryType = "arraybuffer";

    this.controlDc = pc.createDataChannel("control", { ordered: true });
    this.controlDc.binaryType = "arraybuffer";
    this.controlDc.onopen = () => {
      if (this.noiseSession) {
        const tag = this.noiseSession.computeDcConfirm(1);
        this.sendControl({ PostDtlsConfirm: { tag: Array.from(tag) } });
      }
    };
    this.controlDc.onmessage = (ev) => {
      if (!(ev.data instanceof ArrayBuffer)) return;
      this.callbacks.onControlMessage?.(ev.data);
      try {
        const decoded = decodeCborStrict(new Uint8Array(ev.data)) as Record<string, unknown>;
        if (decoded && typeof decoded === "object" && "PostDtlsConfirm" in decoded && this.noiseSession) {
          const inner = decoded.PostDtlsConfirm as { tag: number[] | Uint8Array };
          const tag = inner.tag instanceof Uint8Array ? inner.tag : Uint8Array.from(inner.tag);
          this.noiseSession.verifyPeerDcConfirm(tag);
          this.confirmed = true;
          this.callbacks.onStatus("Connected (E2EE P2P confirmed)");
          this.callbacks.onConfirmed?.();
        }
      } catch {
        // Ignore non-confirm payloads handled by callbacks
      }
    };

    pc.ontrack = (ev) => {
      const receiver = ev.receiver as RTCRtpReceiver & { jitterBufferTarget?: number };
      if (typeof receiver.jitterBufferTarget === "number") receiver.jitterBufferTarget = 0;
      if (ev.streams[0]) this.callbacks.onTrack?.(ev.streams[0]);
    };
    return pc;
  }

  async applyPinnedRemoteAnswer(
    sdp: string,
    expectedHostFp: Uint8Array,
    expectedRole: DtlsRole = "passive",
  ): Promise<void> {
    validateAndPinSdp(sdp, expectedHostFp, expectedRole, true);
    if (!this.pc) throw new Error("RTCPeerConnection not initialized");
    await this.pc.setRemoteDescription({ type: "answer", sdp });
  }

  sendControl(msg: CborValue): void {
    if (this.controlDc?.readyState === "open") {
      const bytes = encodeCbor(msg);
      const copy = new Uint8Array(bytes.byteLength);
      copy.set(bytes);
      this.controlDc.send(copy);
    }
  }

  sendInputBytes(frame: Uint8Array): void {
    if (this.confirmed && this.inputDc?.readyState === "open") {
      const copy = new Uint8Array(frame.byteLength);
      copy.set(frame);
      this.inputDc.send(copy);
    }
  }

  sendPresetSwitch(preset: PresetId): void {
    this.sendControl({ PresetSwitch: { preset } });
  }

  sendStreamOverride(maxBitrateKbps: number, maxFps: number): void {
    this.sendControl({
      StreamOverride: {
        max_bitrate_kbps: Math.round(maxBitrateKbps),
        max_fps: Math.round(maxFps),
        width: null,
        height: null,
        force_codec: null,
        force_chroma: null,
      },
    });
  }

  sendKeyScancode(code: number, extended: boolean, down: boolean): void {
    if (!this.confirmed) return;
    this.sendControl({ Key: { Scancode: { code, extended, down } } });
  }

  sendKeyReleaseAll(): void {
    this.sendControl({ Key: "ReleaseAll" });
  }

  sendClipboard(text: string): void {
    this.sendControl({ Clipboard: { Text: { text } } });
  }

  requestKeyframe(): void {
    this.sendControl("RequestKeyframe");
  }

  close(): void {
    this.confirmed = false;
    this.noiseSession = null;
    this.inputDc?.close();
    this.controlDc?.close();
    this.pc?.close();
    this.ws?.close();
    this.inputDc = null;
    this.controlDc = null;
    this.pc = null;
    this.ws = null;
  }
}
