// SPDX-License-Identifier: Apache-2.0
/**
 * Browser signaling & WebRTC P2P transport client (Plane A HTTP + Plane B WSS/ICE/DataChannels).
 * Never stores long-term private keys on the signaling server or in `localStorage`.
 */

import { type DtlsRole, validateAndPinSdp } from "../crypto/protocol";

/**
 * Client-side Tier-2 Universal Split-Chroma 4:2:0 -> 4:4:4 RGB WebGPU fragment shader
 * (mirrors `crates/rnova-encode` for AMD/Apple/Android/Firefox/Safari clients).
 */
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

/** Convert a `ws(s)://host[:port]/v1/ws` signaling URL into its HTTP(S) API origin. */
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
  const params = new URLSearchParams({
    code_challenge: codeChallenge,
    state,
  });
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

export interface WebRtcClientCallbacks {
  onStatus: (status: string) => void;
  onTrack?: (stream: MediaStream) => void;
  onControlMessage?: (data: ArrayBuffer) => void;
}

/**
 * Browser WebRTC P2P client with zero-jitter receiver tuning, strict SDP pinning,
 * `"input-rt"` unreliable/unordered input channel, and `"control"` reliable channel.
 */
export class WebRtcSessionClient {
  private ws: WebSocket | null = null;
  private pc: RTCPeerConnection | null = null;
  private inputDc: RTCDataChannel | null = null;
  private controlDc: RTCDataChannel | null = null;

  constructor(private readonly callbacks: WebRtcClientCallbacks) {}

  connectSignaling(relayWssUrl: string, targetHostId: string, sessionId: string): void {
    this.close();
    this.ws = new WebSocket(relayWssUrl);
    this.ws.onopen = () => {
      this.callbacks.onStatus("Signaling WebSocket connected — awaiting Challenge…");
    };
    this.ws.onmessage = (ev) => {
      if (typeof ev.data !== "string") return;
      const msg = JSON.parse(ev.data) as { type: string; session_id?: string };
      if (msg.type === "challenge") {
        this.ws?.send(
          JSON.stringify({
            type: "session_open",
            target_host_id: targetHostId,
            session_id: sessionId,
          }),
        );
        this.callbacks.onStatus(`Opening Noise+SIGMA session ${sessionId}…`);
      } else if (msg.type === "session_opened") {
        this.callbacks.onStatus("Session opened — ready for pinned DTLS/ICE negotiation");
      } else if (msg.type === "error") {
        this.callbacks.onStatus("Signaling rejected session request");
      }
    };
    this.ws.onerror = () => {
      this.callbacks.onStatus("Signaling WebSocket error (check URL / TLS)");
    };
  }

  async createPeerConnection(iceServers: RTCIceServer[] = []): Promise<RTCPeerConnection> {
    const pc = new RTCPeerConnection({ iceServers });
    this.pc = pc;

    pc.addTransceiver("video", { direction: "recvonly" });
    pc.addTransceiver("audio", { direction: "recvonly" });

    // Unreliable/unordered real-time pointer/gamepad channel
    this.inputDc = pc.createDataChannel("input-rt", {
      ordered: false,
      maxRetransmits: 0,
    });
    this.inputDc.binaryType = "arraybuffer";

    // Reliable/ordered control channel
    this.controlDc = pc.createDataChannel("control", { ordered: true });
    this.controlDc.binaryType = "arraybuffer";
    this.controlDc.onmessage = (ev) => {
      if (ev.data instanceof ArrayBuffer) {
        this.callbacks.onControlMessage?.(ev.data);
      }
    };

    pc.ontrack = (ev) => {
      // Minimize browser receiver jitter buffer for sub-frame gaming latency
      const receiver = ev.receiver as RTCRtpReceiver & { jitterBufferTarget?: number };
      if (typeof receiver.jitterBufferTarget === "number") {
        receiver.jitterBufferTarget = 0;
      }
      if (ev.streams[0]) {
        this.callbacks.onTrack?.(ev.streams[0]);
      }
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

  sendInputBytes(frame: Uint8Array): void {
    if (this.inputDc?.readyState === "open") {
      const copy = new Uint8Array(frame.byteLength);
      copy.set(frame);
      this.inputDc.send(copy);
    }
  }

  close(): void {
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
