// SPDX-License-Identifier: Apache-2.0
/**
 * RemoteNovaDesk Web PWA (hosted on an independent immutable static origin — NEVER on the VPS!).
 * Updates status text in place so live `<video>` playback is never torn down during re-renders.
 */

import {
  type DeviceIdentity,
  generateEphemeralP256Identity,
  supportsWebAuthnPrf,
} from "../crypto/keystore";
import { PRESETS, type PresetId } from "../crypto/protocol";
import {
  attachInputHandlers,
  domCodeToWindowsScancode,
  requestGamingKeyboardLock,
  requestRawPointerLock,
} from "../input/inputManager";
import {
  WebRtcSessionClient,
  buildGoogleStartUrl,
  fetchServerInfo,
  requestOtp,
} from "../net/webrtcClient";

type AuthMode = "qr" | "google" | "email" | "sms";

let activeAuth: AuthMode = "qr";
let activePreset: PresetId = "o1_office_crisp";
let maxMbps = 25;
let maxFps = 60;
let relayUrlValue = "wss://signal.example.com/v1/ws";
let hostIdValue = "";
let stunUrlValue = "stun:stun.cloudflare.com:3478";
let statusText = "Ephemeral Kiosk Mode — keys stay in RAM";
let prfSupported = false;
let deviceIdentity: DeviceIdentity | null = null;
let statusBadgeEl: HTMLElement | null = null;
let videoEl: HTMLVideoElement | null = null;
let detachInput: (() => void) | null = null;

function setStatus(s: string) {
  statusText = s;
  if (statusBadgeEl) statusBadgeEl.textContent = s;
}

const sessionClient = new WebRtcSessionClient({
  onStatus: (s) => setStatus(s),
  onTrack: (stream) => {
    if (videoEl) {
      videoEl.srcObject = stream;
      void videoEl.play().catch(() => undefined);
    }
  },
  onConfirmed: () => {
    sessionClient.sendPresetSwitch(activePreset);
    sessionClient.sendStreamOverride(maxMbps * 1000, maxFps);
  },
});

async function init() {
  prfSupported = await supportsWebAuthnPrf();
  render();
  deviceIdentity = await generateEphemeralP256Identity();
  setStatus(
    `Ephemeral P-256 ready (${deviceIdentity.pubkeySec1.length}B SEC1 · WebAuthn PRF: ${prfSupported ? "yes" : "no"})`,
  );
}

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Record<string, string> = {},
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  if (text !== undefined) node.textContent = text;
  return node;
}

function sendCombo(codes: Array<[number, boolean]>) {
  for (const [c, ext] of codes) sessionClient.sendKeyScancode(c, ext, true);
  for (const [c, ext] of [...codes].reverse()) sessionClient.sendKeyScancode(c, ext, false);
}

function render() {
  const root = document.getElementById("app");
  if (!root) return;
  detachInput?.();
  detachInput = null;
  root.replaceChildren();

  const layout = el("div", { class: "layout" });

  // Header
  const header = el("header");
  const brand = el("div", { class: "brand" }, "RemoteNovaDesk");
  brand.appendChild(el("span", { class: "badge ok" }, "Apache-2.0 · Zero-Trust P2P"));
  statusBadgeEl = el("span", { class: "badge ok" }, statusText);
  header.append(brand, statusBadgeEl);
  layout.appendChild(header);

  // Sidebar
  const aside = el("aside");
  aside.appendChild(el("h3", {}, "Connect / Account (Plane A)"));

  const tabs = el("div", { class: "tabs" });
  const modes: [AuthMode, string][] = [
    ["qr", "Code"],
    ["google", "Google"],
    ["email", "Email"],
    ["sms", "SMS"],
  ];
  for (const [m, label] of modes) {
    const btn = el("button", { class: activeAuth === m ? "active" : "" }, label);
    btn.addEventListener("click", () => {
      activeAuth = m;
      render();
    });
    tabs.appendChild(btn);
  }
  aside.appendChild(tabs);

  if (activeAuth === "qr") {
    const relay = el("input", { placeholder: "wss://signal.example.com/v1/ws", value: relayUrlValue });
    relay.addEventListener("change", () => {
      relayUrlValue = relay.value.trim() || relayUrlValue;
    });
    const code = el("input", { placeholder: "Host ID or Assist Code (XXXX-XXXX)", value: hostIdValue });
    code.addEventListener("change", () => {
      hostIdValue = code.value.trim();
    });
    const stun = el("input", { placeholder: "stun:stun.cloudflare.com:3478", value: stunUrlValue });
    stun.addEventListener("change", () => {
      stunUrlValue = stun.value.trim() || stunUrlValue;
    });
    const connectBtn = el("button", { class: "primary" }, "Connect P2P");
    connectBtn.addEventListener("click", async () => {
      const targetRelay = relay.value.trim();
      const targetHost = code.value.trim();
      relayUrlValue = targetRelay;
      hostIdValue = targetHost;
      if (!targetHost) {
        setStatus("Enter a Host ID or Remote Assist code first");
        return;
      }
      if (!deviceIdentity) deviceIdentity = await generateEphemeralP256Identity();
      try {
        const info = await fetchServerInfo(targetRelay);
        setStatus(`Server v${info.version} (${info.auth_mode}) — negotiating Noise+SIGMA…`);
      } catch {
        setStatus("Connecting via WebSocket…");
      }
      const sessId = `web-${Date.now().toString(36)}`;
      const iceServers: RTCIceServer[] = stunUrlValue ? [{ urls: stunUrlValue }] : [];
      await sessionClient.connectP2P(targetRelay, targetHost, sessId, deviceIdentity, iceServers);
    });
    const disconnectBtn = el("button", {}, "Disconnect");
    disconnectBtn.addEventListener("click", () => {
      sessionClient.sendKeyReleaseAll();
      sessionClient.close();
      if (videoEl) videoEl.srcObject = null;
      setStatus("Disconnected");
    });
    aside.append(
      el("label", {}, "Signaling VPS / Direct Host WS"),
      relay,
      el("label", {}, "Host / Remote Assist Code"),
      code,
      el("label", {}, "STUN Server"),
      stun,
      connectBtn,
      disconnectBtn,
      el("p", { class: "note" }, "Browser keys are short-TTL & never hold the Owner Root Key."),
    );
  } else if (activeAuth === "google") {
    const pass = el("input", { type: "password", placeholder: "Master Passphrase (Argon2id)" });
    const btn = el("button", { class: "primary" }, "Sign in with Google (OIDC + PKCE)");
    btn.addEventListener("click", () => {
      try {
        const startUrl = buildGoogleStartUrl(relayUrlValue, "pkce-challenge", "rnd-state");
        setStatus(`Google OIDC redirect ready: ${new URL(startUrl).origin}`);
      } catch {
        setStatus("Invalid signaling relay URL");
      }
    });
    aside.append(pass, btn, el("p", { class: "note" }, "Separate static origin enforces strict CSP."));
  } else if (activeAuth === "email") {
    const email = el("input", { type: "email", placeholder: "you@example.com" });
    const pass = el("input", { type: "password", placeholder: "Master Passphrase (Argon2id)" });
    const btn = el("button", { class: "primary" }, "Send Email OTP");
    btn.addEventListener("click", async () => {
      if (!email.value.trim()) {
        setStatus("Enter an email address");
        return;
      }
      try {
        const resp = await requestOtp(relayUrlValue, "email", email.value.trim());
        setStatus(`OTP requested (challenge ${resp.challenge_id.slice(0, 8)}…)`);
      } catch {
        setStatus("OTP endpoint unavailable (is AUTH_MODE=accounts enabled?)");
      }
    });
    aside.append(email, pass, btn);
  } else {
    const phone = el("input", { type: "tel", placeholder: "+48..." });
    const pass = el("input", { type: "password", placeholder: "Master Passphrase (Argon2id)" });
    const btn = el("button", { class: "primary" }, "Send SMS OTP");
    btn.addEventListener("click", async () => {
      if (!phone.value.trim()) {
        setStatus("Enter a phone number");
        return;
      }
      try {
        const resp = await requestOtp(relayUrlValue, "sms", phone.value.trim());
        setStatus(`SMS OTP requested (Plane A only · ${resp.challenge_id.slice(0, 8)}…)`);
      } catch {
        setStatus("SMS OTP webhook not configured on this signaling server");
      }
    });
    aside.append(
      el("p", { class: "sim-warn" }, "⚠ SMS is vulnerable to SIM-swap; Email + Passkey recommended."),
      phone,
      pass,
      btn,
    );
  }

  // Presets
  aside.appendChild(el("h3", {}, "Quality Preset"));
  const presetSelect = el("select");
  for (const p of PRESETS) {
    const opt = el("option", { value: p.id }, p.label);
    if (p.id === activePreset) opt.selected = true;
    presetSelect.appendChild(opt);
  }
  presetSelect.addEventListener("change", () => {
    activePreset = presetSelect.value as PresetId;
    const found = PRESETS.find((p) => p.id === activePreset);
    if (found) {
      maxMbps = found.maxMbps;
      maxFps = found.maxFps;
    }
    sessionClient.sendPresetSwitch(activePreset);
    setStatus(`Preset → ${activePreset}`);
  });
  aside.appendChild(presetSelect);

  const mbpsLabel = el("label", {}, `Max Bitrate: ${maxMbps} Mbps`);
  const mbpsRange = el("input", { type: "range", min: "1", max: "150", value: String(maxMbps) });
  mbpsRange.addEventListener("input", () => {
    maxMbps = Number(mbpsRange.value);
    mbpsLabel.textContent = `Max Bitrate: ${maxMbps} Mbps`;
    sessionClient.sendStreamOverride(maxMbps * 1000, maxFps);
  });
  const fpsLabel = el("label", {}, `Max FPS: ${maxFps}`);
  const fpsRange = el("input", { type: "range", min: "10", max: "240", value: String(maxFps) });
  fpsRange.addEventListener("input", () => {
    maxFps = Number(fpsRange.value);
    fpsLabel.textContent = `Max FPS: ${maxFps}`;
    sessionClient.sendStreamOverride(maxMbps * 1000, maxFps);
  });
  aside.append(mbpsLabel, mbpsRange, fpsLabel, fpsRange);

  layout.appendChild(aside);

  // Main viewport + soft keys
  const main = el("main");
  const viewport = el("div", { class: "viewport" });
  videoEl = el("video", { autoplay: "", playsinline: "", muted: "" });
  viewport.appendChild(videoEl);

  detachInput = attachInputHandlers(
    viewport,
    {
      sendRealtime: (b) => sessionClient.sendInputBytes(b),
      sendKeyCode: (domCode, down) => {
        const sc = domCodeToWindowsScancode(domCode);
        if (sc) sessionClient.sendKeyScancode(sc.code, sc.extended, down);
      },
    },
    () => document.pointerLockElement === viewport,
  );

  const softkeys = el("div", { class: "softkeys" });
  const ptrBtn = el("button", {}, "FPS Pointer Lock");
  ptrBtn.addEventListener("click", () => void requestRawPointerLock(viewport));
  const kbBtn = el("button", {}, "Fullscreen + Keyboard Lock");
  kbBtn.addEventListener("click", async () => {
    await viewport.requestFullscreen().catch(() => undefined);
    const locked = await requestGamingKeyboardLock();
    setStatus(locked ? "Keyboard Lock active (Alt+Tab/Esc captured)" : "Keyboard Lock unsupported in this browser");
  });
  const altTabBtn = el("button", {}, "Alt+Tab");
  altTabBtn.addEventListener("click", () => sendCombo([[0x38, false], [0x0f, false]]));
  const winBtn = el("button", {}, "Win");
  winBtn.addEventListener("click", () => sendCombo([[0x5b, true]]));
  const keyframeBtn = el("button", {}, "Keyframe");
  keyframeBtn.addEventListener("click", () => sessionClient.requestKeyframe());
  const clipBtn = el("button", {}, "Send Clipboard");
  clipBtn.addEventListener("click", async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (text) {
        sessionClient.sendClipboard(text);
        setStatus("Sent clipboard text to host");
      }
    } catch {
      setStatus("Clipboard permission denied by browser");
    }
  });
  softkeys.append(ptrBtn, kbBtn, altTabBtn, winBtn, keyframeBtn, clipBtn);
  main.append(viewport, softkeys);
  layout.appendChild(main);

  root.appendChild(layout);
}

void init();
