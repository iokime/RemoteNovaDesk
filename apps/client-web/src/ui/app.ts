// SPDX-License-Identifier: Apache-2.0
/**
 * RemoteNovaDesk Web PWA (hosted on an independent immutable static origin — NEVER on the VPS!).
 */

import { generateEphemeralP256Identity, supportsWebAuthnPrf } from "../crypto/keystore";
import { PRESETS, type PresetId } from "../crypto/protocol";
import { requestGamingKeyboardLock, requestRawPointerLock } from "../input/inputManager";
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
let statusText = "Ephemeral Kiosk Mode — keys stay in RAM";
let prfSupported = false;
const sessionClient = new WebRtcSessionClient({
  onStatus: (s) => {
    statusText = s;
    render();
  },
});

async function init() {
  prfSupported = await supportsWebAuthnPrf();
  render();
  // Verify WebCrypto non-extractable key generation works immediately
  const id = await generateEphemeralP256Identity();
  statusText = `Ephemeral P-256 ready (${id.pubkeySec1.length}B SEC1 · WebAuthn PRF: ${prfSupported ? "yes" : "no"})`;
  render();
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

function render() {
  const root = document.getElementById("app");
  if (!root) return;
  root.replaceChildren();

  const layout = el("div", { class: "layout" });

  // Header
  const header = el("header");
  const brand = el("div", { class: "brand" }, "RemoteNovaDesk");
  brand.appendChild(el("span", { class: "badge ok" }, "Apache-2.0 · Zero-Trust P2P"));
  const badge = el("span", { class: "badge ok" }, statusText);
  header.append(brand, badge);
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
    const code = el("input", { placeholder: "Host ID or Assist Code (XXXX-XXXX)" });
    const connectBtn = el("button", { class: "primary" }, "Connect P2P");
    connectBtn.addEventListener("click", async () => {
      const targetRelay = relay.value.trim();
      relayUrlValue = targetRelay;
      const targetHost = code.value.trim();
      if (!targetHost) {
        statusText = "Enter a Host ID or Remote Assist code first";
        render();
        return;
      }
      try {
        const info = await fetchServerInfo(targetRelay);
        statusText = `Server v${info.version} (${info.auth_mode}) — connecting…`;
        render();
      } catch {
        // Proceed straight to WebSocket attempt even if CORS/health probe is unavailable
      }
      const sessId = `web-${Date.now().toString(36)}`;
      sessionClient.connectSignaling(targetRelay, targetHost, sessId);
    });
    aside.append(
      el("label", {}, "Signaling VPS (WSS)"),
      relay,
      el("label", {}, "Host / Remote Assist Code"),
      code,
      connectBtn,
      el("p", { class: "note" }, "Browser keys are short-TTL & never hold the Owner Root Key."),
    );
  } else if (activeAuth === "google") {
    const pass = el("input", { type: "password", placeholder: "Master Passphrase (Argon2id)" });
    const btn = el("button", { class: "primary" }, "Sign in with Google (OIDC + PKCE)");
    btn.addEventListener("click", () => {
      try {
        const startUrl = buildGoogleStartUrl(relayUrlValue, "pkce-challenge", "rnd-state");
        statusText = `Google OIDC redirect ready: ${new URL(startUrl).origin}`;
      } catch {
        statusText = "Invalid signaling relay URL";
      }
      render();
    });
    aside.append(pass, btn, el("p", { class: "note" }, "Separate static origin enforces strict CSP."));
  } else if (activeAuth === "email") {
    const email = el("input", { type: "email", placeholder: "you@example.com" });
    const pass = el("input", { type: "password", placeholder: "Master Passphrase (Argon2id)" });
    const btn = el("button", { class: "primary" }, "Send Email OTP");
    btn.addEventListener("click", async () => {
      if (!email.value.trim()) {
        statusText = "Enter an email address";
        render();
        return;
      }
      try {
        const resp = await requestOtp(relayUrlValue, "email", email.value.trim());
        statusText = `OTP requested (challenge ${resp.challenge_id.slice(0, 8)}…)`;
      } catch {
        statusText = "OTP endpoint unavailable (is AUTH_MODE=accounts enabled?)";
      }
      render();
    });
    aside.append(email, pass, btn);
  } else {
    const phone = el("input", { type: "tel", placeholder: "+48..." });
    const pass = el("input", { type: "password", placeholder: "Master Passphrase (Argon2id)" });
    const btn = el("button", { class: "primary" }, "Send SMS OTP");
    btn.addEventListener("click", async () => {
      if (!phone.value.trim()) {
        statusText = "Enter a phone number";
        render();
        return;
      }
      try {
        const resp = await requestOtp(relayUrlValue, "sms", phone.value.trim());
        statusText = `SMS OTP requested (Plane A only · ${resp.challenge_id.slice(0, 8)}…)`;
      } catch {
        statusText = "SMS OTP webhook not configured on this signaling server";
      }
      render();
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
    render();
  });
  aside.appendChild(presetSelect);

  const mbpsLabel = el("label", {}, `Max Bitrate: ${maxMbps} Mbps`);
  const mbpsRange = el("input", { type: "range", min: "1", max: "150", value: String(maxMbps) });
  mbpsRange.addEventListener("input", () => {
    maxMbps = Number(mbpsRange.value);
    mbpsLabel.firstChild!.textContent = `Max Bitrate: ${maxMbps} Mbps`;
  });
  const fpsLabel = el("label", {}, `Max FPS: ${maxFps}`);
  const fpsRange = el("input", { type: "range", min: "10", max: "240", value: String(maxFps) });
  fpsRange.addEventListener("input", () => {
    maxFps = Number(fpsRange.value);
    fpsLabel.firstChild!.textContent = `Max FPS: ${maxFps}`;
  });
  aside.append(mbpsLabel, mbpsRange, fpsLabel, fpsRange);

  layout.appendChild(aside);

  // Main viewport + soft keys
  const main = el("main");
  const viewport = el("div", { class: "viewport" });
  const video = el("video", { autoplay: "", playsinline: "", muted: "" });
  viewport.appendChild(video);

  const softkeys = el("div", { class: "softkeys" });
  const ptrBtn = el("button", {}, "FPS Pointer Lock");
  ptrBtn.addEventListener("click", () => void requestRawPointerLock(viewport));
  const kbBtn = el("button", {}, "Fullscreen + Keyboard Lock");
  kbBtn.addEventListener("click", async () => {
    await viewport.requestFullscreen().catch(() => undefined);
    const locked = await requestGamingKeyboardLock();
    statusText = locked ? "Keyboard Lock active (Alt+Tab/Esc captured)" : "Keyboard Lock unsupported in this browser";
    render();
  });
  softkeys.append(
    ptrBtn,
    kbBtn,
    el("button", {}, "Alt+Tab"),
    el("button", {}, "Win"),
    el("button", {}, "Ctrl+Alt+Del"),
    el("button", {}, "Clipboard"),
  );
  main.append(viewport, softkeys);
  layout.appendChild(main);

  root.appendChild(layout);
}

void init();
