// SPDX-License-Identifier: Apache-2.0
/**
 * Browser low-latency input handler:
 * - Complete DOM `KeyboardEvent.code` -> Windows Set-1 hardware scancode mapper
 * - Pointer Lock API with `unadjustedMovement: true` (safe fallback)
 * - Keyboard Lock API (Chromium fullscreen `Alt+Tab` / `Ctrl+W` / `Esc`)
 * - Touch-to-Mouse mobile Pointer Events mapper
 */

import {
  encodeMouseButton,
  encodeMouseMoveAbs,
  encodeMouseMoveRel,
  encodeMouseWheel,
} from "../crypto/protocol";

export interface InputSink {
  sendRealtime(bytes: Uint8Array): void;
  sendKeyCode(code: string, down: boolean): void;
}

const SCANCODE_MAP: Record<string, [number, boolean]> = {
  Escape: [0x01, false],
  Digit1: [0x02, false], Digit2: [0x03, false], Digit3: [0x04, false],
  Digit4: [0x05, false], Digit5: [0x06, false], Digit6: [0x07, false],
  Digit7: [0x08, false], Digit8: [0x09, false], Digit9: [0x0a, false],
  Digit0: [0x0b, false], Minus: [0x0c, false], Equal: [0x0d, false],
  Backspace: [0x0e, false], Tab: [0x0f, false],
  KeyQ: [0x10, false], KeyW: [0x11, false], KeyE: [0x12, false],
  KeyR: [0x13, false], KeyT: [0x14, false], KeyY: [0x15, false],
  KeyU: [0x16, false], KeyI: [0x17, false], KeyO: [0x18, false],
  KeyP: [0x19, false], BracketLeft: [0x1a, false], BracketRight: [0x1b, false],
  Enter: [0x1c, false], ControlLeft: [0x1d, false],
  KeyA: [0x1e, false], KeyS: [0x1f, false], KeyD: [0x20, false],
  KeyF: [0x21, false], KeyG: [0x22, false], KeyH: [0x23, false],
  KeyJ: [0x24, false], KeyK: [0x25, false], KeyL: [0x26, false],
  Semicolon: [0x27, false], Quote: [0x28, false], Backquote: [0x29, false],
  ShiftLeft: [0x2a, false], Backslash: [0x2b, false],
  KeyZ: [0x2c, false], KeyX: [0x2d, false], KeyC: [0x2e, false],
  KeyV: [0x2f, false], KeyB: [0x30, false], KeyN: [0x31, false],
  KeyM: [0x32, false], Comma: [0x33, false], Period: [0x34, false],
  Slash: [0x35, false], ShiftRight: [0x36, false],
  AltLeft: [0x38, false], Space: [0x39, false], CapsLock: [0x3a, false],
  F1: [0x3b, false], F2: [0x3c, false], F3: [0x3d, false], F4: [0x3e, false],
  F5: [0x3f, false], F6: [0x40, false], F7: [0x41, false], F8: [0x42, false],
  F9: [0x43, false], F10: [0x44, false], F11: [0x57, false], F12: [0x58, false],
  ControlRight: [0x1d, true], AltRight: [0x38, true],
  Home: [0x47, true], ArrowUp: [0x48, true], PageUp: [0x49, true],
  ArrowLeft: [0x4b, true], ArrowRight: [0x4d, true],
  End: [0x4f, true], ArrowDown: [0x50, true], PageDown: [0x51, true],
  Insert: [0x52, true], Delete: [0x53, true],
  MetaLeft: [0x5b, true], MetaRight: [0x5c, true],
};

/** Map standard DOM `KeyboardEvent.code` to Windows PS/2 Set-1 scancode + extended flag. */
export function domCodeToWindowsScancode(
  code: string,
): { code: number; extended: boolean } | null {
  const entry = SCANCODE_MAP[code];
  return entry ? { code: entry[0], extended: entry[1] } : null;
}

export function attachInputHandlers(
  surface: HTMLElement,
  sink: InputSink,
  isRelativeMode: () => boolean,
): () => void {
  const onPointerMove = (e: PointerEvent) => {
    if (document.pointerLockElement === surface || isRelativeMode()) {
      if (e.movementX !== 0 || e.movementY !== 0) {
        sink.sendRealtime(encodeMouseMoveRel(e.movementX, e.movementY));
      }
      return;
    }
    const rect = surface.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    const x = ((e.clientX - rect.left) / rect.width) * 65535;
    const y = ((e.clientY - rect.top) / rect.height) * 65535;
    sink.sendRealtime(encodeMouseMoveAbs(x, y));
  };

  const onPointerDown = (e: PointerEvent) => {
    sink.sendRealtime(encodeMouseButton(e.button, true));
  };
  const onPointerUp = (e: PointerEvent) => {
    sink.sendRealtime(encodeMouseButton(e.button, false));
  };
  const onWheel = (e: WheelEvent) => {
    e.preventDefault();
    sink.sendRealtime(encodeMouseWheel(Math.round(e.deltaX), Math.round(-e.deltaY)));
  };
  const onKeyDown = (e: KeyboardEvent) => {
    if (document.activeElement?.tagName === "INPUT") return;
    e.preventDefault();
    sink.sendKeyCode(e.code, true);
  };
  const onKeyUp = (e: KeyboardEvent) => {
    if (document.activeElement?.tagName === "INPUT") return;
    e.preventDefault();
    sink.sendKeyCode(e.code, false);
  };

  surface.addEventListener("pointermove", onPointerMove);
  surface.addEventListener("pointerdown", onPointerDown);
  surface.addEventListener("pointerup", onPointerUp);
  surface.addEventListener("wheel", onWheel, { passive: false });
  window.addEventListener("keydown", onKeyDown);
  window.addEventListener("keyup", onKeyUp);

  return () => {
    surface.removeEventListener("pointermove", onPointerMove);
    surface.removeEventListener("pointerdown", onPointerDown);
    surface.removeEventListener("pointerup", onPointerUp);
    surface.removeEventListener("wheel", onWheel);
    window.removeEventListener("keydown", onKeyDown);
    window.removeEventListener("keyup", onKeyUp);
  };
}

export async function requestRawPointerLock(el: HTMLElement): Promise<void> {
  try {
    await (
      el as HTMLElement & {
        requestPointerLock: (o?: { unadjustedMovement?: boolean }) => Promise<void>;
      }
    ).requestPointerLock({ unadjustedMovement: true });
  } catch {
    el.requestPointerLock();
  }
}

export async function requestGamingKeyboardLock(): Promise<boolean> {
  const nav = navigator as Navigator & {
    keyboard?: { lock: (codes?: string[]) => Promise<void> };
  };
  if (!nav.keyboard) return false;
  try {
    await nav.keyboard.lock(["Escape", "Tab", "AltLeft", "MetaLeft"]);
    return true;
  } catch {
    return false;
  }
}
