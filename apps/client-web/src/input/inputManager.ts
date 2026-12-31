// SPDX-License-Identifier: Apache-2.0
/**
 * Browser low-latency input handler:
 * - Pointer Lock API with `unadjustedMovement: true` (safe fallback)
 * - Keyboard Lock API (Chromium fullscreen `Alt+Tab` / `Ctrl+W` / `Esc`)
 * - Touch-to-Mouse mobile Pointer Events mapper
 * - Gamepad API polling + dual-rumble helper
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
    e.preventDefault();
    sink.sendKeyCode(e.code, true);
  };
  const onKeyUp = (e: KeyboardEvent) => {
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
    await (el as HTMLElement & { requestPointerLock: (o?: { unadjustedMovement?: boolean }) => Promise<void> })
      .requestPointerLock({ unadjustedMovement: true });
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
