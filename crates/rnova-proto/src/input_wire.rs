// SPDX-License-Identifier: Apache-2.0
//! Compact little-endian binary codec for the unreliable `"input-rt"` DataChannel
//! (mouse deltas, absolute pointers, buttons, wheel, and gamepad state/rumble).
//!
//! Zero JSON overhead — wire-identical across Rust, TypeScript Web PWA, and Kotlin Android.

use crate::codec::ProtoError;

pub const TAG_MOUSE_MOVE_ABS: u8 = 0x01;
pub const TAG_MOUSE_MOVE_REL: u8 = 0x02;
pub const TAG_MOUSE_BUTTON: u8 = 0x03;
pub const TAG_MOUSE_WHEEL: u8 = 0x04;
pub const TAG_GAMEPAD_STATE: u8 = 0x05;
pub const TAG_GAMEPAD_RUMBLE: u8 = 0x06;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MouseButtonId {
    Left = 0,
    Right = 1,
    Middle = 2,
    Back = 3,
    Forward = 4,
}

impl MouseButtonId {
    pub fn from_u8(v: u8) -> Result<Self, ProtoError> {
        match v {
            0 => Ok(Self::Left),
            1 => Ok(Self::Right),
            2 => Ok(Self::Middle),
            3 => Ok(Self::Back),
            4 => Ok(Self::Forward),
            other => Err(ProtoError::InvalidInputFrame(format!(
                "unknown mouse button id: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RealtimeInput {
    /// Absolute normalized coordinates `[0..=65535]` over the virtual desktop.
    MouseMoveAbs { x: u16, y: u16 },
    /// Relative raw mouse deltas (gaming / Pointer Lock FPS mode).
    MouseMoveRel { dx: i16, dy: i16 },
    /// Mouse button press/release.
    MouseButton { button: MouseButtonId, down: bool },
    /// Vertical and horizontal wheel deltas (Windows WHEEL_DELTA=120 units).
    MouseWheel { delta_x: i16, delta_y: i16 },
    /// Standard gamepad state snapshot (Xbox / DualSense compatible).
    GamepadState {
        index: u8,
        buttons: u16,
        left_trigger: u8,
        right_trigger: u8,
        lx: i16,
        ly: i16,
        rx: i16,
        ry: i16,
    },
    /// Host -> Client haptic rumble command.
    GamepadRumble {
        index: u8,
        strong_motor: u8,
        weak_motor: u8,
        duration_ms: u16,
    },
}

impl RealtimeInput {
    pub fn encode(&self, out: &mut Vec<u8>) {
        match *self {
            Self::MouseMoveAbs { x, y } => {
                out.push(TAG_MOUSE_MOVE_ABS);
                out.extend_from_slice(&x.to_le_bytes());
                out.extend_from_slice(&y.to_le_bytes());
            }
            Self::MouseMoveRel { dx, dy } => {
                out.push(TAG_MOUSE_MOVE_REL);
                out.extend_from_slice(&dx.to_le_bytes());
                out.extend_from_slice(&dy.to_le_bytes());
            }
            Self::MouseButton { button, down } => {
                out.push(TAG_MOUSE_BUTTON);
                out.push(button as u8);
                out.push(u8::from(down));
            }
            Self::MouseWheel { delta_x, delta_y } => {
                out.push(TAG_MOUSE_WHEEL);
                out.extend_from_slice(&delta_x.to_le_bytes());
                out.extend_from_slice(&delta_y.to_le_bytes());
            }
            Self::GamepadState {
                index,
                buttons,
                left_trigger,
                right_trigger,
                lx,
                ly,
                rx,
                ry,
            } => {
                out.push(TAG_GAMEPAD_STATE);
                out.push(index);
                out.extend_from_slice(&buttons.to_le_bytes());
                out.push(left_trigger);
                out.push(right_trigger);
                out.extend_from_slice(&lx.to_le_bytes());
                out.extend_from_slice(&ly.to_le_bytes());
                out.extend_from_slice(&rx.to_le_bytes());
                out.extend_from_slice(&ry.to_le_bytes());
            }
            Self::GamepadRumble {
                index,
                strong_motor,
                weak_motor,
                duration_ms,
            } => {
                out.push(TAG_GAMEPAD_RUMBLE);
                out.push(index);
                out.push(strong_motor);
                out.push(weak_motor);
                out.extend_from_slice(&duration_ms.to_le_bytes());
            }
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(16);
        self.encode(&mut buf);
        buf
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let (&tag, rest) = bytes
            .split_first()
            .ok_or_else(|| ProtoError::InvalidInputFrame("empty frame".into()))?;
        match tag {
            TAG_MOUSE_MOVE_ABS => {
                if rest.len() != 4 {
                    return Err(ProtoError::InvalidInputFrame(format!(
                        "MouseMoveAbs expected 4 payload bytes, got {}",
                        rest.len()
                    )));
                }
                Ok(Self::MouseMoveAbs {
                    x: u16::from_le_bytes([rest[0], rest[1]]),
                    y: u16::from_le_bytes([rest[2], rest[3]]),
                })
            }
            TAG_MOUSE_MOVE_REL => {
                if rest.len() != 4 {
                    return Err(ProtoError::InvalidInputFrame(format!(
                        "MouseMoveRel expected 4 payload bytes, got {}",
                        rest.len()
                    )));
                }
                Ok(Self::MouseMoveRel {
                    dx: i16::from_le_bytes([rest[0], rest[1]]),
                    dy: i16::from_le_bytes([rest[2], rest[3]]),
                })
            }
            TAG_MOUSE_BUTTON => {
                if rest.len() != 2 {
                    return Err(ProtoError::InvalidInputFrame(format!(
                        "MouseButton expected 2 payload bytes, got {}",
                        rest.len()
                    )));
                }
                let down = match rest[1] {
                    0 => false,
                    1 => true,
                    v => {
                        return Err(ProtoError::InvalidInputFrame(format!(
                            "invalid button state byte: {v}"
                        )))
                    }
                };
                Ok(Self::MouseButton {
                    button: MouseButtonId::from_u8(rest[0])?,
                    down,
                })
            }
            TAG_MOUSE_WHEEL => {
                if rest.len() != 4 {
                    return Err(ProtoError::InvalidInputFrame(format!(
                        "MouseWheel expected 4 payload bytes, got {}",
                        rest.len()
                    )));
                }
                Ok(Self::MouseWheel {
                    delta_x: i16::from_le_bytes([rest[0], rest[1]]),
                    delta_y: i16::from_le_bytes([rest[2], rest[3]]),
                })
            }
            TAG_GAMEPAD_STATE => {
                if rest.len() != 13 {
                    return Err(ProtoError::InvalidInputFrame(format!(
                        "GamepadState expected 13 payload bytes, got {}",
                        rest.len()
                    )));
                }
                Ok(Self::GamepadState {
                    index: rest[0],
                    buttons: u16::from_le_bytes([rest[1], rest[2]]),
                    left_trigger: rest[3],
                    right_trigger: rest[4],
                    lx: i16::from_le_bytes([rest[5], rest[6]]),
                    ly: i16::from_le_bytes([rest[7], rest[8]]),
                    rx: i16::from_le_bytes([rest[9], rest[10]]),
                    ry: i16::from_le_bytes([rest[11], rest[12]]),
                })
            }
            TAG_GAMEPAD_RUMBLE => {
                if rest.len() != 5 {
                    return Err(ProtoError::InvalidInputFrame(format!(
                        "GamepadRumble expected 5 payload bytes, got {}",
                        rest.len()
                    )));
                }
                Ok(Self::GamepadRumble {
                    index: rest[0],
                    strong_motor: rest[1],
                    weak_motor: rest[2],
                    duration_ms: u16::from_le_bytes([rest[3], rest[4]]),
                })
            }
            other => Err(ProtoError::InvalidInputFrame(format!(
                "unknown input tag: 0x{other:02x}"
            ))),
        }
    }
}
