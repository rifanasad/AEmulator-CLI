//! `aemu desktop`: the guest on your actual screen, in a native window — the QEMU-style display.
//!
//! `minifb` gives us a window and a blit, on X11, Windows and macOS, with no GUI framework and no renderer to
//! configure. The framebuffer is converted to packed `0x00RRGGBB` words and handed to the window at the requested
//! frame rate. Keyboard and pointer events use the same `Machine` input methods as VNC, so an engine sees one
//! consistent protocol regardless of the display. Closing the window (or Escape) stops the machine.
//!
//! This module is compiled on desktop platforms only. Android has no such window: there the displays are `vnc` and
//! `vnc.web` (see docs/compatibility.md).

#![cfg(not(target_os = "android"))]

use crate::display::Framebuffer;
use crate::error::{msg, Result};
use crate::machine::Machine;
use minifb::{Key, KeyRepeat, MouseButton, MouseMode, Window, WindowOptions};
use std::sync::Arc;
use std::time::Duration;

/// Opens the window and presents frames until the window closes or the machine stops. Returns how many frames were
/// presented, so the caller (and the CI smoke test) can prove pixels actually reached a window.
pub fn run(machine: &Arc<Machine>, title: &str, fps: u32) -> Result<u64> {
    let (width, height) = machine.framebuffer().size();
    let mut window = Window::new(title, width as usize, height as usize, WindowOptions::default()).map_err(|e| {
        crate::error::Error::Message(format!(
            "cannot open a display window: {e} (is a desktop/X11 available? Try 'aemu vnc' or 'aemu vnc.web')"
        ))
    })?;
    let tick = Duration::from_millis((1000 / fps.max(1)) as u64);
    let mut presented = 0u64;
    let mut last_version = u64::MAX;
    let mut held_keys = Vec::new();
    let mut last_mouse = None;
    while window.is_open() && !machine.is_finished() {
        if window.is_key_down(Key::Escape) {
            machine.stop()?;
            break;
        }

        // KeyRepeat::No gives one down event; comparing the held set produces the matching up event. Unknown keys
        // are ignored rather than inventing a keysym the engine cannot interpret.
        for key in window.get_keys_pressed(KeyRepeat::No) {
            if let Some(keysym) = keysym(key) {
                let _ = machine.key(keysym, true);
            }
        }
        let current_keys = window.get_keys();
        for key in held_keys.iter().copied().filter(|key| !current_keys.contains(key)) {
            if let Some(keysym) = keysym(key) {
                let _ = machine.key(keysym, false);
            }
        }
        held_keys = current_keys;

        let buttons = button_mask(
            window.get_mouse_down(MouseButton::Left),
            window.get_mouse_down(MouseButton::Middle),
            window.get_mouse_down(MouseButton::Right),
        );
        if let Some((x, y)) = window.get_mouse_pos(MouseMode::Clamp) {
            let (window_width, window_height) = window.get_size();
            if let Some((x, y)) = scale_mouse(x, y, window_width, window_height, width, height) {
                let mouse = (x, y, buttons);
                if last_mouse != Some(mouse) {
                    let _ = machine.mouse(x, y, buttons);
                    last_mouse = Some(mouse);
                }
            }
        }

        let (version, frame) = machine.framebuffer().snapshot();
        if version != last_version {
            let buffer = Framebuffer::to_u32_rgb(&frame);
            window
                .update_with_buffer(&buffer, frame.width as usize, frame.height as usize)
                .map_err(|e| crate::error::Error::Message(format!("cannot present a frame: {e}")))?;
            presented += 1;
            last_version = version;
        } else {
            // nothing new: still pump window events, but do not re-upload an unchanged frame
            window.update();
        }
        std::thread::sleep(tick);
    }
    if window.is_open() {
        // the machine stopped on its own (monitor "stop", engine exit): the window goes away with it
        Ok(presented)
    } else {
        machine.stop()?;
        Ok(presented)
    }
}

/// VNC buttons 1, 2 and 3 are bits 0, 1 and 2 respectively.
fn button_mask(left: bool, middle: bool, right: bool) -> u8 {
    u8::from(left) | (u8::from(middle) << 1) | (u8::from(right) << 2)
}

/// Converts clamped window coordinates to absolute framebuffer coordinates. This stays correct after a resize and
/// never produces a coordinate just beyond the final pixel.
fn scale_mouse(
    x: f32,
    y: f32,
    window_width: usize,
    window_height: usize,
    frame_width: u32,
    frame_height: u32,
) -> Option<(i32, i32)> {
    if !x.is_finite() || !y.is_finite() || window_width == 0 || window_height == 0 || frame_width == 0 || frame_height == 0 {
        return None;
    }
    let scaled_x = if window_width == 1 {
        0.0
    } else {
        (x * frame_width.saturating_sub(1) as f32 / (window_width - 1) as f32).round()
    };
    let scaled_y = if window_height == 1 {
        0.0
    } else {
        (y * frame_height.saturating_sub(1) as f32 / (window_height - 1) as f32).round()
    };
    Some((
        scaled_x.clamp(0.0, frame_width.saturating_sub(1) as f32) as i32,
        scaled_y.clamp(0.0, frame_height.saturating_sub(1) as f32) as i32,
    ))
}

/// Maps a physical minifb key to an X11/RFB keysym. Letters use their lowercase keysym; Shift is a separate event,
/// exactly as it is on the wire in VNC.
fn keysym(key: Key) -> Option<i32> {
    let code = match key {
        Key::Key0 => 0x30,
        Key::Key1 => 0x31,
        Key::Key2 => 0x32,
        Key::Key3 => 0x33,
        Key::Key4 => 0x34,
        Key::Key5 => 0x35,
        Key::Key6 => 0x36,
        Key::Key7 => 0x37,
        Key::Key8 => 0x38,
        Key::Key9 => 0x39,
        Key::A => 0x61,
        Key::B => 0x62,
        Key::C => 0x63,
        Key::D => 0x64,
        Key::E => 0x65,
        Key::F => 0x66,
        Key::G => 0x67,
        Key::H => 0x68,
        Key::I => 0x69,
        Key::J => 0x6a,
        Key::K => 0x6b,
        Key::L => 0x6c,
        Key::M => 0x6d,
        Key::N => 0x6e,
        Key::O => 0x6f,
        Key::P => 0x70,
        Key::Q => 0x71,
        Key::R => 0x72,
        Key::S => 0x73,
        Key::T => 0x74,
        Key::U => 0x75,
        Key::V => 0x76,
        Key::W => 0x77,
        Key::X => 0x78,
        Key::Y => 0x79,
        Key::Z => 0x7a,
        Key::F1 => 0xffbe,
        Key::F2 => 0xffbf,
        Key::F3 => 0xffc0,
        Key::F4 => 0xffc1,
        Key::F5 => 0xffc2,
        Key::F6 => 0xffc3,
        Key::F7 => 0xffc4,
        Key::F8 => 0xffc5,
        Key::F9 => 0xffc6,
        Key::F10 => 0xffc7,
        Key::F11 => 0xffc8,
        Key::F12 => 0xffc9,
        Key::F13 => 0xffca,
        Key::F14 => 0xffcb,
        Key::F15 => 0xffcc,
        Key::Down => 0xff54,
        Key::Left => 0xff51,
        Key::Right => 0xff53,
        Key::Up => 0xff52,
        Key::Apostrophe => 0x27,
        Key::Backquote => 0x60,
        Key::Backslash => 0x5c,
        Key::Comma => 0x2c,
        Key::Equal => 0x3d,
        Key::LeftBracket => 0x5b,
        Key::Minus => 0x2d,
        Key::Period => 0x2e,
        Key::RightBracket => 0x5d,
        Key::Semicolon => 0x3b,
        Key::Slash => 0x2f,
        Key::Backspace => 0xff08,
        Key::Delete => 0xffff,
        Key::End => 0xff57,
        Key::Enter | Key::NumPadEnter => 0xff0d,
        Key::Escape => 0xff1b,
        Key::Home => 0xff50,
        Key::Insert => 0xff63,
        Key::Menu => 0xff67,
        Key::PageDown => 0xff56,
        Key::PageUp => 0xff55,
        Key::Pause => 0xff13,
        Key::Space => 0x20,
        Key::Tab => 0xff09,
        Key::NumLock => 0xff7f,
        Key::CapsLock => 0xffe5,
        Key::ScrollLock => 0xff14,
        Key::LeftShift => 0xffe1,
        Key::RightShift => 0xffe2,
        Key::LeftCtrl => 0xffe3,
        Key::RightCtrl => 0xffe4,
        Key::NumPad0 => 0xffb0,
        Key::NumPad1 => 0xffb1,
        Key::NumPad2 => 0xffb2,
        Key::NumPad3 => 0xffb3,
        Key::NumPad4 => 0xffb4,
        Key::NumPad5 => 0xffb5,
        Key::NumPad6 => 0xffb6,
        Key::NumPad7 => 0xffb7,
        Key::NumPad8 => 0xffb8,
        Key::NumPad9 => 0xffb9,
        Key::NumPadDot => 0xffae,
        Key::NumPadSlash => 0xffaf,
        Key::NumPadAsterisk => 0xffaa,
        Key::NumPadMinus => 0xffad,
        Key::NumPadPlus => 0xffab,
        Key::LeftAlt => 0xffe9,
        Key::RightAlt => 0xffea,
        Key::LeftSuper => 0xffeb,
        Key::RightSuper => 0xffec,
        Key::Unknown | Key::Count => return None,
    };
    Some(code)
}

/// A desktop window needs a desktop. A clear error beats a silent failure over SSH.
pub fn available() -> Result<()> {
    if std::env::var_os("DISPLAY").is_none() && cfg!(target_os = "linux") {
        return msg(
            "no DISPLAY is set, so there is no desktop window to draw into. Use 'aemu vnc' or 'aemu vnc.web', or run inside X11/Xvfb",
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_map_to_rfb_keysyms() {
        assert_eq!(Some(0x61), keysym(Key::A));
        assert_eq!(Some(0x7a), keysym(Key::Z));
        assert_eq!(Some(0x30), keysym(Key::Key0));
        assert_eq!(Some(0x39), keysym(Key::Key9));
        assert_eq!(Some(0xff0d), keysym(Key::Enter));
        assert_eq!(Some(0xff08), keysym(Key::Backspace));
        assert_eq!(Some(0xff51), keysym(Key::Left));
        assert_eq!(Some(0xff52), keysym(Key::Up));
        assert_eq!(Some(0x20), keysym(Key::Space));
        assert_eq!(Some(0xffbe), keysym(Key::F1));
        assert_eq!(Some(0xffe3), keysym(Key::LeftCtrl));
        assert_eq!(None, keysym(Key::Unknown));
    }

    #[test]
    fn mouse_coordinates_scale_and_clamp_to_the_frame() {
        assert_eq!(Some((0, 0)), scale_mouse(0.0, 0.0, 200, 100, 640, 480));
        assert_eq!(Some((321, 242)), scale_mouse(100.0, 50.0, 200, 100, 640, 480));
        assert_eq!(Some((639, 479)), scale_mouse(199.0, 99.0, 200, 100, 640, 480));
        assert_eq!(Some((639, 479)), scale_mouse(999.0, 999.0, 200, 100, 640, 480));
        assert_eq!(Some((0, 0)), scale_mouse(-1.0, -1.0, 200, 100, 640, 480));
        assert_eq!(None, scale_mouse(0.0, 0.0, 0, 100, 640, 480));
        assert_eq!(None, scale_mouse(f32::NAN, 0.0, 200, 100, 640, 480));
    }

    #[test]
    fn mouse_buttons_use_the_vnc_bit_layout() {
        assert_eq!(0, button_mask(false, false, false));
        assert_eq!(1, button_mask(true, false, false));
        assert_eq!(2, button_mask(false, true, false));
        assert_eq!(4, button_mask(false, false, true));
        assert_eq!(7, button_mask(true, true, true));
    }
}
