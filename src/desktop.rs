//! `aemu desktop`: the guest on your actual screen, in a native window — the QEMU-style display.
//!
//! `minifb` gives us a window and a blit, on X11, Windows and macOS, with no GUI framework and no renderer to
//! configure. The framebuffer is converted to packed `0x00RRGGBB` words and handed to the window at the requested
//! frame rate; closing the window (or Escape) stops the machine.
//!
//! This module is compiled on desktop platforms only. Android has no such window: there the displays are `vnc` and
//! `vnc.web` (see docs/compatibility.md).

#![cfg(not(target_os = "android"))]

use crate::display::Framebuffer;
use crate::error::{msg, Result};
use crate::machine::Machine;
use minifb::{Key, Window, WindowOptions};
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
    while window.is_open() && !machine.is_finished() {
        if window.is_key_down(Key::Escape) {
            machine.stop()?;
            break;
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

/// A desktop window needs a desktop. A clear error beats a silent failure over SSH.
pub fn available() -> Result<()> {
    if std::env::var_os("DISPLAY").is_none() && cfg!(target_os = "linux") {
        return msg(
            "no DISPLAY is set, so there is no desktop window to draw into. Use 'aemu vnc' or 'aemu vnc.web', or run inside X11/Xvfb",
        );
    }
    Ok(())
}
