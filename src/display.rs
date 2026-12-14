//! The framebuffer: one shared image of the guest's screen, and the ways to look at it.
//!
//! Pixels are stored as **R, G, B, X** bytes per pixel (X unused), row-major, no padding. That is what the engine
//! writes, and it converts cheaply into every output this binary has:
//!
//! - **Desktop window** (`desktop` module, X11): [`Framebuffer::to_u32_rgb`] gives `0x00RRGGBB` words;
//! - **VNC** (`vnc` module): [`Framebuffer::to_rfb_rgbx32`] gives little-endian RGBX (B, G, R, X bytes);
//! - **Screenshots**: [`Framebuffer::write_ppm`] writes a dependency-free binary PPM.
//!
//! Consumers only read. The version counter means an idle guest costs no rendering work at all.

use std::io::{self, Write};
use std::path::Path;
use std::sync::Mutex;

/// One frame: `width * height * 4` bytes of R, G, B, X.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

impl Frame {
    /// A frame filled with one colour, for the "no signal" screen and for tests.
    pub fn solid(width: u32, height: u32, rgb: [u8; 3]) -> Self {
        let mut pixels = Vec::with_capacity(width as usize * height as usize * 4);
        for _ in 0..width * height {
            pixels.extend_from_slice(&[rgb[0], rgb[1], rgb[2], 0]);
        }
        Frame { width, height, pixels }
    }

    /// True when the buffer really is `width * height * 4` bytes. Every encoder relies on it.
    pub fn is_consistent(&self) -> bool {
        self.pixels.len() == self.width as usize * self.height as usize * 4
    }

    /// The (r, g, b) of one pixel, or `None` outside the frame.
    pub fn pixel(&self, x: u32, y: u32) -> Option<[u8; 3]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let at = (y * self.width + x) as usize * 4;
        Some([self.pixels[at], self.pixels[at + 1], self.pixels[at + 2]])
    }

    /// Sets one pixel; out-of-range writes are ignored (a buggy renderer must not corrupt the buffer).
    pub fn set(&mut self, x: u32, y: u32, rgb: [u8; 3]) {
        if x >= self.width || y >= self.height {
            return;
        }
        let at = (y * self.width + x) as usize * 4;
        self.pixels[at..at + 4].copy_from_slice(&[rgb[0], rgb[1], rgb[2], 0]);
    }
}

#[derive(Debug)]
struct Inner {
    frame: Frame,
    version: u64,
}

/// A frame plus a version counter, shared by the machine and every display it has.
#[derive(Debug)]
pub struct Framebuffer {
    inner: Mutex<Inner>,
}

impl Framebuffer {
    pub fn new(width: u32, height: u32) -> Self {
        Framebuffer {
            inner: Mutex::new(Inner {
                frame: Frame::solid(width, height, [0, 0, 0]),
                version: 0,
            }),
        }
    }

    /// The current frame and its version, in one lock.
    pub fn snapshot(&self) -> (u64, Frame) {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        (inner.version, inner.frame.clone())
    }

    pub fn version(&self) -> u64 {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).version
    }

    pub fn size(&self) -> (u32, u32) {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        (inner.frame.width, inner.frame.height)
    }

    /// Replaces the frame. Inconsistent buffers are rejected: a truncated engine frame must not be shown.
    pub fn replace(&self, frame: Frame) {
        if !frame.is_consistent() {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.frame = frame;
        inner.version += 1;
    }

    /// Mutates the frame in place and bumps the version once, for renderers that draw many small things.
    pub fn update(&self, draw: impl FnOnce(&mut Frame)) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        draw(&mut inner.frame);
        inner.version += 1;
    }

    /// Pixels for a desktop window: one `0x00RRGGBB` word per pixel (minifb's `update_with_buffer` format).
    pub fn to_u32_rgb(frame: &Frame) -> Vec<u32> {
        frame
            .pixels
            .chunks_exact(4)
            .map(|px| ((px[0] as u32) << 16) | ((px[1] as u32) << 8) | px[2] as u32)
            .collect()
    }

    /// The frame as VNC "32 bits per pixel, true colour, little endian" bytes: B, G, R, X per pixel.
    pub fn to_rfb_rgbx32(frame: &Frame) -> Vec<u8> {
        let mut out = Vec::with_capacity(frame.pixels.len());
        for px in frame.pixels.chunks_exact(4) {
            out.extend_from_slice(&[px[2], px[1], px[0], 0]);
        }
        out
    }

    /// A binary PPM (P6) screenshot. No image crate needed and every viewer reads it.
    pub fn write_ppm(&self, path: &Path) -> io::Result<()> {
        let (_, frame) = self.snapshot();
        let mut file = std::fs::File::create(path)?;
        write!(file, "P6\n{} {}\n255\n", frame.width, frame.height)?;
        for px in frame.pixels.chunks_exact(4) {
            file.write_all(&px[..3])?;
        }
        file.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_is_rgba_bytes_per_pixel() {
        let mut frame = Frame::solid(2, 2, [10, 20, 30]);
        assert!(frame.is_consistent());
        assert_eq!(Some([10, 20, 30]), frame.pixel(1, 1));
        frame.set(1, 1, [1, 2, 3]);
        assert_eq!(Some([1, 2, 3]), frame.pixel(1, 1));
        assert_eq!(None, frame.pixel(2, 2));
        frame.set(99, 99, [255, 255, 255]);
        assert_eq!(2 * 2 * 4, frame.pixels.len());
    }

    #[test]
    fn vnc_pixels_are_little_endian_rgbx() {
        let frame = Frame::solid(1, 1, [0x11, 0x22, 0x33]);
        assert_eq!(vec![0x33, 0x22, 0x11, 0], Framebuffer::to_rfb_rgbx32(&frame));
    }

    #[test]
    fn desktop_words_are_packed_rgb() {
        let frame = Frame::solid(1, 1, [0x11, 0x22, 0x33]);
        assert_eq!(vec![0x0011_2233], Framebuffer::to_u32_rgb(&frame));
    }

    #[test]
    fn versions_only_move_when_the_frame_changes() {
        let fb = Framebuffer::new(4, 4);
        assert_eq!(0, fb.version());
        fb.update(|f| f.set(0, 0, [1, 2, 3]));
        assert_eq!(1, fb.version());
        assert_eq!(Some([1, 2, 3]), fb.snapshot().1.pixel(0, 0));
        fb.replace(Frame {
            width: 8,
            height: 8,
            pixels: vec![0; 3],
        });
        assert_eq!(1, fb.version());
        assert_eq!((4, 4), fb.size());
    }

    #[test]
    fn ppm_screenshots_have_a_header_and_rgb_bytes() {
        let dir = std::env::temp_dir().join(format!("aemu-display-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("shot.ppm");
        let fb = Framebuffer::new(2, 1);
        fb.update(|f| {
            f.set(0, 0, [255, 0, 0]);
            f.set(1, 0, [0, 255, 0]);
        });
        fb.write_ppm(&path).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(b"P6\n2 1\n255\n", &bytes[..11]);
        assert_eq!(&[255, 0, 0, 0, 255, 0], &bytes[11..]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
