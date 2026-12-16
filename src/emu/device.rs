//! Virtual devices for the execution core. This module contains no host window or I/O dependency; the shell chooses
//! how a framebuffer is displayed. The RGB565 and RGBX conversions follow the AEmulator-Plus framebuffer contract.

use crate::error::{bail, Result};

pub const MAX_FRAMEBUFFER_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    Rgb565,
    Rgbx8888,
}

impl PixelFormat {
    pub const fn bytes_per_pixel(self) -> usize {
        match self {
            Self::Rgb565 => 2,
            Self::Rgbx8888 => 4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameBuffer {
    width: u32,
    height: u32,
    format: PixelFormat,
    data: Vec<u8>,
}

impl FrameBuffer {
    pub fn new(width: u32, height: u32, format: PixelFormat) -> Result<Self> {
        if width == 0 || height == 0 {
            return bail("framebuffer dimensions must be nonzero");
        }
        let length = (width as u64)
            .checked_mul(height as u64)
            .and_then(|pixels| pixels.checked_mul(format.bytes_per_pixel() as u64))
            .ok_or_else(|| crate::Error::new("framebuffer dimensions overflow its byte length"))?;
        if length > MAX_FRAMEBUFFER_BYTES as u64 || length > usize::MAX as u64 {
            return bail(format!(
                "framebuffer {width}x{height} exceeds the {MAX_FRAMEBUFFER_BYTES}-byte limit"
            ));
        }
        Ok(Self {
            width,
            height,
            format,
            data: vec![0; length as usize],
        })
    }

    pub const fn width(&self) -> u32 {
        self.width
    }

    pub const fn height(&self) -> u32 {
        self.height
    }

    pub const fn format(&self) -> PixelFormat {
        self.format
    }

    pub const fn stride_bytes(&self) -> usize {
        self.width as usize * self.format.bytes_per_pixel()
    }

    pub fn bytes(&self) -> &[u8] {
        &self.data
    }

    pub fn write(&mut self, offset: usize, input: &[u8]) -> Result<()> {
        let end = offset
            .checked_add(input.len())
            .ok_or_else(|| crate::Error::new("framebuffer write offset wraps around"))?;
        if end > self.data.len() {
            return bail("framebuffer write exceeds its mapped byte length");
        }
        self.data[offset..end].copy_from_slice(input);
        Ok(())
    }

    pub fn read(&self, offset: usize, output: &mut [u8]) -> Result<()> {
        let end = offset
            .checked_add(output.len())
            .ok_or_else(|| crate::Error::new("framebuffer read offset wraps around"))?;
        if end > self.data.len() {
            return bail("framebuffer read exceeds its mapped byte length");
        }
        output.copy_from_slice(&self.data[offset..end]);
        Ok(())
    }

    /// Host-visible ARGB words, independent of the guest's byte layout. RGBX alpha is forced opaque because X is padding.
    pub fn to_argb(&self) -> Vec<u32> {
        let mut pixels = Vec::with_capacity((self.width as usize) * (self.height as usize));
        match self.format {
            PixelFormat::Rgb565 => {
                for bytes in self.data.chunks_exact(2) {
                    let value = u16::from_le_bytes([bytes[0], bytes[1]]);
                    let red = ((value >> 11) & 0x1F) as u32 * 255 / 31;
                    let green = ((value >> 5) & 0x3F) as u32 * 255 / 63;
                    let blue = (value & 0x1F) as u32 * 255 / 31;
                    pixels.push(0xFF00_0000 | (red << 16) | (green << 8) | blue);
                }
            }
            PixelFormat::Rgbx8888 => {
                for bytes in self.data.chunks_exact(4) {
                    pixels.push(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) | 0xFF00_0000);
                }
            }
        }
        pixels
    }

    pub fn pixel_argb(&self, x: u32, y: u32) -> Result<u32> {
        if x >= self.width || y >= self.height {
            return bail(format!(
                "framebuffer coordinate ({x}, {y}) is outside {}x{}",
                self.width, self.height
            ));
        }
        let index = (y as usize * self.width as usize + x as usize) * self.format.bytes_per_pixel();
        let argb = match self.format {
            PixelFormat::Rgb565 => {
                let value = u16::from_le_bytes([self.data[index], self.data[index + 1]]);
                let red = ((value >> 11) & 0x1F) as u32 * 255 / 31;
                let green = ((value >> 5) & 0x3F) as u32 * 255 / 63;
                let blue = (value & 0x1F) as u32 * 255 / 31;
                0xFF00_0000 | (red << 16) | (green << 8) | blue
            }
            PixelFormat::Rgbx8888 => {
                u32::from_le_bytes([self.data[index], self.data[index + 1], self.data[index + 2], self.data[index + 3]]) | 0xFF00_0000
            }
        };
        Ok(argb)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rgbx_and_rgb565_use_the_plus_channel_layout() {
        let mut rgbx = FrameBuffer::new(1, 1, PixelFormat::Rgbx8888).unwrap();
        rgbx.write(0, &[0x11, 0x22, 0x33, 0x00]).unwrap();
        assert_eq!(0xFF33_2211, rgbx.pixel_argb(0, 0).unwrap());
        assert_eq!(vec![0xFF33_2211], rgbx.to_argb());
        assert_eq!(4, rgbx.stride_bytes());

        let mut rgb565 = FrameBuffer::new(2, 1, PixelFormat::Rgb565).unwrap();
        rgb565.write(0, &0xF800u16.to_le_bytes()).unwrap();
        rgb565.write(2, &0x07E0u16.to_le_bytes()).unwrap();
        assert_eq!(0xFFFF_0000, rgb565.pixel_argb(0, 0).unwrap());
        assert_eq!(0xFF00_FF00, rgb565.pixel_argb(1, 0).unwrap());
        assert_eq!(4, rgb565.stride_bytes());

        let mut blue = FrameBuffer::new(1, 1, PixelFormat::Rgb565).unwrap();
        blue.write(0, &0x001Fu16.to_le_bytes()).unwrap();
        assert_eq!(0xFF00_00FF, blue.pixel_argb(0, 0).unwrap());
        let mut white = FrameBuffer::new(1, 1, PixelFormat::Rgb565).unwrap();
        white.write(0, &0xFFFFu16.to_le_bytes()).unwrap();
        assert_eq!(0xFFFF_FFFF, white.pixel_argb(0, 0).unwrap());
    }

    #[test]
    fn dimensions_and_memory_access_are_bounded() {
        assert!(FrameBuffer::new(0, 1, PixelFormat::Rgb565).is_err());
        assert!(FrameBuffer::new(1, 0, PixelFormat::Rgbx8888).is_err());
        assert!(FrameBuffer::new(u32::MAX, u32::MAX, PixelFormat::Rgbx8888).is_err());
        let mut fb = FrameBuffer::new(2, 2, PixelFormat::Rgb565).unwrap();
        assert!(fb.write(7, &[1, 2]).is_err());
        assert!(fb.read(7, &mut [0; 2]).is_err());
        assert!(fb.pixel_argb(2, 0).is_err());
        assert!(fb.pixel_argb(0, 2).is_err());
        assert_eq!(8, fb.bytes().len());
    }
}
