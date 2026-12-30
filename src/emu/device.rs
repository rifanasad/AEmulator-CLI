//! Virtual devices for the execution core. This module contains no host window or I/O dependency; the shell chooses
//! how a framebuffer is displayed. The RGB565 and RGBX conversions follow the AEmulator-Plus framebuffer contract.

use crate::error::{bail, Result};

pub const MAX_FRAMEBUFFER_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_DEVICE_STREAM_BYTES: usize = 16 * 1024 * 1024;
pub const PROPERTY_NAME_MAX: usize = 32;
pub const PROPERTY_VALUE_MAX: usize = 92;
pub const MAX_PROPERTIES: usize = 1024;
/// The bounded number of guest-requested property sets a device may queue before the supervisor drains them.
pub const MAX_PROPERTY_SETS: usize = 64;
/// AArch64 Linux `struct input_event`: `struct timeval` plus `__u16 type`, `__u16 code`, and `__s32 value`.
pub const INPUT_EVENT_SIZE: usize = 24;
pub const MAX_INPUT_EVENTS: usize = 4096;
pub const EV_SYN: u16 = 0;
pub const EV_KEY: u16 = 1;
pub const EV_REL: u16 = 2;
pub const EV_ABS: u16 = 3;
pub const EV_MSC: u16 = 4;
pub const EV_SW: u16 = 5;
pub const EV_LED: u16 = 0x11;
pub const EV_SND: u16 = 0x12;
pub const EV_FF: u16 = 0x15;
/// Linux evdev driver ABI version returned by `EVIOCGVERSION`.
pub const EV_VERSION: u32 = 0x0001_0001;
/// AArch64 `struct input_id` size: bus, vendor, product, and version as four little-endian `u16`s.
pub const INPUT_ID_SIZE: usize = 8;
/// Fixed virtual evdev name reported by `EVIOCGNAME`.
pub const INPUT_DEVICE_NAME: &str = "aemu-input0";
pub const FBIOGET_VSCREENINFO: u64 = 0x4600;
pub const FBIOPUT_VSCREENINFO: u64 = 0x4601;
pub const FBIOGET_FSCREENINFO: u64 = 0x4602;
pub const FBIOPAN_DISPLAY: u64 = 0x4606;
/// Constant-size AArch64 evdev requests and variable-length request bases with a zero length field.
pub const EVIOCGVERSION: u64 = 0x8004_4501;
pub const EVIOCGID: u64 = 0x8008_4502;
pub const EVIOCGNAME: u64 = 0x8000_4506;
pub const EVIOCGPROP: u64 = 0x8000_4509;
pub const EVIOCGBIT: u64 = 0x8000_4520;
const BUS_VIRTUAL: u16 = 0x06;
const INPUT_VENDOR: u16 = 0x0001;
const INPUT_PRODUCT: u16 = 0x0001;
const INPUT_VERSION: u16 = 0x0100;
const FB_TYPE_PACKED_PIXELS: u32 = 0;
const FB_VISUAL_TRUECOLOR: u32 = 2;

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

    /// Little-endian Linux `fb_var_screeninfo` for the AArch64 ABI: 40 `u32` slots, including four embedded
    /// bitfields. The virtual surface reports no physical display dimensions or timing promises.
    pub fn var_screeninfo_bytes(&self) -> [u8; FB_VAR_SCREENINFO_SIZE] {
        let mut bytes = [0u8; FB_VAR_SCREENINFO_SIZE];
        let pixel_bits = self.format.bytes_per_pixel() as u32 * 8;
        put_u32(&mut bytes, 0, self.width);
        put_u32(&mut bytes, 4, self.height);
        put_u32(&mut bytes, 8, self.width);
        put_u32(&mut bytes, 12, self.height);
        put_u32(&mut bytes, 24, pixel_bits);
        let (red, green, blue) = match self.format {
            PixelFormat::Rgb565 => ((11, 5), (5, 6), (0, 5)),
            PixelFormat::Rgbx8888 => ((16, 8), (8, 8), (0, 8)),
        };
        for (index, (offset, length)) in [red, green, blue].into_iter().enumerate() {
            let base = 32 + index * 12;
            put_u32(&mut bytes, base, offset);
            put_u32(&mut bytes, base + 4, length);
        }
        bytes
    }

    /// Little-endian Linux `fb_fix_screeninfo` for the AArch64 ABI. The guest-visible framebuffer is packed,
    /// truecolor, and has no MMIO surface; `smem_start` stays zero because no physical host address is exposed.
    pub fn fix_screeninfo_bytes(&self) -> [u8; FB_FIX_SCREENINFO_SIZE] {
        let mut bytes = [0u8; FB_FIX_SCREENINFO_SIZE];
        bytes[..9].copy_from_slice(b"aemu-fb0\0");
        put_u32(&mut bytes, 24, self.bytes().len() as u32);
        put_u32(&mut bytes, 28, FB_TYPE_PACKED_PIXELS);
        put_u32(&mut bytes, 36, FB_VISUAL_TRUECOLOR);
        put_u32(&mut bytes, 48, self.line_length());
        bytes
    }

    fn line_length(&self) -> u32 {
        (self.width as usize * self.format.bytes_per_pixel()) as u32
    }
}

/// AArch64 LP64 size of Linux `fb_var_screeninfo`.
pub const FB_VAR_SCREENINFO_SIZE: usize = 160;
/// AArch64 LP64 size of Linux `fb_fix_screeninfo`.
pub const FB_FIX_SCREENINFO_SIZE: usize = 80;

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

/// A bounded virtual UART. The shell drains or logs `output`; `input` is scriptable for guest reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SerialConsole {
    output: Vec<u8>,
    input: Vec<u8>,
}

impl SerialConsole {
    pub const fn new() -> Self {
        Self {
            output: Vec::new(),
            input: Vec::new(),
        }
    }

    pub fn write(&mut self, bytes: &[u8]) -> Result<()> {
        let output_total = self
            .output
            .len()
            .checked_add(bytes.len())
            .ok_or_else(|| crate::Error::new("virtual UART output length wraps around"))?;
        if output_total > MAX_DEVICE_STREAM_BYTES {
            return bail("virtual UART output exceeds the byte limit");
        }
        self.output.extend_from_slice(bytes);
        Ok(())
    }

    pub fn read(&mut self, output: &mut [u8]) -> usize {
        let count = output.len().min(self.input.len());
        output[..count].copy_from_slice(&self.input[..count]);
        self.input.drain(..count);
        count
    }

    pub fn push_input(&mut self, bytes: &[u8]) -> Result<()> {
        let input_total = self
            .input
            .len()
            .checked_add(bytes.len())
            .ok_or_else(|| crate::Error::new("virtual UART input length wraps around"))?;
        if input_total > MAX_DEVICE_STREAM_BYTES {
            return bail("virtual UART input exceeds the byte limit");
        }
        self.input.extend_from_slice(bytes);
        Ok(())
    }

    pub fn output(&self) -> &[u8] {
        &self.output
    }

    pub fn pending_input(&self) -> &[u8] {
        &self.input
    }

    pub fn clear_output(&mut self) {
        self.output.clear();
    }
}

/// Bounded Android-style property store. Names are key-shaped, values are non-empty printable strings without NUL.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PropertyStore {
    properties: std::collections::BTreeMap<String, String>,
}

impl PropertyStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Validates a property name with the same bounded rules AOSP's `PropertySet` applies, without a value.
    pub fn check_name(name: &str) -> Result<()> {
        if name.is_empty() || name.len() > PROPERTY_NAME_MAX {
            return bail("property name is empty or longer than 32 bytes");
        }
        if !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return bail("property name contains an unsupported character");
        }
        Ok(())
    }

    /// Validates a property name and value with the same bounded rules AOSP's `PropertySet` applies, without storing
    /// anything. The host-side `setprop` path and a guest property set are both checked with it.
    pub fn check(name: &str, value: &str) -> Result<()> {
        Self::check_name(name)?;
        if value.is_empty() || value.len() > PROPERTY_VALUE_MAX {
            return bail("property value is empty or longer than 92 bytes");
        }
        if value.chars().any(char::is_control) {
            return bail("property value contains a control character");
        }
        Ok(())
    }

    pub fn set(&mut self, name: &str, value: &str) -> Result<()> {
        Self::check(name, value)?;
        // AOSP's PropertySet treats `ro.*` as write-once: once set, it can never be updated, even to the same value.
        if name.starts_with("ro.") && self.properties.contains_key(name) {
            return bail("read-only property was already set");
        }
        if !self.properties.contains_key(name) && self.properties.len() >= MAX_PROPERTIES {
            return bail("property store has reached its 1024-entry limit");
        }
        self.properties.insert(name.to_string(), value.to_string());
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.properties.get(name).map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.properties.len()
    }

    pub fn is_empty(&self) -> bool {
        self.properties.is_empty()
    }

    /// Deterministic read-only guest bytes. Each bounded line is `name=value\\n`; the store's own limits keep this
    /// far below `MAX_DEVICE_STREAM_BYTES`.
    pub fn snapshot(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (name, value) in &self.properties {
            bytes.extend_from_slice(name.as_bytes());
            bytes.push(b'=');
            bytes.extend_from_slice(value.as_bytes());
            bytes.push(b'\n');
        }
        bytes
    }

    /// Exact size of [`Self::snapshot`] without allocating the serialized bytes.
    pub fn snapshot_len(&self) -> usize {
        self.properties.iter().map(|(name, value)| name.len() + 1 + value.len() + 1).sum()
    }
}

/// One host-seeded Linux evdev event. Timestamps are explicit and bounded so tests and input injection stay
/// deterministic; no guest process can enqueue events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputEvent {
    seconds: i64,
    microseconds: i64,
    event_type: u16,
    code: u16,
    value: i32,
}

impl InputEvent {
    pub fn new(seconds: i64, microseconds: i64, event_type: u16, code: u16, value: i32) -> Result<Self> {
        if seconds < 0 || !(0..1_000_000).contains(&microseconds) {
            return bail("input event timestamp must be a nonnegative seconds/microseconds pair");
        }
        Ok(Self {
            seconds,
            microseconds,
            event_type,
            code,
            value,
        })
    }

    pub const fn event_type(&self) -> u16 {
        self.event_type
    }

    pub const fn code(&self) -> u16 {
        self.code
    }

    pub const fn value(&self) -> i32 {
        self.value
    }

    /// Little-endian AArch64 layout: two `timeval` words followed by type, code, and value.
    pub fn to_bytes(self) -> [u8; INPUT_EVENT_SIZE] {
        let mut bytes = [0u8; INPUT_EVENT_SIZE];
        bytes[..8].copy_from_slice(&self.seconds.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.microseconds.to_le_bytes());
        bytes[16..18].copy_from_slice(&self.event_type.to_le_bytes());
        bytes[18..20].copy_from_slice(&self.code.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.value.to_le_bytes());
        bytes
    }
}

const INPUT_PROP_DIRECT: u16 = 0x01;
const KEY_ENTER: u16 = 28;
const KEY_HOME: u16 = 102;
const KEY_VOLUMEDOWN: u16 = 114;
const KEY_VOLUMEUP: u16 = 115;
const KEY_POWER: u16 = 116;
const KEY_BACK: u16 = 158;
const BTN_TOUCH: u16 = 330;

/// Packs Linux event codes into the little-endian `unsigned long` bitmap shape used by evdev ioctls.
const fn capability_bitmap<const N: usize>(codes: &[u16]) -> [u8; N] {
    let mut bits = [0u8; N];
    let mut index = 0;
    while index < codes.len() {
        let code = codes[index] as usize;
        bits[code / 8] |= 1u8 << (code % 8);
        index += 1;
    }
    bits
}

const EVENT_TYPE_BITS: [u8; 8] = capability_bitmap::<8>(&[EV_SYN, EV_KEY, EV_ABS]);
const KEY_BITS: [u8; 96] = capability_bitmap::<96>(&[KEY_ENTER, KEY_HOME, KEY_VOLUMEDOWN, KEY_VOLUMEUP, KEY_POWER, KEY_BACK, BTN_TOUCH]);
const ABS_BITS: [u8; 8] = capability_bitmap::<8>(&[0, 1]);
const PROPERTY_BITS: [u8; 8] = capability_bitmap::<8>(&[INPUT_PROP_DIRECT]);
const EMPTY_BITS_8: [u8; 8] = [0; 8];
const EMPTY_BITS_16: [u8; 16] = [0; 16];

/// Bounded queue of host-seeded evdev events. A guest read drains only whole records, so a short buffer cannot tear
/// an event.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InputDevice {
    events: std::collections::VecDeque<InputEvent>,
}

impl InputDevice {
    pub fn new() -> Self {
        Self::default()
    }

    /// AArch64 Linux `struct input_id`: bus, vendor, product, and version as four little-endian words.
    pub fn id_bytes() -> [u8; INPUT_ID_SIZE] {
        let mut bytes = [0u8; INPUT_ID_SIZE];
        bytes[..2].copy_from_slice(&BUS_VIRTUAL.to_le_bytes());
        bytes[2..4].copy_from_slice(&INPUT_VENDOR.to_le_bytes());
        bytes[4..6].copy_from_slice(&INPUT_PRODUCT.to_le_bytes());
        bytes[6..8].copy_from_slice(&INPUT_VERSION.to_le_bytes());
        bytes
    }

    /// `EVIOCGBIT` bitmap for one Linux event type; type `EV_SYN` (zero) reports the supported event types.
    pub fn capability_bits(event_type: u16) -> Option<&'static [u8]> {
        match event_type {
            EV_SYN => Some(&EVENT_TYPE_BITS[..]),
            EV_KEY => Some(&KEY_BITS[..]),
            EV_REL | EV_MSC | EV_SW | EV_LED | EV_SND => Some(&EMPTY_BITS_8[..]),
            EV_ABS => Some(&ABS_BITS[..]),
            EV_FF => Some(&EMPTY_BITS_16[..]),
            _ => None,
        }
    }

    /// `EVIOCGPROP` bitmap advertising a direct touch surface.
    pub fn property_bits() -> &'static [u8] {
        &PROPERTY_BITS[..]
    }

    pub fn push_event(&mut self, event: InputEvent) -> Result<()> {
        if self.events.len() >= MAX_INPUT_EVENTS {
            return bail("input device has reached its 4096-event limit");
        }
        self.events.push_back(event);
        Ok(())
    }

    /// Drains whole events into `output`; a buffer shorter than one event moves nothing.
    pub fn read(&mut self, output: &mut [u8]) -> usize {
        let count = (output.len() / INPUT_EVENT_SIZE).min(self.events.len());
        let mut written = 0usize;
        for event in self.events.drain(..count) {
            output[written..written + INPUT_EVENT_SIZE].copy_from_slice(&event.to_bytes());
            written += INPUT_EVENT_SIZE;
        }
        written
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn clear(&mut self) {
        self.events.clear();
    }
}

/// Virtual device paths a guest may open. Only exact matches are virtual, so `/dev//console`, `/dev/console/` and
/// `./dev/console` stay host paths.
pub const CONSOLE_PATH: &str = "/dev/console";
pub const FRAMEBUFFER_PATH: &str = "/dev/graphics/fb0";
/// The exact virtual file through which the host-seeded property snapshot is visible. Android's real property area is
/// not exposed here; this is a bounded read-only compatibility surface. A guest that needs to *set* a property uses
/// the ioctl-only [`PROPERTY_SERVICE_PATH`] node instead.
pub const PROPERTIES_PATH: &str = "/dev/__properties__";
/// The exact virtual evdev node for host-seeded touch/key events.
pub const INPUT_PATH: &str = "/dev/input/event0";
/// The exact virtual ashmem node for bounded anonymous shared-memory descriptors.
pub const ASHMEM_PATH: &str = "/dev/ashmem";

/// The two kernel errnos the eventfd counter itself answers: a record that is not exactly eight bytes is `EINVAL`,
/// and an operation that would block the counter is `EAGAIN`.
const EINVAL: i64 = 22;
const EAGAIN: i64 = 11;
const EEXIST: i64 = 17;
const ENOSPC: i64 = 28;
const EFBIG: i64 = 27;

/// The `eventfd` node has no path: a guest creates it with the `eventfd2` syscall and reads or writes its 8-byte
/// counter through the descriptor, exactly like the kernel anonymous inode named `[eventfd]`.
/// The exact virtual binder node for bounded userspace binder IPC.
pub const BINDER_PATH: &str = "/dev/binder";
/// The bounded guest property-service node. AOSP's property service is an AF_UNIX socket at
/// `/dev/socket/property_service`; this supervisor has no socket syscalls, so a guest property set arrives through
/// this ioctl-only character device instead. The path is deliberately not an AOSP path.
pub const PROPERTY_SERVICE_PATH: &str = "/dev/aemu/property_service";
/// `PROP_SET` = `_IOW('P', 1, 32)` on the AArch64 LP64 ABI: the guest passes a pointer to a 32-byte
/// `{name_ptr, name_len, value_ptr, value_len}` record, and the node validates the property and queues it. The
/// ioctl return is a bounded errno outcome, not an AOSP socket wire result code.
pub const PROP_SET: u64 = 0x4020_5001;
/// `PROP_GET` = `_IOWR('P', 2, 32)` on the same ABI: the same 32-byte record names a property and gives the guest
/// value buffer as `{value_ptr, value_len}` with `value_len` the capacity including the trailing NUL. On success the
/// node writes the NUL-terminated value and returns its length, so the reply is a bounded errno outcome as well.
pub const PROP_GET: u64 = 0xC020_5002;

/// `BINDER_REGISTER` = `_IOWR('B', 1, 48)` on the AArch64 LP64 ABI.
pub const BINDER_REGISTER: u64 = 0xC030_4201;
/// `BINDER_LOOKUP` = `_IOWR('B', 2, 48)`.
pub const BINDER_LOOKUP: u64 = 0xC030_4202;
/// `BINDER_TRANSACT` = `_IOWR('B', 3, 48)`.
pub const BINDER_TRANSACT: u64 = 0xC030_4203;
/// `BINDER_LINK_TO_DEATH` = `_IOWR('B', 4, 48)`.
pub const BINDER_LINK_TO_DEATH: u64 = 0xC030_4204;
/// `BINDER_REPLY` = `_IOWR('B', 5, 48)`.
pub const BINDER_REPLY: u64 = 0xC030_4205;
/// `BINDER_CLOSE` = `_IOWR('B', 6, 48)`.
pub const BINDER_CLOSE: u64 = 0xC030_4206;
/// `BINDER_DRAIN_INCOMING` = `_IOWR('B', 7, 16)`.
pub const BINDER_DRAIN_INCOMING: u64 = 0xC010_4207;
/// `BINDER_DRAIN_REPLIES` = `_IOWR('B', 8, 16)`.
pub const BINDER_DRAIN_REPLIES: u64 = 0xC010_4208;
/// `BINDER_DRAIN_DEATHS` = `_IOWR('B', 9, 16)`.
pub const BINDER_DRAIN_DEATHS: u64 = 0xC010_4209;

/// Linux `ASHMEM_NAME_LEN`.
pub const ASHMEM_NAME_LEN: usize = 256;
/// `ASHMEM_SET_NAME` = `_IOW(0x77, 1, char[256])` on the AArch64 LP64 ABI.
pub const ASHMEM_SET_NAME: u64 = 0x4100_7701;
/// `ASHMEM_GET_NAME` = `_IOR(0x77, 2, char[256])`.
pub const ASHMEM_GET_NAME: u64 = 0x8100_7702;
/// `ASHMEM_SET_SIZE` = `_IOW(0x77, 3, size_t)` (8-byte size_t).
pub const ASHMEM_SET_SIZE: u64 = 0x4008_7703;
/// `ASHMEM_GET_SIZE` = `_IO(0x77, 4)`.
pub const ASHMEM_GET_SIZE: u64 = 0x0000_7704;
/// `ASHMEM_SET_PROT_MASK` = `_IOW(0x77, 5, unsigned long)`.
pub const ASHMEM_SET_PROT_MASK: u64 = 0x4008_7705;
/// `ASHMEM_GET_PROT_MASK` = `_IO(0x77, 6)`.
pub const ASHMEM_GET_PROT_MASK: u64 = 0x0000_7706;
/// `ASHMEM_PIN` = `_IOW(0x77, 7, struct ashmem_pin)` (8 bytes).
pub const ASHMEM_PIN: u64 = 0x4008_7707;
/// `ASHMEM_UNPIN` = `_IOW(0x77, 8, struct ashmem_pin)`.
pub const ASHMEM_UNPIN: u64 = 0x4008_7708;
/// `ASHMEM_GET_PIN_STATUS` = `_IO(0x77, 9)`.
pub const ASHMEM_GET_PIN_STATUS: u64 = 0x0000_7709;
/// Linux `ASHMEM_IS_UNPINNED`.
pub const ASHMEM_IS_UNPINNED: i64 = 0;
/// Linux `ASHMEM_IS_PINNED`.
pub const ASHMEM_IS_PINNED: i64 = 1;
/// Linux `ASHMEM_NOT_PURGED`.
pub const ASHMEM_NOT_PURGED: i64 = 0;
/// The kernel default ashmem name returned by `ASHMEM_GET_NAME` when no name is set.
pub const ASHMEM_NAME_DEF: &str = "dev/ashmem";
/// Linux default protection bits for an ashmem region: `PROT_READ|PROT_WRITE|PROT_EXEC`.
pub const ASHMEM_PROT_MASK: u64 = 0x7;
/// The bounded number of independent ashmem regions one process can open.
pub const MAX_ASHMEM_REGIONS: usize = 4;

/// Which virtual device a descriptor was opened on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKind {
    Console,
    Framebuffer,
    Properties,
    Input,
    Ashmem,
    Binder,
    PropertyService,
    EventFd,
    Epoll,
    Inotify,
    Memfd,
}

impl DeviceKind {
    /// Maps an exact guest path onto a virtual device; every other path belongs to the host.
    pub fn for_path(path: &str) -> Option<Self> {
        match path {
            CONSOLE_PATH => Some(Self::Console),
            FRAMEBUFFER_PATH => Some(Self::Framebuffer),
            PROPERTIES_PATH => Some(Self::Properties),
            INPUT_PATH => Some(Self::Input),
            ASHMEM_PATH => Some(Self::Ashmem),
            BINDER_PATH => Some(Self::Binder),
            PROPERTY_SERVICE_PATH => Some(Self::PropertyService),
            _ => None,
        }
    }

    /// The identity this virtual device path answers for an inotify watch. The kernel watches an inode, and a
    /// virtual node has no host inode, so the pair names the kind the guest opened and stays stable between the
    /// watch and the descriptor that later matches it.
    pub const fn identity(self) -> FileIdentity {
        FileIdentity {
            dev: INOTIFY_DEVICE_DEV,
            ino: self as u64 + 1,
        }
    }
}

/// The access a descriptor holds on a virtual device, taken from the low two `openat` flag bits: `O_RDONLY` (0),
/// `O_WRONLY` (1), and `O_RDWR` (2) plus every larger flag combination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceAccess {
    ReadOnly,
    WriteOnly,
    ReadWrite,
}

impl DeviceAccess {
    /// Maps the AArch64 `open` flag word onto a device access mode. Values 2..=3 are `O_RDWR` in the Linux ABI, so
    /// every remaining combination reads and writes.
    pub fn from_flags(flags: u64) -> Self {
        match flags & 3 {
            0 => Self::ReadOnly,
            1 => Self::WriteOnly,
            _ => Self::ReadWrite,
        }
    }

    pub const fn allows_read(self) -> bool {
        matches!(self, Self::ReadOnly | Self::ReadWrite)
    }

    pub const fn allows_write(self) -> bool {
        matches!(self, Self::WriteOnly | Self::ReadWrite)
    }
}

/// A descriptor's lease on a virtual device: which device it is, how the guest may touch it, plus the framebuffer byte
/// offset the next transfer uses. Console descriptors keep the offset at zero because the UART has no seek position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceEntry {
    kind: DeviceKind,
    access: DeviceAccess,
    offset: u64,
    region: Option<usize>,
}

impl DeviceEntry {
    pub fn new(kind: DeviceKind, access: DeviceAccess) -> Self {
        Self {
            kind,
            access,
            offset: 0,
            region: None,
        }
    }

    /// Creates an ashmem lease bound to one independent anonymous region; other device kinds keep no region.
    pub fn with_region(kind: DeviceKind, access: DeviceAccess, region: usize) -> Self {
        Self {
            kind,
            access,
            offset: 0,
            region: Some(region),
        }
    }

    pub const fn kind(&self) -> DeviceKind {
        self.kind
    }

    pub const fn access(&self) -> DeviceAccess {
        self.access
    }

    pub const fn allows_read(self) -> bool {
        self.access.allows_read()
    }

    pub const fn allows_write(self) -> bool {
        self.access.allows_write()
    }

    pub const fn offset(&self) -> u64 {
        self.offset
    }

    /// The independent ashmem region bound to this descriptor, if any.
    pub const fn region(&self) -> Option<usize> {
        self.region
    }

    pub fn set_offset(&mut self, offset: u64) {
        self.offset = offset;
    }
}

/// How many bytes a bounded device transfer moved, and where the descriptor lands next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transfer {
    count: usize,
    offset: u64,
}

impl Transfer {
    pub const fn count(&self) -> usize {
        self.count
    }

    pub const fn offset(&self) -> u64 {
        self.offset
    }
}

/// `EFD_NONBLOCK` shares its value with `O_NONBLOCK`, `EFD_CLOEXEC` with `O_CLOEXEC`, and `EFD_SEMAPHORE` is the
/// one flag the kernel defines on its own; the kernel rejects any other bit in the request.
pub const EFD_NONBLOCK: u64 = 0x800;
pub const EFD_CLOEXEC: u64 = 0x80000;
pub const EFD_SEMAPHORE: u64 = 0x1;
const EFD_FLAGS_SET: u64 = EFD_NONBLOCK | EFD_CLOEXEC | EFD_SEMAPHORE;

/// The accepted `eventfd2` request after validation. A bounded eventfd is always non-blocking, and close-on-exec
/// has no effect because the surface implements no `execve`, so only the semaphore bit reaches the counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventFdFlags {
    semaphore: bool,
}

/// The outcome of validating an `eventfd2` request against the kernel's `do_eventfd`: accepted flags, the unknown
/// bits Linux answers with `EINVAL`, or a blocking request this bounded surface refuses with `EOPNOTSUPP` because it
/// cannot park a guest thread on an empty counter.
pub enum EventFdRequest {
    Accepted(EventFdFlags),
    UnknownFlags,
    BlockingUnsupported,
}

pub fn eventfd_request(flags: u64) -> EventFdRequest {
    if flags & !EFD_FLAGS_SET != 0 {
        return EventFdRequest::UnknownFlags;
    }
    if flags & EFD_NONBLOCK == 0 {
        return EventFdRequest::BlockingUnsupported;
    }
    EventFdRequest::Accepted(EventFdFlags {
        semaphore: flags & EFD_SEMAPHORE != 0,
    })
}

/// One `eventfd` counter. Reads take the whole counter (or one unit in semaphore mode) and writes add to it, both
/// bounded by `u64::MAX` the way the kernel's `eventfd_ctx_do_read` and `eventfd_write` are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventFdState {
    counter: u64,
    semaphore: bool,
}

impl EventFdState {
    pub const fn new(initial: u64, flags: EventFdFlags) -> Self {
        Self {
            counter: initial,
            semaphore: flags.semaphore,
        }
    }

    /// Returns the bytes a guest may read, or a negative errno. A buffer too small for one record is `-EINVAL`, and
    /// an empty counter is `-EAGAIN` because the bounded surface only creates non-blocking eventfds.
    pub fn read(&mut self, output: &mut [u8]) -> i64 {
        if output.len() < 8 {
            return -EINVAL;
        }
        if self.counter == 0 {
            return -EAGAIN;
        }
        let value = if self.semaphore { 1 } else { self.counter };
        self.counter -= value;
        output[..8].copy_from_slice(&value.to_le_bytes());
        8
    }

    /// The current counter, which an epoll interest reads to answer `EPOLLIN` and `EPOLLOUT`.
    pub const fn counter(&self) -> u64 {
        self.counter
    }

    /// Adds one record and returns the accepted length, or a negative errno. A record other than exactly eight
    /// bytes is `-EINVAL`, the `u64::MAX` sentinel value is `-EINVAL` like the kernel, and a sum that would pass
    /// `u64::MAX` is `-EAGAIN`.
    pub fn write(&mut self, input: &[u8]) -> i64 {
        if input.len() != 8 {
            return -EINVAL;
        }
        let value = u64::from_le_bytes(input[..8].try_into().unwrap_or([0; 8]));
        if value == u64::MAX {
            return -EINVAL;
        }
        if u64::MAX - self.counter <= value {
            return -EAGAIN;
        }
        self.counter += value;
        8
    }
}

/// `epoll_create1` accepts exactly one flag, and any other bit is `EINVAL` the way `do_epoll_create` refuses it.
pub const EPOLL_CLOEXEC: u64 = 0x80000;
/// The `epoll_ctl` opcodes from `include/uapi/linux/eventpoll.h`; any other opcode is `EINVAL`.
pub const EPOLL_CTL_ADD: u64 = 1;
pub const EPOLL_CTL_DEL: u64 = 2;
pub const EPOLL_CTL_MOD: u64 = 3;
/// The reported event bits. `EPOLLERR` and `EPOLLHUP` are always reportable for a descriptor whose data path has none.
pub const EPOLLIN: u32 = 0x001;
pub const EPOLLPRI: u32 = 0x002;
pub const EPOLLOUT: u32 = 0x004;
pub const EPOLLERR: u32 = 0x008;
pub const EPOLLHUP: u32 = 0x010;
pub const EPOLLRDNORM: u32 = 0x040;
pub const EPOLLRDBAND: u32 = 0x080;
pub const EPOLLWRNORM: u32 = 0x100;
pub const EPOLLWRBAND: u32 = 0x200;
pub const EPOLLRDHUP: u32 = 0x2_000;
/// `EPOLLET` is answered as a level query, `EPOLLONESHOT` disarms an interest after one report, and `EPOLLWAKEUP`
/// is stripped exactly as the kernel strips it from a caller without `CAP_BLOCK_SUSPEND`.
pub const EPOLLET: u32 = 1 << 31;
pub const EPOLLONESHOT: u32 = 1 << 30;
pub const EPOLLWAKEUP: u32 = 1 << 29;
/// `EPOLLEXCLUSIVE` needs an exclusive wakeup queue the bounded surface does not implement.
pub const EPOLLEXCLUSIVE: u32 = 1 << 28;
/// The AArch64 layout of `struct epoll_event`: the u32 mask at offset 0, four pad bytes, and the u64 data at 8.
pub const EPOLL_EVENT_BYTES: usize = 16;
pub const EPOLL_EVENT_DATA_OFFSET: usize = 8;
/// The guests' `sigset_t` size, which `epoll_pwait` requires when a signal mask is passed.
pub const SIGSET_BYTES: usize = 128;
/// Bounded interest and instance limits that stand in for the kernel's `max_user_watches`.
pub const MAX_EPOLL_INTERESTS: usize = 256;
pub const MAX_EPOLL_INSTANCES: usize = 8;

/// One registered interest: the descriptor, the requested mask after `EPOLLWAKEUP` is stripped, the guest's data
/// token, and whether an `EPOLLONESHOT` report has disarmed it until the next `EPOLL_CTL_MOD`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpollInterest {
    fd: u64,
    events: u32,
    data: u64,
    oneshot_spent: bool,
}

impl EpollInterest {
    pub const fn fd(&self) -> u64 {
        self.fd
    }

    pub const fn events(&self) -> u32 {
        self.events
    }

    pub const fn data(&self) -> u64 {
        self.data
    }

    pub const fn oneshot_spent(&self) -> bool {
        self.oneshot_spent
    }

    /// Records a `EPOLL_CTL_MOD` request: the new mask and data token, and a re-armed one-shot interest.
    pub fn arm(&mut self, events: u32, data: u64) {
        self.events = events;
        self.data = data;
        self.oneshot_spent = false;
    }

    /// Marks a reported `EPOLLONESHOT` interest as spent so the next wait stays quiet until it is modified.
    pub fn spend(&mut self) {
        self.oneshot_spent = true;
    }
}

/// One epoll instance: its interest list in registration order, which is the order `epoll_pwait` reports.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EpollState {
    interests: Vec<EpollInterest>,
}

impl EpollState {
    pub const fn new() -> Self {
        Self { interests: Vec::new() }
    }

    /// Restores one interest from a snapshot record. A snapshot that repeats a descriptor or fills the list is
    /// refused instead of being silently truncated.
    pub fn add_snapshot(&mut self, fd: u64, events: u32, data: u64, oneshot_spent: bool) -> Result<()> {
        if self.interests.len() >= MAX_EPOLL_INTERESTS {
            return bail(format!("epoll has reached its {MAX_EPOLL_INTERESTS}-interest limit"));
        }
        if self.interest(fd).is_some() {
            return bail(format!("epoll interest for fd {fd} repeats"));
        }
        self.interests.push(EpollInterest {
            fd,
            events,
            data,
            oneshot_spent,
        });
        Ok(())
    }

    pub fn interests(&self) -> &[EpollInterest] {
        &self.interests
    }

    pub fn interest(&self, fd: u64) -> Option<&EpollInterest> {
        self.interests.iter().find(|interest| interest.fd == fd)
    }

    pub fn interest_mut(&mut self, fd: u64) -> Option<&mut EpollInterest> {
        self.interests.iter_mut().find(|interest| interest.fd == fd)
    }

    /// Records a fresh interest, refusing a duplicate descriptor and a full list.
    pub fn add(&mut self, fd: u64, events: u32, data: u64) -> Result<()> {
        if self.interests.len() >= MAX_EPOLL_INTERESTS {
            return bail(format!("epoll has reached its {MAX_EPOLL_INTERESTS}-interest limit"));
        }
        if self.interest(fd).is_some() {
            return bail("that descriptor is already registered");
        }
        self.interests.push(EpollInterest {
            fd,
            events,
            data,
            oneshot_spent: false,
        });
        Ok(())
    }

    /// Marks one interest as spent when it was an `EPOLLONESHOT` interest and has just been reported.
    pub fn spend_oneshot(&mut self, fd: u64) {
        if let Some(interest) = self.interest_mut(fd) {
            if interest.events & crate::emu::device::EPOLLONESHOT != 0 {
                interest.spend();
            }
        }
    }

    pub fn remove(&mut self, fd: u64) -> bool {
        let before = self.interests.len();
        self.interests.retain(|interest| interest.fd != fd);
        self.interests.len() != before
    }
}

/// The inotify flag set from `include/uapi/linux/inotify.h`. The twelve event bits are what a guest watches for,
/// the three kernel-only bits are reported but never something a guest asks for, and the seven high bits change how
/// a watch is created, delivered, or removed.
pub const IN_ACCESS: u32 = 0x0000_0001;
pub const IN_MODIFY: u32 = 0x0000_0002;
pub const IN_ATTRIB: u32 = 0x0000_0004;
pub const IN_CLOSE_WRITE: u32 = 0x0000_0008;
pub const IN_CLOSE_NOWRITE: u32 = 0x0000_0010;
pub const IN_OPEN: u32 = 0x0000_0020;
pub const IN_MOVED_FROM: u32 = 0x0000_0040;
pub const IN_MOVED_TO: u32 = 0x0000_0080;
pub const IN_CREATE: u32 = 0x0000_0100;
pub const IN_DELETE: u32 = 0x0000_0200;
pub const IN_DELETE_SELF: u32 = 0x0000_0400;
pub const IN_MOVE_SELF: u32 = 0x0000_0800;
pub const IN_ALL_EVENTS: u32 = 0x0000_0fff;
pub const IN_UNMOUNT: u32 = 0x0000_2000;
pub const IN_Q_OVERFLOW: u32 = 0x0000_4000;
pub const IN_IGNORED: u32 = 0x0000_8000;
pub const IN_ONLYDIR: u32 = 0x0100_0000;
pub const IN_DONT_FOLLOW: u32 = 0x0200_0000;
pub const IN_EXCL_UNLINK: u32 = 0x0400_0000;
pub const IN_MASK_CREATE: u32 = 0x1000_0000;
pub const IN_MASK_ADD: u32 = 0x2000_0000;
pub const IN_ISDIR: u32 = 0x4000_0000;
pub const IN_ONESHOT: u32 = 0x8000_0000;
/// The complete bit set `inotify_add_watch` accepts, matching the kernel's `ALL_INOTIFY_BITS` of 22 bits.
pub const INOTIFY_ALL_BITS: u32 = IN_ALL_EVENTS
    | IN_UNMOUNT
    | IN_Q_OVERFLOW
    | IN_IGNORED
    | IN_ONLYDIR
    | IN_DONT_FOLLOW
    | IN_EXCL_UNLINK
    | IN_MASK_CREATE
    | IN_MASK_ADD
    | IN_ISDIR
    | IN_ONESHOT;

/// `IN_CLOEXEC` shares its value with `O_CLOEXEC` and `IN_NONBLOCK` with `O_NONBLOCK`, and `do_inotify_init` refuses
/// every other bit. A blocking instance is refused here because the bounded surface cannot park a guest thread, the
/// same decision the `eventfd2` surface takes for a blocking counter.
pub const IN_CLOEXEC: u64 = 0x80000;
pub const IN_NONBLOCK: u64 = 0x800;
const INOTIFY_FLAGS_SET: u64 = IN_CLOEXEC | IN_NONBLOCK;

/// The outcome of validating an `inotify_init1` request against the kernel's `do_inotify_init`.
pub enum InotifyRequest {
    Accepted,
    UnknownFlags,
    BlockingUnsupported,
}

pub fn inotify_request(flags: u64) -> InotifyRequest {
    if flags & !INOTIFY_FLAGS_SET != 0 {
        return InotifyRequest::UnknownFlags;
    }
    if flags & IN_NONBLOCK == 0 {
        return InotifyRequest::BlockingUnsupported;
    }
    InotifyRequest::Accepted
}

/// The mask bits `inotify_add_watch` accepts: a bit outside `INOTIFY_ALL_BITS` is `EINVAL`, and a mask with no bit
/// set is `EINVAL` for the same reason the kernel gives it, because such a watch could never fire.
pub fn inotify_mask_error(mask: u32) -> std::result::Result<(), i64> {
    if mask == 0 || mask & !INOTIFY_ALL_BITS != 0 {
        return Err(-EINVAL);
    }
    Ok(())
}

/// The AArch64 layout of `struct inotify_event`: `wd` at 0, `mask` at 4, `cookie` at 8, and the record's own `len`
/// at 12, followed by the name padded to a multiple of the header.
pub const INOTIFY_EVENT_BYTES: usize = 16;
/// Bounded watch and queue limits standing in for the kernel's `max_user_watches` and `max_queued_events`.
pub const MAX_INOTIFY_WATCHES: usize = 256;
pub const MAX_INOTIFY_QUEUED_EVENTS: usize = 1024;
/// The device the virtual device paths live on for inotify purposes. A virtual node has no host inode, so the pair
/// names the kind the guest opened and stays stable across a watch and the descriptor that later matches it.
const INOTIFY_DEVICE_DEV: u64 = 0x0000_AE00_0000;

/// The identity a host file or virtual device path answers for an inotify watch. The kernel watches an inode, so
/// this pair is what a later `open`, `read`, `write`, or `close` on the same file is matched against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileIdentity {
    pub dev: u64,
    pub ino: u64,
}

/// One registered watch: the identity it was taken on, the mask after the flag bits are kept, and whether a
/// delivered event removes it the way `IN_ONESHOT` does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InotifyWatch {
    identity: FileIdentity,
    mask: u32,
    oneshot: bool,
}

impl InotifyWatch {
    pub const fn identity(&self) -> FileIdentity {
        self.identity
    }

    pub const fn mask(&self) -> u32 {
        self.mask
    }

    pub const fn oneshot(&self) -> bool {
        self.oneshot
    }
}

/// One queued event. `name` is empty for every event this surface generates; the field exists because the wire
/// format carries it and a padded name changes the record size the kernel checks before copying.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InotifyEvent {
    pub wd: i32,
    pub mask: u32,
    pub cookie: u32,
    pub name: String,
}

impl InotifyEvent {
    /// The bytes a name occupies once it is padded to a multiple of the header plus its terminator, exactly as the
    /// kernel's `round_event_name_len` rounds it.
    pub fn wire_len(name_len: usize) -> usize {
        if name_len == 0 {
            0
        } else {
            (name_len + 1).div_ceil(INOTIFY_EVENT_BYTES) * INOTIFY_EVENT_BYTES
        }
    }

    /// The bytes this record occupies, including its padded name.
    pub fn bytes(&self) -> usize {
        INOTIFY_EVENT_BYTES + Self::wire_len(self.name.len())
    }
}

/// One `inotify` instance: its watch table keyed by watch descriptor, its event queue in delivery order, and the
/// cyclic watch descriptor cursor. State lives beside the descriptor lease on the host, so it is host state and not
/// part of the snapshot, exactly like the `eventfd` counter.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InotifyState {
    watches: std::collections::BTreeMap<u32, InotifyWatch>,
    events: std::collections::VecDeque<InotifyEvent>,
    next_wd: u32,
    overflow_queued: bool,
}

impl InotifyState {
    pub fn new() -> Self {
        Self {
            watches: std::collections::BTreeMap::new(),
            events: std::collections::VecDeque::new(),
            next_wd: 1,
            overflow_queued: false,
        }
    }

    pub fn watch_count(&self) -> usize {
        self.watches.len()
    }

    pub fn watch(&self, wd: u32) -> Option<&InotifyWatch> {
        self.watches.get(&wd)
    }

    /// True when the queue holds at least one event, which is what `inotify_poll` reports as `EPOLLIN`.
    pub fn has_pending(&self) -> bool {
        !self.events.is_empty()
    }

    /// The bytes a read would deliver, which is what the kernel's `FIONREAD` answer sums.
    pub fn queued_bytes(&self) -> usize {
        self.events.iter().map(InotifyEvent::bytes).sum()
    }

    /// Records one watch request, following `inotify_update_existing_watch` and `inotify_new_watch`: an existing
    /// watch is replaced, or extended when `IN_MASK_ADD` is set, and `IN_MASK_CREATE` refuses it with `EEXIST`.
    pub fn add_watch(&mut self, identity: FileIdentity, mask: u32) -> std::result::Result<u32, i64> {
        let existing = self.watches.iter().find(|(_, watch)| watch.identity == identity).map(|(wd, _)| *wd);
        if let Some(wd) = existing {
            if mask & IN_MASK_CREATE != 0 {
                return Err(-EEXIST);
            }
            let watch = self.watches.get_mut(&wd).expect("that watch descriptor was found above");
            if mask & IN_MASK_ADD != 0 {
                watch.mask |= mask & INOTIFY_ALL_BITS;
            } else {
                watch.mask = mask & INOTIFY_ALL_BITS;
            }
            if mask & IN_ONESHOT != 0 {
                watch.oneshot = true;
            }
            return Ok(wd);
        }
        if self.watches.len() >= MAX_INOTIFY_WATCHES {
            return Err(-ENOSPC);
        }
        let wd = self.allocate_wd().ok_or(-ENOSPC)?;
        self.watches.insert(
            wd,
            InotifyWatch {
                identity,
                mask: mask & INOTIFY_ALL_BITS,
                oneshot: mask & IN_ONESHOT != 0,
            },
        );
        Ok(wd)
    }

    /// Removes one watch and queues its `IN_IGNORED` event, exactly as `fsnotify_destroy_mark` reaches
    /// `inotify_ignored_and_remove_idr`.
    pub fn remove_watch(&mut self, wd: u32) -> bool {
        if self.watches.remove(&wd).is_none() {
            return false;
        }
        self.push_event(InotifyEvent {
            wd: wd as i32,
            mask: IN_IGNORED,
            cookie: 0,
            name: String::new(),
        });
        true
    }

    /// Delivers one event to every watch on this identity, following `inotify_handle_inode_event`: only watches
    /// asking for the event see it, and an `IN_ONESHOT` watch is removed after its delivery and reports `IN_IGNORED`
    /// behind it.
    pub fn notify(&mut self, identity: FileIdentity, mask: u32, name: &str) {
        let deliveries: Vec<(u32, u32)> = self
            .watches
            .iter()
            .filter(|(_, watch)| watch.identity == identity && watch.mask & mask != 0)
            .map(|(wd, _)| (*wd, mask & (IN_ALL_EVENTS | IN_ISDIR)))
            .collect();
        for (wd, event_mask) in deliveries {
            self.push_event(InotifyEvent {
                wd: wd as i32,
                mask: event_mask,
                cookie: 0,
                name: name.to_string(),
            });
            if self.watches.get(&wd).is_some_and(|watch| watch.oneshot) {
                self.remove_watch(wd);
            }
        }
    }

    /// Copies queued events into the guest buffer, following `inotify_read`: an empty queue is `EAGAIN` because this
    /// surface only creates non-blocking instances, the first record that does not fit stops the copy with `EINVAL`,
    /// and a copy that already delivered something returns the bytes it delivered.
    pub fn read(&mut self, output: &mut [u8]) -> i64 {
        if self.events.is_empty() {
            return -EAGAIN;
        }
        let mut done = 0usize;
        while let Some(event) = self.events.front() {
            let size = INOTIFY_EVENT_BYTES + InotifyEvent::wire_len(event.name.len());
            if size > output.len() - done {
                break;
            }
            let event = self.events.pop_front().expect("the front event is above");
            write_event_record(output, done, &event);
            done += size;
        }
        if self.events.is_empty() {
            self.overflow_queued = false;
        }
        if done > 0 {
            done as i64
        } else {
            -EINVAL
        }
    }

    /// The next free watch descriptor, starting at one and wrapping cyclically through `i32::MAX` like the kernel's
    /// `idr_alloc_cyclic`. A full descriptor space is `ENOSPC`.
    fn allocate_wd(&mut self) -> Option<u32> {
        let span = i32::MAX as u32;
        for offset in 0..span {
            let candidate = 1 + (self.next_wd.wrapping_sub(1) + offset) % span;
            if !self.watches.contains_key(&candidate) {
                self.next_wd = candidate % span + 1;
                return Some(candidate);
            }
        }
        None
    }

    /// Queues one event. A queue at its bound drops the event and carries a single `IN_Q_OVERFLOW` for the guest
    /// until the queue drains, which is the bounded form of the kernel's overflow event.
    fn push_event(&mut self, event: InotifyEvent) {
        if self.events.len() >= MAX_INOTIFY_QUEUED_EVENTS {
            if !self.overflow_queued {
                self.overflow_queued = true;
                self.events.push_back(InotifyEvent {
                    wd: -1,
                    mask: IN_Q_OVERFLOW,
                    cookie: 0,
                    name: String::new(),
                });
            }
            return;
        }
        self.events.push_back(event);
    }
}

/// Writes one event record into the buffer: the four little-endian header words, then the name and its zero pad.
fn write_event_record(output: &mut [u8], offset: usize, event: &InotifyEvent) {
    let name = event.name.as_bytes();
    let len = InotifyEvent::wire_len(name.len());
    output[offset..offset + 4].copy_from_slice(&event.wd.to_le_bytes());
    output[offset + 4..offset + 8].copy_from_slice(&event.mask.to_le_bytes());
    output[offset + 8..offset + 12].copy_from_slice(&event.cookie.to_le_bytes());
    output[offset + 12..offset + 16].copy_from_slice(&(len as u32).to_le_bytes());
    output[offset + INOTIFY_EVENT_BYTES..offset + INOTIFY_EVENT_BYTES + name.len()].copy_from_slice(name);
    for byte in &mut output[offset + INOTIFY_EVENT_BYTES + name.len()..offset + INOTIFY_EVENT_BYTES + len] {
        *byte = 0;
    }
}

/// The `memfd_create` flag set from `include/uapi/linux/memfd.h`. `MFD_CLOEXEC` has no effect because this surface
/// implements no `execve`, `MFD_ALLOW_SEALING` is recorded because the guest surface has no `fcntl` to apply a seal
/// with, and the two execution flags describe the inode mode the kernel would report.
pub const MFD_CLOEXEC: u32 = 0x0001;
pub const MFD_ALLOW_SEALING: u32 = 0x0002;
pub const MFD_HUGETLB: u32 = 0x0004;
pub const MFD_NOEXEC_SEAL: u32 = 0x0008;
pub const MFD_EXEC: u32 = 0x0010;
/// The huge-page size encoding `MFD_HUGETLB` carries in its high bits, exactly as the kernel shifts it.
pub const MFD_HUGE_SHIFT: u32 = 26;
pub const MFD_HUGE_MASK: u32 = 0x3f;
const MFD_ALL_FLAGS: u32 = MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_HUGETLB | MFD_NOEXEC_SEAL | MFD_EXEC;
const MFD_HUGE_BITS: u32 = MFD_HUGE_MASK << MFD_HUGE_SHIFT;
/// The kernel's `MFD_NAME_MAX_LEN`: `NAME_MAX` minus the six-byte `memfd:` prefix.
pub const MFD_NAME_MAX_LEN: usize = 249;
/// Bounded memfd limits standing in for the kernel's shmem accounting.
pub const MAX_MEMFD_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_MEMFDS: usize = 16;

/// The outcome of validating a `memfd_create` flag word against the kernel's `SYSCALL_DEFINE2(memfd_create)`.
pub enum MemfdRequest {
    Accepted,
    UnknownFlags,
    ExecConflict,
    /// A huge-page file needs a backing store this surface does not have, so it is refused loudly.
    HugetlbUnsupported,
}

pub fn memfd_request(flags: u32) -> MemfdRequest {
    if flags & MFD_HUGETLB != 0 {
        if flags & !(MFD_ALL_FLAGS | MFD_HUGE_BITS) != 0 {
            return MemfdRequest::UnknownFlags;
        }
    } else if flags & !MFD_ALL_FLAGS != 0 {
        return MemfdRequest::UnknownFlags;
    }
    if flags & MFD_EXEC != 0 && flags & MFD_NOEXEC_SEAL != 0 {
        return MemfdRequest::ExecConflict;
    }
    if flags & MFD_HUGETLB != 0 {
        return MemfdRequest::HugetlbUnsupported;
    }
    MemfdRequest::Accepted
}

/// One anonymous memfd file: the name the guest gave it, the flags it asked for, and its bounded bytes. The kernel
/// builds these on shmem, so a write past the end zero-fills the gap and a read at or past the end is short.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemfdState {
    name: String,
    flags: u32,
    data: Vec<u8>,
}

impl MemfdState {
    pub fn new(name: String, flags: u32) -> Self {
        Self {
            name,
            flags,
            data: Vec::new(),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn flags(&self) -> u32 {
        self.flags
    }

    pub fn size(&self) -> u64 {
        self.data.len() as u64
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Reads at most `output.len()` bytes at `offset`; a read at or past the end is short, exactly as a read of a
    /// shmem file is.
    pub fn read(&self, offset: u64, output: &mut [u8]) -> usize {
        let Ok(start) = usize::try_from(offset) else {
            return 0;
        };
        let start = start.min(self.data.len());
        let count = output.len().min(self.data.len() - start);
        output[..count].copy_from_slice(&self.data[start..start + count]);
        count
    }

    /// Writes at `offset`, zero-filling a gap the way shmem does, and refuses a size past the bound.
    pub fn write(&mut self, offset: u64, bytes: &[u8]) -> std::result::Result<usize, i64> {
        let start = usize::try_from(offset).map_err(|_| -EINVAL)?;
        let end = start.checked_add(bytes.len()).ok_or(-EINVAL)?;
        if end as u64 > MAX_MEMFD_BYTES {
            return Err(-EFBIG);
        }
        if self.data.len() < end {
            self.data.resize(end, 0);
        }
        self.data[start..end].copy_from_slice(bytes);
        Ok(bytes.len())
    }

    /// Replaces the whole backing store from a snapshot record, bounded like a fresh write.
    pub fn replace_data(&mut self, data: &[u8]) -> Result<()> {
        if data.len() as u64 > MAX_MEMFD_BYTES {
            return bail(format!("memfd data exceeds the {}-byte limit", MAX_MEMFD_BYTES));
        }
        self.data = data.to_vec();
        Ok(())
    }
}

/// A bounded ashmem region. This is the metadata/ABI surface for the E6 device bus; the shared-live mmap and data
/// transfer paths are deferred. The region carries no page backing, so `size` and `prot_mask` are descriptive
/// values only. Names are stored without their NUL terminator and bounded by `ASHMEM_NAME_LEN`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AshmemRegion {
    name: Vec<u8>,
    size: u64,
    prot_mask: u64,
    data: Vec<u8>,
}

impl AshmemRegion {
    /// Anonymous shared-memory regions stay bounded even though this pass exposes no backing store.
    pub const MAX_SIZE_BYTES: u64 = 16 * 1024 * 1024;

    pub const fn new() -> Self {
        Self {
            name: Vec::new(),
            size: 0,
            prot_mask: ASHMEM_PROT_MASK,
            data: Vec::new(),
        }
    }

    pub fn set_name(&mut self, name: &[u8]) -> Result<()> {
        if name.len() >= ASHMEM_NAME_LEN {
            return bail("ashmem name must fit in the 256-byte ABI buffer including NUL");
        }
        self.name = name.to_vec();
        Ok(())
    }

    /// The NUL-terminated name for `ASHMEM_GET_NAME`, defaulting to the kernel's `dev/ashmem` when unset.
    pub fn name_bytes(&self) -> Vec<u8> {
        let mut bytes = if self.name.is_empty() {
            ASHMEM_NAME_DEF.as_bytes().to_vec()
        } else {
            self.name.clone()
        };
        bytes.push(0);
        bytes
    }

    /// The explicit guest-set name without its terminator, or `None` while the kernel default is in effect. The
    /// snapshot file uses this to preserve the default/non-default distinction exactly.
    pub fn name(&self) -> Option<&[u8]> {
        if self.name.is_empty() {
            None
        } else {
            Some(&self.name)
        }
    }

    pub fn set_size(&mut self, size: u64) -> Result<()> {
        if size > Self::MAX_SIZE_BYTES {
            return bail(format!("ashmem size exceeds the {}-byte limit", Self::MAX_SIZE_BYTES));
        }
        let length = usize::try_from(size).map_err(|_| crate::Error::new("ashmem size exceeds the address space"))?;
        self.data = vec![0; length];
        self.size = size;
        Ok(())
    }

    pub const fn size(&self) -> u64 {
        self.size
    }

    /// Bounded backing bytes; currently always zero-initialized because only mmap and read expose data.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Copies bytes from the region starting at `offset`, returning the number moved.
    pub fn read_into(&self, offset: u64, output: &mut [u8]) -> Result<usize> {
        let start = usize::try_from(offset).map_err(|_| crate::Error::new("ashmem offset exceeds the address space"))?;
        if start > self.data.len() {
            return bail("ashmem read offset exceeds the region size");
        }
        let count = output.len().min(self.data.len() - start);
        output[..count].copy_from_slice(&self.data[start..start + count]);
        Ok(count)
    }

    /// Replaces the backing bytes with a bounded slice; the slice must exactly cover the region size.
    pub fn replace_data(&mut self, data: &[u8]) -> Result<()> {
        if data.len() != self.data.len() {
            return bail("ashmem shared window does not cover the region size");
        }
        self.data.copy_from_slice(data);
        Ok(())
    }

    /// Writes a bounded slice into the region at `offset`; the write must stay inside the region.
    pub fn write_region(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        let start = usize::try_from(offset).map_err(|_| crate::Error::new("ashmem offset exceeds the address space"))?;
        let end = start
            .checked_add(data.len())
            .ok_or_else(|| crate::Error::new("ashmem shared window wraps around"))?;
        if end > self.data.len() {
            return bail("ashmem shared window exceeds the region size");
        }
        self.data[start..end].copy_from_slice(data);
        Ok(())
    }

    pub fn set_prot_mask(&mut self, prot_mask: u64) -> Result<()> {
        if prot_mask & !ASHMEM_PROT_MASK != 0 {
            return bail(format!("ashmem protection mask has unsupported bits {prot_mask:#x}"));
        }
        if self.prot_mask & prot_mask != prot_mask {
            return bail("ashmem protection mask may only remove protection bits");
        }
        self.prot_mask = prot_mask;
        Ok(())
    }

    pub const fn prot_mask(&self) -> u64 {
        self.prot_mask
    }
}

impl Default for AshmemRegion {
    fn default() -> Self {
        Self::new()
    }
}

/// A single-pixel RGB565 framebuffer. The supervisor leaves one behind as the placeholder while a caller's shared
/// framebuffer is moved into a guest, mirroring `BinderBroker`'s `Default`.
impl Default for FrameBuffer {
    fn default() -> Self {
        Self::new(1, 1, PixelFormat::Rgb565).expect("a 1x1 RGB565 framebuffer is within bounds")
    }
}

/// The virtual devices the machine owns. The guest reaches them through syscalls; the shell reads the framebuffer here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Devices {
    pub console: SerialConsole,
    pub framebuffer: FrameBuffer,
    pub properties: PropertyStore,
    pub input: InputDevice,
    /// Independent ashmem regions keyed by the descriptor region id; id zero is always allocated.
    pub ashmem_regions: std::collections::BTreeMap<usize, AshmemRegion>,
    pub binder: crate::binder::BinderBroker,
    /// Epoll instances keyed by the descriptor region id, each holding its bounded interest list.
    pub epolls: std::collections::BTreeMap<u64, EpollState>,
    /// Anonymous memfd files keyed by the descriptor region id, each holding its bounded bytes.
    pub memfds: std::collections::BTreeMap<u64, MemfdState>,
    /// Bounded queue of guest-requested property sets that a guest ioctl has validated but the supervisor has not
    /// yet applied to the caller's store. The supervisor drains it synchronously after each service exits.
    pub pending_property_sets: std::collections::VecDeque<(String, String)>,
}

impl Devices {
    pub fn new() -> Self {
        let mut ashmem_regions = std::collections::BTreeMap::new();
        ashmem_regions.insert(0, AshmemRegion::new());
        Self {
            console: SerialConsole::new(),
            framebuffer: Self::default_framebuffer(),
            properties: PropertyStore::new(),
            input: InputDevice::new(),
            ashmem_regions,
            binder: crate::binder::BinderBroker::new(),
            epolls: std::collections::BTreeMap::new(),
            memfds: std::collections::BTreeMap::new(),
            pending_property_sets: std::collections::VecDeque::new(),
        }
    }

    /// Creates an epoll instance on first use. Instance ids are bounded so descriptor allocation cannot grow without
    /// limit, and a snapshot cannot invent a fresh instance beyond the bound.
    pub fn ensure_epoll(&mut self, region: u64) -> Result<()> {
        if self.epolls.contains_key(&region) {
            return Ok(());
        }
        if self.epolls.len() >= MAX_EPOLL_INSTANCES {
            return bail(format!("epoll has reached its {MAX_EPOLL_INSTANCES}-instance limit"));
        }
        self.epolls.insert(region, EpollState::new());
        Ok(())
    }

    pub fn epoll(&self, region: u64) -> &EpollState {
        self.epolls
            .get(&region)
            .expect("an epoll descriptor must refer to an allocated instance")
    }

    pub fn epoll_mut(&mut self, region: u64) -> &mut EpollState {
        self.epolls
            .get_mut(&region)
            .expect("an epoll descriptor must refer to an allocated instance")
    }

    /// Creates one memfd instance on first use. Instance ids are bounded so descriptor allocation cannot grow
    /// without limit, and a snapshot cannot invent a fresh instance beyond the bound.
    pub fn ensure_memfd(&mut self, region: u64, name: String, flags: u32) -> Result<()> {
        if self.memfds.contains_key(&region) {
            return Ok(());
        }
        if self.memfds.len() >= MAX_MEMFDS {
            return bail(format!("memfd has reached its {MAX_MEMFDS}-instance limit"));
        }
        self.memfds.insert(region, MemfdState::new(name, flags));
        Ok(())
    }

    pub fn memfd(&self, region: u64) -> &MemfdState {
        self.memfds
            .get(&region)
            .expect("a memfd descriptor must refer to an allocated instance")
    }

    pub fn memfd_mut(&mut self, region: u64) -> &mut MemfdState {
        self.memfds
            .get_mut(&region)
            .expect("a memfd descriptor must refer to an allocated instance")
    }

    /// Reads a memfd at an explicit offset without moving the descriptor, which is what `pread64` asks for.
    pub fn memfd_read(&self, region: u64, offset: u64, output: &mut [u8]) -> usize {
        self.memfd(region).read(offset, output)
    }

    /// Writes a memfd at an explicit offset, reporting the kernel's errno for a request past the bound.
    pub fn memfd_write(&mut self, region: u64, offset: u64, bytes: &[u8]) -> std::result::Result<usize, i64> {
        self.memfd_mut(region).write(offset, bytes)
    }

    /// The readiness this device bus can prove for one descriptor, masked to what its data path can deliver.
    /// Descriptors whose data path is permanently an error report `EPOLLERR` instead of a readiness the surface
    /// cannot deliver; the eventfd counter and host files answer from their own host state.
    pub fn ready_mask(&self, entry: &DeviceEntry) -> u32 {
        match entry.kind {
            DeviceKind::Console => {
                if self.console.pending_input().is_empty() {
                    0
                } else {
                    EPOLLIN | EPOLLRDNORM
                }
            }
            DeviceKind::Input => {
                if self.input.is_empty() {
                    0
                } else {
                    EPOLLIN | EPOLLRDNORM | EPOLLPRI
                }
            }
            DeviceKind::Framebuffer => {
                let mut mask = EPOLLOUT | EPOLLWRNORM; // the framed data path accepts writes
                if entry.offset < self.framebuffer.bytes().len() as u64 {
                    mask |= EPOLLIN | EPOLLRDNORM;
                }
                mask
            }
            DeviceKind::Properties => {
                let snapshot = self.properties.snapshot();
                if entry.offset < snapshot.len() as u64 {
                    EPOLLIN | EPOLLRDNORM
                } else {
                    0
                }
            }
            DeviceKind::Ashmem => {
                let region = self.ashmem_region(entry.region().unwrap_or(0));
                if entry.offset < region.data().len() as u64 {
                    EPOLLIN | EPOLLRDNORM
                } else {
                    0
                }
            }
            DeviceKind::Memfd => {
                let region = self.memfd(entry.region().unwrap_or(0) as u64);
                if entry.offset < region.size() {
                    EPOLLIN | EPOLLRDNORM
                } else {
                    0
                }
            }
            DeviceKind::Binder => EPOLLERR,          // the ioctl-only node has no stream data path at all
            DeviceKind::PropertyService => EPOLLERR, // the ioctl-only property node has no stream data path
            // The host answers an inotify descriptor from its own queue, so this arm is never reached.
            DeviceKind::Inotify => 0,
            DeviceKind::EventFd | DeviceKind::Epoll => 0, // answered by the host or never ready
        }
    }

    /// Creates an independent ashmem region on first use. Region ids are bounded so descriptor allocation and
    /// snapshot parsing cannot grow without limit.
    pub fn ensure_ashmem_region(&mut self, region: usize) -> Result<()> {
        if self.ashmem_regions.contains_key(&region) {
            return Ok(());
        }
        if self.ashmem_regions.len() >= MAX_ASHMEM_REGIONS {
            return bail(format!("ashmem has reached its {MAX_ASHMEM_REGIONS}-region limit"));
        }
        self.ashmem_regions.insert(region, AshmemRegion::new());
        Ok(())
    }

    pub fn ashmem_region(&self, region: usize) -> &AshmemRegion {
        self.ashmem_regions
            .get(&region)
            .expect("an ashmem descriptor must refer to an allocated region")
    }

    pub fn ashmem_region_mut(&mut self, region: usize) -> &mut AshmemRegion {
        self.ashmem_regions
            .get_mut(&region)
            .expect("an ashmem descriptor must refer to an allocated region")
    }

    /// A 1x1 RGB565 surface always clears the nonzero-dimension and byte-length bounds, so this construction
    /// cannot fail.
    fn default_framebuffer() -> FrameBuffer {
        FrameBuffer::new(1, 1, PixelFormat::Rgb565).expect("a 1x1 RGB565 framebuffer is within bounds")
    }

    /// Writes through a device lease. The console appends to the UART stream; the framebuffer clips to its remaining
    /// bytes and advances the descriptor offset, so a transfer past the end is short instead of fatal.
    pub fn write(&mut self, entry: &DeviceEntry, bytes: &[u8]) -> Result<Transfer> {
        match entry.kind {
            DeviceKind::Properties | DeviceKind::Input => bail("the device is read-only"),
            DeviceKind::Ashmem => bail("ashmem does not support a write data path"),
            DeviceKind::Binder => bail("binder device is ioctl-only in the bounded E7 surface"),
            DeviceKind::PropertyService => bail("the property-service node is ioctl-only in the bounded E7 surface"),
            DeviceKind::EventFd => bail("an eventfd descriptor is served by its host counter, not the device bus"),
            DeviceKind::Epoll => bail("an epoll instance has no read or write data path"),
            DeviceKind::Inotify => bail("an inotify instance is served by its host queue, not the device bus"),
            DeviceKind::Memfd => bail("the memfd byte path is served by the syscall layer, which reports the kernel errno"),
            DeviceKind::Console => {
                self.console.write(bytes)?;
                Ok(Transfer {
                    count: bytes.len(),
                    offset: entry.offset,
                })
            }
            DeviceKind::Framebuffer => {
                let start = Self::checked_start(entry.offset)?;
                let available = self.framebuffer.bytes().len().saturating_sub(start);
                let count = bytes.len().min(available);
                if count > 0 {
                    self.framebuffer.write(start, &bytes[..count])?;
                }
                let offset = Self::advanced_offset(entry.offset, count)?;
                Ok(Transfer { count, offset })
            }
        }
    }

    /// Reads through a device lease. The console drains its scripted input; the framebuffer copies from the descriptor
    /// offset and advances it, returning a short count at its end.
    pub fn read(&mut self, entry: &DeviceEntry, output: &mut [u8]) -> Result<Transfer> {
        match entry.kind {
            DeviceKind::Binder => bail("binder device is ioctl-only in the bounded E7 surface"),
            DeviceKind::PropertyService => bail("the property-service node is ioctl-only in the bounded E7 surface"),
            DeviceKind::EventFd => bail("an eventfd descriptor is served by its host counter, not the device bus"),
            DeviceKind::Epoll => bail("an epoll instance has no read or write data path"),
            DeviceKind::Inotify => bail("an inotify instance is served by its host queue, not the device bus"),
            DeviceKind::Ashmem => {
                let count = self.ashmem_region(entry.region().unwrap_or(0)).read_into(entry.offset, output)?;
                let offset = Self::advanced_offset(entry.offset, count)?;
                Ok(Transfer { count, offset })
            }
            DeviceKind::Memfd => {
                let count = self.memfd_read(entry.region().unwrap_or(0) as u64, entry.offset, output);
                let offset = Self::advanced_offset(entry.offset, count)?;
                Ok(Transfer { count, offset })
            }
            DeviceKind::Properties => {
                let snapshot = self.properties.snapshot();
                let start = Self::checked_start(entry.offset)?;
                let available = snapshot.len().saturating_sub(start);
                let count = output.len().min(available);
                output[..count].copy_from_slice(&snapshot[start..start + count]);
                let offset = Self::advanced_offset(entry.offset, count)?;
                Ok(Transfer { count, offset })
            }
            DeviceKind::Input => {
                let count = self.input.read(output);
                let offset = Self::advanced_offset(entry.offset, count)?;
                Ok(Transfer { count, offset })
            }
            DeviceKind::Console => Ok(Transfer {
                count: self.console.read(output),
                offset: entry.offset,
            }),
            DeviceKind::Framebuffer => {
                let start = Self::checked_start(entry.offset)?;
                let available = self.framebuffer.bytes().len().saturating_sub(start);
                let count = output.len().min(available);
                if count > 0 {
                    self.framebuffer.read(start, &mut output[..count])?;
                }
                let offset = Self::advanced_offset(entry.offset, count)?;
                Ok(Transfer { count, offset })
            }
        }
    }

    fn checked_start(offset: u64) -> Result<usize> {
        usize::try_from(offset).map_err(|_| crate::Error::new("device offset exceeds the address space"))
    }

    fn advanced_offset(offset: u64, count: usize) -> Result<u64> {
        offset
            .checked_add(count as u64)
            .ok_or_else(|| crate::Error::new("device offset wraps around"))
    }
}

impl Default for Devices {
    fn default() -> Self {
        Self::new()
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

    #[test]
    fn serial_uart_bounds_logs_and_scripted_input() {
        let mut serial = SerialConsole::new();
        serial.write(b"console ready\n").unwrap();
        assert_eq!(b"console ready\n", serial.output());
        serial.clear_output();
        assert!(serial.output().is_empty());
        serial.push_input(b"> command\n").unwrap();
        let mut buffer = [0u8; 4];
        assert_eq!(4, serial.read(&mut buffer));
        assert_eq!(b"> co", &buffer);
        let mut rest = [0u8; 8];
        assert_eq!(6, serial.read(&mut rest));
        assert_eq!(b"mmand\n", &rest[..6]);
        let oversized = vec![0u8; MAX_DEVICE_STREAM_BYTES + 1];
        assert!(serial.push_input(&oversized).is_err());
        assert!(serial.write(&oversized).is_err());
    }

    #[test]
    fn property_store_enforces_android_shape_and_limits() {
        let mut properties = PropertyStore::new();
        let mut limited = PropertyStore::new();
        properties.set("sys.boot_completed", "1").unwrap();
        properties.set("ro.debuggable", "0").unwrap();
        assert_eq!(Some("1"), properties.get("sys.boot_completed"));
        assert_eq!(2, properties.len());
        assert!(properties.set("bad name", "x").is_err());
        assert!(properties.set("too.long.name.with.more.than.thirtytwo.bytes", "x").is_err());
        assert!(properties.set("bad\0name", "x").is_err());
        assert!(properties.set("empty.value", "").is_err());
        assert!(properties.set("too.long.value", &"x".repeat(PROPERTY_VALUE_MAX + 1)).is_err());
        assert!(properties.set("bad.value", "line\nbreak").is_err());
        assert!(properties.set("bad.value", "tab\tbreak").is_err());
        for index in 0..MAX_PROPERTIES {
            assert!(limited.set(&format!("prop.{index}"), "1").is_ok());
        }
        assert_eq!(MAX_PROPERTIES, limited.len());
        assert!(limited.set("prop.overflowing", "1").is_err());
        assert_eq!(2, properties.len());
    }
}
