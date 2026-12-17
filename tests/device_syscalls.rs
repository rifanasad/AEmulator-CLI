//! Device syscall proofs: the guest reaches `/dev/console` and `/dev/graphics/fb0` through the syscall ABI, and every
//! path that only *looks* virtual stays on the host. All expectations are hand-computed: a 1x1 RGB565 surface is
//! 2 bytes, console strings are compared byte for byte, and an over-long framebuffer transfer at offset 1 moves
//! exactly one byte.

use aemu_cli::emu::device::{
    DeviceKind, InputEvent, CONSOLE_PATH, EV_ABS, EV_KEY, EV_SYN, FBIOGET_FSCREENINFO, FBIOGET_VSCREENINFO, FB_FIX_SCREENINFO_SIZE,
    FB_VAR_SCREENINFO_SIZE, FRAMEBUFFER_PATH, INPUT_PATH, PROPERTIES_PATH,
};
use aemu_cli::emu::linux::{
    handle_syscall, FdKind, Host, LinuxState, MemoryHost, NR_CLOSE, NR_FSTAT, NR_IOCTL, NR_LSEEK, NR_MMAP, NR_OPENAT, NR_PREAD64, NR_READ,
    NR_READV, NR_WRITE, NR_WRITEV,
};
use aemu_cli::emu::machine::Machine;
use aemu_cli::emu::memory::{Memory, READ, WRITE};

/// The syscall module keeps `AT_FDCWD` private, so the tests restate the AArch64 ABI value.
const AT_FDCWD: i64 = -100;
const EBADF: i64 = 9;
const EACCES: i64 = 13;
const EFAULT: i64 = 14;
const ENXIO: i64 = 6;
const EINVAL: i64 = 22;
const ENOENT: i64 = 2;
const ENOSYS: i64 = 38;
const ESPIPE: i64 = 29;
const ENOTTY: i64 = 25;

const O_RDONLY: u64 = 0;
const O_WRONLY: u64 = 1;
const O_RDWR: u64 = 2;
const O_CREAT: u64 = 0x40;
const O_TRUNC: u64 = 0x200;
const O_CLOEXEC: u64 = 0x8_0000;
const O_PATH: u64 = 0x20_0000;

const CHAR_DEVICE_MODE: u32 = 0o020620;
const REGULAR_FILE_MODE: u32 = 0o100644;
const MAP_PRIVATE: u64 = 2;
const MAP_SHARED: u64 = 1;
const BUMP_PAGE: u64 = 0x0000_0000_1000_0000;

/// One guest page per purpose, so a mistaken address is visible in the failure.
const DATA_PAGE: u64 = 0x1000;
const READ_PAGE: u64 = 0x2000;
const STAT_PAGE: u64 = 0x3000;
const INFO_PAGE: u64 = 0x6000;
const IOV_PAGE: u64 = 0x4000;
const PATH_PAGE: u64 = 0x5000;

struct Fixture {
    machine: Machine,
    host: MemoryHost,
    state: LinuxState,
}

impl Fixture {
    fn new() -> Self {
        let mut memory = Memory::new();
        memory.map(0x1000, 0x6000, READ | WRITE).unwrap();
        Self {
            machine: Machine::new(memory, 0x8000, 0),
            host: MemoryHost::new(),
            state: LinuxState::new(0),
        }
    }

    /// AArch64 ABI: x8 = number, x0..x5 = arguments, x0 = return value.
    fn syscall(&mut self, number: u64, arguments: [u64; 6]) -> u64 {
        self.machine.regs.set_x(8, number);
        for (index, argument) in arguments.into_iter().enumerate() {
            self.machine.regs.set_x(index as u8, argument);
        }
        handle_syscall(&mut self.machine, &mut self.host, &mut self.state).unwrap();
        self.machine.regs.x(0)
    }

    fn guest_open(&mut self, path: &str, dirfd: i64, flags: u64) -> u64 {
        self.machine.mem.initialize(PATH_PAGE, path.as_bytes()).unwrap();
        self.machine.mem.write_u8(PATH_PAGE + path.len() as u64, 0).unwrap();
        self.syscall(NR_OPENAT, [dirfd as u64, PATH_PAGE, flags, 0, 0, 0])
    }

    fn guest_write(&mut self, fd: u64, data: &[u8]) -> u64 {
        self.machine.mem.initialize(DATA_PAGE, data).unwrap();
        self.syscall(NR_WRITE, [fd, DATA_PAGE, data.len() as u64, 0, 0, 0])
    }

    /// Returns the syscall result plus the bytes the guest can now see at `READ_PAGE`.
    fn guest_read(&mut self, fd: u64, count: usize) -> (u64, Vec<u8>) {
        let returned = self.syscall(NR_READ, [fd, READ_PAGE, count as u64, 0, 0, 0]);
        let filled = usize::try_from(returned as i64).unwrap_or(0).min(count);
        let mut buffer = vec![0u8; filled];
        self.machine.mem.read(READ_PAGE, &mut buffer).unwrap();
        (returned, buffer)
    }

    fn guest_pread(&mut self, fd: u64, count: usize, offset: u64) -> u64 {
        self.syscall(NR_PREAD64, [fd, READ_PAGE, count as u64, offset, 0, 0])
    }

    fn guest_lseek(&mut self, fd: u64, offset: u64, whence: u64) -> u64 {
        self.syscall(NR_LSEEK, [fd, offset, whence, 0, 0, 0])
    }

    fn guest_fstat(&mut self, fd: u64) -> (u32, u64) {
        let returned = self.syscall(NR_FSTAT, [fd, STAT_PAGE, 0, 0, 0, 0]);
        assert_eq!(0, returned, "fstat on a live descriptor must succeed");
        (
            self.machine.mem.read_u32(STAT_PAGE + 16).unwrap(),
            self.machine.mem.read_u64(STAT_PAGE + 48).unwrap(),
        )
    }

    fn guest_close(&mut self, fd: u64) -> u64 {
        self.syscall(NR_CLOSE, [fd, 0, 0, 0, 0, 0])
    }

    fn build_iov(&mut self, entries: &[(u64, u64)]) -> u64 {
        for (index, (base, length)) in entries.iter().enumerate() {
            self.machine.mem.write_u64(IOV_PAGE + index as u64 * 16, *base).unwrap();
            self.machine.mem.write_u64(IOV_PAGE + index as u64 * 16 + 8, *length).unwrap();
        }
        IOV_PAGE
    }

    fn guest_writev(&mut self, fd: u64, entries: &[(u64, u64)]) -> u64 {
        let iov = self.build_iov(entries);
        self.syscall(NR_WRITEV, [fd, iov, entries.len() as u64, 0, 0, 0])
    }

    fn guest_readv(&mut self, fd: u64, entries: &[(u64, u64)]) -> u64 {
        let iov = self.build_iov(entries);
        self.syscall(NR_READV, [fd, iov, entries.len() as u64, 0, 0, 0])
    }

    fn device_kind(&mut self, fd: u64) -> Option<DeviceKind> {
        self.host.device_entry(fd).map(|entry| entry.kind())
    }

    fn device_offset(&mut self, fd: u64) -> Option<u64> {
        self.host.device_entry(fd).map(|entry| entry.offset())
    }
}

#[test]
fn console_open_and_write_reach_the_serial_console() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(CONSOLE_PATH, AT_FDCWD, O_RDWR);
    assert_eq!(3, fd, "the first descriptor of a fresh host is 3");
    assert_eq!(Some(DeviceKind::Console), fixture.device_kind(fd));

    assert_eq!(8, fixture.guest_write(fd, b"boot ok\n"));
    let expected: &[u8] = b"boot ok\n";
    assert_eq!(expected, fixture.machine.devices.console.output());
    assert!(fixture.host.writes.is_empty(), "a device transfer never reaches the host log");
}

#[test]
fn console_read_returns_the_push_input_and_drains_it() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(CONSOLE_PATH, AT_FDCWD, O_RDWR);
    fixture.machine.devices.console.push_input(b"hi\n").unwrap();
    fixture.host.stdin = b"host input".to_vec(); // the device read must not touch the scripted host stdin

    let (returned, buffer) = fixture.guest_read(fd, 8);
    let expected: &[u8] = b"hi\n";
    assert_eq!(3, returned, "SerialConsole::read drains the whole 3-byte input");
    assert_eq!(expected, buffer.as_slice());

    let (second, drained) = fixture.guest_read(fd, 8);
    assert_eq!(0, second, "the drained console reports end of input");
    assert!(drained.is_empty());
    let host_stdin: &[u8] = b"host input";
    assert_eq!(host_stdin, fixture.host.stdin.as_slice(), "a console read leaves host stdin alone");
}

#[test]
fn framebuffer_open_fstat_and_transfer_round_trip() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD, O_RDWR);
    assert_eq!(Some(DeviceKind::Framebuffer), fixture.device_kind(fd));

    let (mode, size) = fixture.guest_fstat(fd);
    assert_eq!(CHAR_DEVICE_MODE, mode, "every virtual device is a character device");
    assert_eq!(
        fixture.machine.devices.framebuffer.bytes().len() as u64,
        size,
        "fstat reports the framebuffer byte length"
    );
    assert_eq!(2, size, "a 1x1 RGB565 surface is exactly two bytes by hand");

    // The write descriptor advances past the two bytes, so a second lease reads them back from offset zero.
    let reader = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD, O_RDWR);
    assert_eq!(2, fixture.guest_write(fd, &[0xAB, 0xCD]));
    let surface: &[u8] = &[0xAB, 0xCD];
    assert_eq!(surface, fixture.machine.devices.framebuffer.bytes());
    assert_eq!(Some(2), fixture.device_offset(fd));

    let (returned, buffer) = fixture.guest_read(reader, 2);
    assert_eq!(2, returned);
    assert_eq!(surface, buffer.as_slice());
    assert_eq!(Some(2), fixture.device_offset(reader));
    assert!(fixture.host.writes.is_empty());
}

#[test]
fn property_store_is_a_read_only_guest_snapshot() {
    let mut fixture = Fixture::new();
    fixture.machine.devices.properties.set("ro.build.version.sdk", "33").unwrap();
    fixture.machine.devices.properties.set("ro.product.model", "from-scratch").unwrap();

    let fd = fixture.guest_open(PROPERTIES_PATH, AT_FDCWD, O_RDONLY);
    assert_eq!(3, fd, "the first descriptor of a fresh host is 3");
    assert_eq!(Some(DeviceKind::Properties), fixture.device_kind(fd));
    let entry = fixture.host.device_entry(fd).unwrap();
    assert!(!entry.allows_write(), "the property snapshot has no guest write lease");

    let (mode, size) = fixture.guest_fstat(fd);
    assert_eq!(CHAR_DEVICE_MODE, mode, "the property snapshot is a character device");
    assert_eq!(0, size, "a nonseekable property stream reports no file size");

    let expected: &[u8] = b"ro.build.version.sdk=33\nro.product.model=from-scratch\n";
    let (returned, buffer) = fixture.guest_read(fd, expected.len() + 8);
    assert_eq!(expected.len() as u64, returned, "the snapshot returns its exact bytes");
    assert_eq!(expected, buffer.as_slice());
    assert_eq!(Some(expected.len() as u64), fixture.device_offset(fd));

    let (end, drained) = fixture.guest_read(fd, 8);
    assert_eq!(0, end, "a completed snapshot reports end of input");
    assert!(drained.is_empty());

    assert_eq!(
        (-EBADF) as u64,
        fixture.guest_write(fd, b"ro.external=true\n"),
        "the guest cannot mutate the host-seeded property store"
    );
    assert!(fixture.host.writes.is_empty(), "property reads never reach the host log");
}

#[test]
fn property_store_lseek_and_pread_are_espipe() {
    let mut fixture = Fixture::new();
    fixture.machine.devices.properties.set("ro.test", "1").unwrap();
    let fd = fixture.guest_open(PROPERTIES_PATH, AT_FDCWD, O_RDONLY);

    assert_eq!((-ESPIPE) as u64, fixture.guest_lseek(fd, 0, 0));
    assert_eq!((-ESPIPE) as u64, fixture.guest_pread(fd, 8, 0));
    assert_eq!(
        Some(0),
        fixture.device_offset(fd),
        "failed repositioning leaves the snapshot cursor"
    );
}

#[test]
fn input_event_node_reads_whole_host_seeded_events() {
    let mut fixture = Fixture::new();
    let down = InputEvent::new(1, 2, EV_KEY, 116, 1).unwrap();
    let move_x = InputEvent::new(1, 3, EV_ABS, 0, 640).unwrap();
    let sync = InputEvent::new(1, 4, EV_SYN, 0, 0).unwrap();
    for event in [down, move_x, sync] {
        fixture.machine.devices.input.push_event(event).unwrap();
    }

    let fd = fixture.guest_open(INPUT_PATH, AT_FDCWD, O_RDONLY);
    assert_eq!(3, fd, "the first descriptor of a fresh host is 3");
    assert_eq!(Some(DeviceKind::Input), fixture.device_kind(fd));
    let entry = fixture.host.device_entry(fd).unwrap();
    assert!(!entry.allows_write(), "an input node has no guest write lease");

    let (mode, size) = fixture.guest_fstat(fd);
    assert_eq!(CHAR_DEVICE_MODE, mode, "the input node is a character device");
    assert_eq!(0, size, "a nonseekable input stream reports no file size");

    // A 64-bit Linux guest reads struct input_event as two timeval words plus type/code/value: 24 bytes.
    let first: Vec<u8> = down.to_bytes().into_iter().chain(move_x.to_bytes()).collect();
    let (returned, buffer) = fixture.guest_read(fd, 49);
    assert_eq!(48, returned, "a 49-byte request is rounded down to two whole events");
    assert_eq!(first, buffer.as_slice());
    assert_eq!(Some(48), fixture.device_offset(fd));

    let (returned, buffer) = fixture.guest_read(fd, 24);
    assert_eq!(24, returned);
    assert_eq!(sync.to_bytes(), buffer.as_slice());

    let (end, drained) = fixture.guest_read(fd, 24);
    assert_eq!(0, end, "a drained input queue reports end of input");
    assert!(drained.is_empty());

    assert_eq!(
        (-EBADF) as u64,
        fixture.guest_write(fd, &[0u8; 24]),
        "the guest cannot synthesize host input events"
    );
    assert!(fixture.host.writes.is_empty(), "input reads never reach the host log");
}

#[test]
fn input_node_lseek_and_pread_are_espipe() {
    let mut fixture = Fixture::new();
    fixture
        .machine
        .devices
        .input
        .push_event(InputEvent::new(0, 0, EV_KEY, 116, 1).unwrap())
        .unwrap();
    let fd = fixture.guest_open(INPUT_PATH, AT_FDCWD, O_RDONLY);

    assert_eq!((-ESPIPE) as u64, fixture.guest_lseek(fd, 0, 0));
    assert_eq!((-ESPIPE) as u64, fixture.guest_pread(fd, 24, 0));
    assert_eq!(Some(0), fixture.device_offset(fd));
}

#[test]
fn framebuffer_ioctl_reports_exact_aarch64_screeninfo_abi() {
    let mut fixture = Fixture::new();
    fixture.machine.devices.framebuffer =
        aemu_cli::emu::device::FrameBuffer::new(2, 1, aemu_cli::emu::device::PixelFormat::Rgb565).unwrap();
    fixture.machine.devices.framebuffer.write(0, &[0xF8, 0x1F]).unwrap();
    let fd = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD, O_RDONLY);

    let returned = fixture.syscall(NR_IOCTL, [fd, FBIOGET_VSCREENINFO, INFO_PAGE, 0, 0, 0]);
    assert_eq!(0, returned, "FBIOGET_VSCREENINFO succeeds on the virtual framebuffer");
    assert_eq!(2, fixture.machine.mem.read_u32(INFO_PAGE).unwrap(), "xres");
    assert_eq!(1, fixture.machine.mem.read_u32(INFO_PAGE + 4).unwrap(), "yres");
    assert_eq!(2, fixture.machine.mem.read_u32(INFO_PAGE + 8).unwrap(), "xres_virtual");
    assert_eq!(1, fixture.machine.mem.read_u32(INFO_PAGE + 12).unwrap(), "yres_virtual");
    assert_eq!(16, fixture.machine.mem.read_u32(INFO_PAGE + 24).unwrap(), "bits_per_pixel");
    assert_eq!(11, fixture.machine.mem.read_u32(INFO_PAGE + 32).unwrap(), "red offset");
    assert_eq!(5, fixture.machine.mem.read_u32(INFO_PAGE + 36).unwrap(), "red length");
    assert_eq!(5, fixture.machine.mem.read_u32(INFO_PAGE + 44).unwrap(), "green offset");
    assert_eq!(6, fixture.machine.mem.read_u32(INFO_PAGE + 48).unwrap(), "green length");
    assert_eq!(0, fixture.machine.mem.read_u32(INFO_PAGE + 56).unwrap(), "blue offset");
    assert_eq!(5, fixture.machine.mem.read_u32(INFO_PAGE + 60).unwrap(), "blue length");
    assert_eq!(160, FB_VAR_SCREENINFO_SIZE, "AArch64 fb_var_screeninfo is exactly 160 bytes");

    let returned = fixture.syscall(NR_IOCTL, [fd, FBIOGET_FSCREENINFO, INFO_PAGE, 0, 0, 0]);
    assert_eq!(0, returned, "FBIOGET_FSCREENINFO succeeds on the virtual framebuffer");
    let mut id = [0u8; 16];
    fixture.machine.mem.read(INFO_PAGE, &mut id).unwrap();
    assert_eq!(&b"aemu-fb0\0"[..], &id[..9]);
    assert_eq!(4, fixture.machine.mem.read_u32(INFO_PAGE + 24).unwrap(), "smem_len");
    assert_eq!(0, fixture.machine.mem.read_u32(INFO_PAGE + 28).unwrap(), "packed-pixel type");
    assert_eq!(2, fixture.machine.mem.read_u32(INFO_PAGE + 36).unwrap(), "truecolor visual");
    assert_eq!(4, fixture.machine.mem.read_u32(INFO_PAGE + 48).unwrap(), "line_length");
    assert_eq!(80, FB_FIX_SCREENINFO_SIZE, "AArch64 fb_fix_screeninfo is exactly 80 bytes");
}

#[test]
fn framebuffer_ioctl_rejects_bad_targets_and_foreign_requests() {
    let mut fixture = Fixture::new();
    let framebuffer = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD, O_RDONLY);
    let console = fixture.guest_open(CONSOLE_PATH, AT_FDCWD, O_RDONLY);

    assert_eq!(
        (-EFAULT) as u64,
        fixture.syscall(NR_IOCTL, [framebuffer, FBIOGET_VSCREENINFO, 0xdead_0000, 0, 0, 0]),
        "an unmapped ioctl result buffer faults without changing the device"
    );
    assert_eq!(
        (-ENOTTY) as u64,
        fixture.syscall(NR_IOCTL, [framebuffer, 0x4601, INFO_PAGE, 0, 0, 0]),
        "unimplemented framebuffer ioctls fail closed"
    );
    assert_eq!(
        (-ENOTTY) as u64,
        fixture.syscall(NR_IOCTL, [console, FBIOGET_VSCREENINFO, INFO_PAGE, 0, 0, 0]),
        "framebuffer ioctls do not leak onto the console"
    );
}

#[test]
fn framebuffer_write_past_the_end_is_short_and_keeps_the_first_bytes() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD, O_RDWR);

    assert_eq!(1, fixture.guest_write(fd, &[0xAB]), "offset 0 accepts the first byte");
    assert_eq!(1, fixture.guest_write(fd, &[0xCD, 0xEF]), "offset 1 leaves room for one byte");
    let surface: &[u8] = &[0xAB, 0xCD];
    assert_eq!(surface, fixture.machine.devices.framebuffer.bytes());
    assert_eq!(Some(2), fixture.device_offset(fd));

    assert_eq!(0, fixture.guest_write(fd, &[0x11]), "offset 2 has nothing left to move");
    assert_eq!(surface, fixture.machine.devices.framebuffer.bytes());
    assert_eq!(Some(2), fixture.device_offset(fd));
}

#[test]
fn pread_on_a_device_descriptor_reports_espipe() {
    let mut fixture = Fixture::new();
    let console = fixture.guest_open(CONSOLE_PATH, AT_FDCWD, O_RDWR);
    let framebuffer = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD, O_RDWR);

    assert_eq!((-ESPIPE) as u64, fixture.guest_pread(console, 4, 0));
    assert_eq!((-ESPIPE) as u64, fixture.guest_pread(framebuffer, 2, 0));
    assert!(fixture.machine.devices.console.output().is_empty());
    assert_eq!(&[0, 0], fixture.machine.devices.framebuffer.bytes());
}

#[test]
fn framebuffer_private_mmap_is_a_read_only_snapshot() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD, O_RDWR);
    assert_eq!(2, fixture.guest_write(fd, &[0xAB, 0xCD]));

    let base = fixture.syscall(NR_MMAP, [0, 2, READ as u64, MAP_PRIVATE, fd, 0]);
    assert_ne!(0, base, "a successful framebuffer mmap has an address");
    assert!(base & 4095 == 0, "device mappings are page aligned");
    let mut mapped = [0u8; 4];
    fixture.machine.mem.read(base, &mut mapped).unwrap();
    assert_eq!([0xAB, 0xCD, 0, 0], mapped);
    assert!(fixture.machine.mem.write_u8(base, 0x11).is_err(), "the snapshot is read-only");

    let shared = fixture.syscall(NR_MMAP, [0, 2, (READ | WRITE) as u64, MAP_SHARED, fd, 0]);
    assert_eq!((-ENOSYS) as u64, shared, "writable shared framebuffer mappings are not claimed yet");
    let writable_private = fixture.syscall(NR_MMAP, [0, 2, WRITE as u64, MAP_PRIVATE, fd, 0]);
    assert_eq!((-EACCES) as u64, writable_private, "writable private snapshots are not claimed");

    let console = fixture.guest_open(CONSOLE_PATH, AT_FDCWD, O_RDONLY);
    assert_eq!(
        (-ENXIO) as u64,
        fixture.syscall(NR_MMAP, [0, 2, READ as u64, MAP_PRIVATE, console, 0])
    );
    assert_eq!(
        (-EINVAL) as u64,
        fixture.syscall(NR_MMAP, [0, 2, READ as u64, MAP_PRIVATE, fd, 4096])
    );
}

#[test]
fn mmap_on_a_non_framebuffer_device_is_not_claimed() {
    let mut fixture = Fixture::new();
    let properties = fixture.guest_open(PROPERTIES_PATH, AT_FDCWD, O_RDONLY);
    let input = fixture.guest_open(INPUT_PATH, AT_FDCWD, O_RDONLY);
    let pages_before = fixture.machine.mem.allocated_pages();

    for fd in [properties, input] {
        let returned = fixture.syscall(NR_MMAP, [0, 4096, READ as u64, MAP_PRIVATE, fd, 0]);
        assert_eq!((-ENXIO) as u64, returned, "only the framebuffer snapshot is mappable");
    }
    assert_eq!(pages_before, fixture.machine.mem.allocated_pages(), "the failed mmap maps nothing");
    assert!(fixture.machine.mem.is_range_free(BUMP_PAGE, 4096));
}

#[test]
fn double_close_and_unknown_descriptors_report_ebadf() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(CONSOLE_PATH, AT_FDCWD, O_RDWR);

    assert_eq!(0, fixture.guest_close(fd), "the first close drops the lease");
    assert!(fixture.device_kind(fd).is_none());
    assert_eq!((-EBADF) as u64, fixture.guest_close(fd), "closing the same descriptor twice fails");
    assert_eq!((-EBADF) as u64, fixture.guest_close(4242), "an unknown descriptor fails");
}

#[test]
fn near_paths_stay_host_paths_and_never_become_devices() {
    let mut fixture = Fixture::new();
    for path in ["/dev//console", "/dev/console/", "./dev/console"] {
        assert_eq!(
            (-ENOENT) as u64,
            fixture.guest_open(path, AT_FDCWD, O_RDWR),
            "{path} is not a virtual device path, so the host has no such file yet"
        );

        fixture.host.files.insert(path.to_string(), b"host bytes".to_vec());
        let fd = fixture.guest_open(path, AT_FDCWD, O_RDWR);
        assert!(fd >= 3, "{path} opens as an ordinary host file");
        assert!(fixture.device_kind(fd).is_none(), "{path} must not hold a device lease");
        assert_eq!(FdKind::Regular(10), fixture.host.fd_kind(fd));

        let (mode, size) = fixture.guest_fstat(fd);
        assert_eq!(REGULAR_FILE_MODE, mode, "{path} reports a regular file");
        assert_eq!(10, size);

        assert_eq!(10, fixture.guest_write(fd, b"host bytes"));
        assert_eq!(Some(&(fd, b"host bytes".to_vec())), fixture.host.writes.last());
        assert!(
            fixture.machine.devices.console.output().is_empty(),
            "{path} must not feed the serial console"
        );
        assert_eq!(0, fixture.guest_close(fd));
    }
}

#[test]
fn writev_and_readv_route_the_console_through_the_device_not_the_host() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(CONSOLE_PATH, AT_FDCWD, O_RDWR);

    fixture.machine.mem.initialize(DATA_PAGE, b"hello ").unwrap();
    fixture.machine.mem.initialize(0x1010, b"vectors").unwrap();
    let written = fixture.guest_writev(fd, &[(DATA_PAGE, 6), (0x1010, 7)]);
    assert_eq!(13, written, "writev moves every iovec through the device");
    let expected: &[u8] = b"hello vectors";
    assert_eq!(expected, fixture.machine.devices.console.output());
    assert!(fixture.host.writes.is_empty());

    fixture.machine.devices.console.clear_output();
    fixture.machine.devices.console.push_input(b"abcdefgh").unwrap();
    let read = fixture.guest_readv(fd, &[(READ_PAGE, 2), (0x2010, 4)]);
    assert_eq!(6, read, "readv drains the scripted input across both iovecs");

    let mut first = [0u8; 2];
    fixture.machine.mem.read(READ_PAGE, &mut first).unwrap();
    let first_expected: &[u8] = b"ab";
    assert_eq!(first_expected, first.as_slice());
    let mut second = [0u8; 4];
    fixture.machine.mem.read(0x2010, &mut second).unwrap();
    let second_expected: &[u8] = b"cdef";
    assert_eq!(second_expected, second.as_slice());

    let (tail, buffer) = fixture.guest_read(fd, 8);
    let tail_expected: &[u8] = b"gh";
    assert_eq!(2, tail, "two scripted bytes survive the readv");
    assert_eq!(tail_expected, buffer.as_slice());
    assert!(fixture.host.writes.is_empty(), "readv never records a host write");
}

#[test]
fn a_virtual_path_opened_with_a_directory_descriptor_reports_ebadf() {
    let mut fixture = Fixture::new();
    fixture.host.files.insert("host.txt".to_string(), b"data".to_vec());
    let file_fd = fixture.guest_open("host.txt", AT_FDCWD, O_RDONLY);
    assert!(file_fd >= 3);

    assert_eq!((-EBADF) as u64, fixture.guest_open(CONSOLE_PATH, file_fd as i64, O_RDWR));
    assert_eq!((-EBADF) as u64, fixture.guest_open(FRAMEBUFFER_PATH, 7, O_RDWR));

    let fd = fixture.guest_open(CONSOLE_PATH, AT_FDCWD, O_RDWR);
    assert_eq!(file_fd + 1, fd, "the rejected descriptor must not consume an fd number");
    assert_eq!(Some(DeviceKind::Console), fixture.device_kind(fd));
}

#[test]
fn close_then_open_reuses_the_lowest_free_fd() {
    let mut fixture = Fixture::new();
    let first = fixture.guest_open(CONSOLE_PATH, AT_FDCWD, O_RDWR);
    assert_eq!(3, first, "the first descriptor of a fresh host is 3");
    assert_eq!(0, fixture.guest_close(first));

    let reopened = fixture.guest_open(CONSOLE_PATH, AT_FDCWD, O_RDWR);
    assert_eq!(first, reopened, "close returns fd 3 to the shared pool");
    let second = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD, O_RDWR);
    assert_eq!(4, second, "a second live descriptor cannot reuse fd 3");
    assert_ne!(reopened, second);
    assert_eq!(Some(DeviceKind::Console), fixture.device_kind(reopened));
    assert_eq!(Some(DeviceKind::Framebuffer), fixture.device_kind(second));

    assert_eq!(0, fixture.guest_close(second));
    assert_eq!(
        Some(DeviceKind::Console),
        fixture.device_kind(reopened),
        "closing the second lease leaves the reopened descriptor live"
    );
}

#[test]
fn reuse_pool_works_across_files_and_devices() {
    let mut fixture = Fixture::new();
    fixture.host.files.insert("host.txt".to_string(), b"data".to_vec());

    let device = fixture.guest_open(CONSOLE_PATH, AT_FDCWD, O_RDWR);
    assert_eq!(3, device);
    assert_eq!(0, fixture.guest_close(device));

    let file = fixture.guest_open("host.txt", AT_FDCWD, O_RDONLY);
    assert_eq!(device, file, "a host file reuses the closed device number");
    assert!(fixture.device_kind(file).is_none());
    assert_eq!(FdKind::Regular(4), fixture.host.fd_kind(file));
    assert_eq!(0, fixture.guest_close(file));

    let framebuffer = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD, O_RDWR);
    assert_eq!(file, framebuffer, "the other device reuses the closed host-file number");
    assert_eq!(Some(DeviceKind::Framebuffer), fixture.device_kind(framebuffer));
}

#[test]
fn write_only_device_rejects_read() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD, O_WRONLY);

    assert_eq!(2, fixture.guest_write(fd, &[0xAB, 0xCD]));
    let read = fixture.syscall(NR_READ, [fd, READ_PAGE, 2, 0, 0, 0]);
    assert_eq!((-EBADF) as u64, read, "O_WRONLY permits write but rejects read");
    let surface: &[u8] = &[0xAB, 0xCD];
    assert_eq!(surface, fixture.machine.devices.framebuffer.bytes());
    assert_eq!(Some(2), fixture.device_offset(fd), "the rejected read does not move the offset");
    assert!(fixture.host.writes.is_empty());
}

#[test]
fn read_only_device_rejects_write() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD, O_RDONLY);

    assert_eq!((-EBADF) as u64, fixture.guest_write(fd, &[0xAB, 0xCD]));
    let (returned, buffer) = fixture.guest_read(fd, 2);
    assert_eq!(2, returned, "O_RDONLY still permits a framebuffer read");
    let zeroed: &[u8] = &[0, 0];
    assert_eq!(zeroed, buffer.as_slice());
    assert_eq!(zeroed, fixture.machine.devices.framebuffer.bytes());
    assert_eq!(Some(2), fixture.device_offset(fd));
    assert!(fixture.host.writes.is_empty(), "the rejected write never reaches the host log");
}

#[test]
fn lseek_framebuffer_offsets_and_clamps() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD, O_RDWR);
    assert_eq!(2, fixture.machine.devices.framebuffer.bytes().len(), "1x1 RGB565 is two bytes");

    assert_eq!(0, fixture.guest_lseek(fd, 0, 0));
    assert_eq!(Some(0), fixture.device_offset(fd));
    assert_eq!(2, fixture.guest_lseek(fd, 5, 0), "SEEK_SET past the end clamps to byte length");
    assert_eq!(Some(2), fixture.device_offset(fd));

    assert_eq!(0, fixture.guest_lseek(fd, 0, 0), "rewind before the negative SEEK_CUR case");
    assert_eq!((-EINVAL) as u64, fixture.guest_lseek(fd, (-1i64) as u64, 1));
    assert_eq!(Some(0), fixture.device_offset(fd), "a negative target leaves the offset unchanged");

    assert_eq!(
        1,
        fixture.guest_lseek(fd, (-1i64) as u64, 2),
        "negative SEEK_END decodes as a signed offset"
    );
    assert_eq!(Some(1), fixture.device_offset(fd));
    assert_eq!((-EINVAL) as u64, fixture.guest_lseek(fd, 0, 3));
    assert_eq!(Some(1), fixture.device_offset(fd), "an invalid whence leaves the offset unchanged");
    assert_eq!(2, fixture.guest_lseek(fd, 1, 2), "SEEK_END past the end clamps to byte length");
    assert_eq!(Some(2), fixture.device_offset(fd));
}

#[test]
fn lseek_host_file_set_cur_end_and_past_end() {
    let mut fixture = Fixture::new();
    fixture.host.files.insert("host.txt".to_string(), b"data".to_vec());
    let fd = fixture.guest_open("host.txt", AT_FDCWD, O_RDONLY);

    assert_eq!(1, fixture.guest_lseek(fd, 1, 0), "SEEK_SET starts at byte zero");
    assert_eq!((2, b"at".to_vec()), fixture.guest_read(fd, 2));
    assert_eq!(1, fixture.guest_lseek(fd, (-2i64) as u64, 1), "SEEK_CUR accepts negatives");
    assert_eq!((1, b"a".to_vec()), fixture.guest_read(fd, 1));

    assert_eq!(4, fixture.guest_lseek(fd, 0, 2), "SEEK_END starts at the file length");
    assert_eq!((0, Vec::new()), fixture.guest_read(fd, 2), "read at the end returns zero");
    assert_eq!(9, fixture.guest_lseek(fd, 5, 2), "regular files seek past the end");
    assert_eq!((0, Vec::new()), fixture.guest_read(fd, 2), "read past the end returns zero");

    assert_eq!(0, fixture.guest_lseek(fd, 0, 0));
    assert_eq!((2, b"da".to_vec()), fixture.guest_read(fd, 2));
    assert_eq!(3, fixture.guest_lseek(fd, 1, 1), "SEEK_CUR starts at the position");
    assert_eq!((1, b"a".to_vec()), fixture.guest_read(fd, 2));
    assert_eq!(3, fixture.guest_lseek(fd, (-1i64) as u64, 2), "SEEK_END accepts negatives");
    assert_eq!((1, b"a".to_vec()), fixture.guest_read(fd, 1));

    assert_eq!(2, fixture.guest_lseek(fd, 2, 0));
    assert_eq!((-EINVAL) as u64, fixture.guest_lseek(fd, (-3i64) as u64, 1));
    assert_eq!((-EINVAL) as u64, fixture.guest_lseek(fd, (-1i64) as u64, 0));
    assert_eq!((1, b"t".to_vec()), fixture.guest_read(fd, 1), "failed seek keeps position");
    assert_eq!((-EINVAL) as u64, fixture.guest_lseek(fd, 0, 3));
    assert_eq!((1, b"a".to_vec()), fixture.guest_read(fd, 1), "invalid whence keeps position");
    assert_eq!((-EBADF) as u64, fixture.guest_lseek(4242, 0, 0));
}

#[test]
fn stdio_lseek_is_espipe() {
    let mut fixture = Fixture::new();
    for fd in 0..=2 {
        assert_eq!((-ESPIPE) as u64, fixture.guest_lseek(fd, 0, 0), "stdio has no seek position");
    }
}

#[test]
fn console_lseek_is_espipe() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(CONSOLE_PATH, AT_FDCWD, O_RDWR);

    assert_eq!((-ESPIPE) as u64, fixture.guest_lseek(fd, 0, 0));
    assert_eq!(Some(0), fixture.device_offset(fd));
}

#[test]
fn post_close_device_use_is_ebadf() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD, O_RDWR);
    assert_eq!(0, fixture.guest_close(fd));

    let read = fixture.syscall(NR_READ, [fd, READ_PAGE, 2, 0, 0, 0]);
    assert_eq!((-EBADF) as u64, read);
    let stat = fixture.syscall(NR_FSTAT, [fd, STAT_PAGE, 0, 0, 0, 0]);
    assert_eq!((-EBADF) as u64, stat);
    assert_eq!(FdKind::Missing, fixture.host.fd_kind(fd));
}

#[test]
fn openat_access_is_ignored_only_for_virtual_device_creation_flags() {
    let mut fixture = Fixture::new();
    let files_before = fixture.host.files.clone();
    // This syscall subset intentionally ignores O_CLOEXEC and O_PATH as well as creation flags for virtual devices.
    let flags = O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC | O_PATH;

    let console = fixture.guest_open(CONSOLE_PATH, AT_FDCWD, flags);
    let framebuffer = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD, flags);
    assert_eq!(3, console);
    assert_eq!(4, framebuffer);
    assert_eq!(Some(DeviceKind::Console), fixture.device_kind(console));
    assert_eq!(Some(DeviceKind::Framebuffer), fixture.device_kind(framebuffer));
    assert_eq!(files_before, fixture.host.files, "virtual O_CREAT/O_TRUNC never touch host files");
    assert!(fixture.host.files.is_empty());
}
