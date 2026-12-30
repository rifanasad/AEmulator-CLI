//! Device syscall proofs: the guest reaches `/dev/console` and `/dev/graphics/fb0` through the syscall ABI, and every
//! path that only *looks* virtual stays on the host. All expectations are hand-computed: a 1x1 RGB565 surface is
//! 2 bytes, console strings are compared byte for byte, and an over-long framebuffer transfer at offset 1 moves
//! exactly one byte.

use aemu_cli::emu::device::{
    DeviceKind, InputEvent, CONSOLE_PATH, EPOLLIN, EPOLLOUT, EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD, EV_ABS, EV_FF, EV_KEY, EV_LED,
    EV_MSC, EV_REL, EV_SND, EV_SW, EV_SYN, FBIOGET_FSCREENINFO, FBIOGET_VSCREENINFO, FBIOPAN_DISPLAY, FBIOPUT_VSCREENINFO,
    FB_FIX_SCREENINFO_SIZE, FB_VAR_SCREENINFO_SIZE, FRAMEBUFFER_PATH, INPUT_PATH, PROPERTIES_PATH,
};
use aemu_cli::emu::device::{ASHMEM_GET_NAME, ASHMEM_GET_SIZE, ASHMEM_NAME_LEN, ASHMEM_PATH};
use aemu_cli::emu::device::{ASHMEM_GET_PIN_STATUS, ASHMEM_PIN, ASHMEM_UNPIN};
use aemu_cli::emu::device::{ASHMEM_GET_PROT_MASK, ASHMEM_SET_NAME, ASHMEM_SET_PROT_MASK, ASHMEM_SET_SIZE};
use aemu_cli::emu::device::{
    BINDER_CLOSE, BINDER_DRAIN_DEATHS, BINDER_DRAIN_INCOMING, BINDER_DRAIN_REPLIES, BINDER_LINK_TO_DEATH, BINDER_LOOKUP, BINDER_PATH,
    BINDER_REGISTER, BINDER_REPLY, BINDER_TRANSACT,
};
use aemu_cli::emu::device::{EVIOCGBIT, EVIOCGID, EVIOCGNAME, EVIOCGPROP, EVIOCGVERSION, EV_VERSION, INPUT_DEVICE_NAME, INPUT_ID_SIZE};
use aemu_cli::emu::device::{INOTIFY_EVENT_BYTES, IN_ACCESS, IN_CLOEXEC, IN_CLOSE_NOWRITE, IN_IGNORED, IN_MODIFY, IN_NONBLOCK, IN_OPEN};
use aemu_cli::emu::device::{MFD_ALLOW_SEALING, MFD_CLOEXEC, MFD_HUGETLB};
use aemu_cli::emu::linux::{
    handle_syscall, FdKind, Host, LinuxState, MemoryHost, NR_CLOSE, NR_EPOLL_CREATE1, NR_EPOLL_CTL, NR_EPOLL_PWAIT, NR_FSTAT,
    NR_INOTIFY_ADD_WATCH, NR_INOTIFY_INIT1, NR_INOTIFY_RM_WATCH, NR_IOCTL, NR_LSEEK, NR_MEMFD_CREATE, NR_MMAP, NR_MUNMAP, NR_OPENAT,
    NR_PREAD64, NR_READ, NR_READV, NR_WRITE, NR_WRITEV,
};
use aemu_cli::emu::machine::Machine;
use aemu_cli::emu::memory::{Memory, EXEC, READ, WRITE};

/// The syscall module keeps `AT_FDCWD` private, so the tests restate the AArch64 ABI value.
const AT_FDCWD: i64 = -100;
const EBADF: i64 = 9;
const EEXIST: i64 = 17;
const EACCES: i64 = 13;
const ENOSPC: i64 = 28;
const EFAULT: i64 = 14;
const EIO: i64 = 5;
const ENXIO: i64 = 6;
const EINVAL: i64 = 22;
const ENOENT: i64 = 2;
const ENOMEM: i64 = 12;
const ESPIPE: i64 = 29;
const ENOTTY: i64 = 25;
const EOPNOTSUPP: i64 = 95;
const EFBIG: i64 = 27;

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

/// Replaces the `_IOC` size field of an evdev request so tests can state the exact payload length.
fn evdev_ioctl(base: u64, length: usize) -> u64 {
    (base & !0x3fff_0000) | ((length as u64) << 16)
}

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

    fn guest_ioctl(&mut self, fd: u64, request: u64, argument: u64) -> u64 {
        self.syscall(NR_IOCTL, [fd, request, argument, 0, 0, 0])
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
fn evdev_request_encodings_match_aarch64_linux_abi() {
    assert_eq!(0x0001_0001, EV_VERSION, "evdev protocol version 1.0.1");
    assert_eq!(0x8004_4501, EVIOCGVERSION, "_IOR('E', 0x01, int)");
    assert_eq!(0x8008_4502, EVIOCGID, "_IOR('E', 0x02, struct input_id)");
    assert_eq!(0x8000_4506, EVIOCGNAME, "variable-length EVIOCGNAME base");
    assert_eq!(0x8000_4509, EVIOCGPROP, "variable-length EVIOCGPROP base");
    assert_eq!(0x8000_4520, EVIOCGBIT, "EVIOCGBIT(0, len) base");
    assert_eq!(EVIOCGVERSION, evdev_ioctl(EVIOCGVERSION, 4), "fixed size round-trips");
    assert_eq!(EVIOCGID, evdev_ioctl(EVIOCGID, 8));
    assert_eq!(0x8008_4506, evdev_ioctl(EVIOCGNAME, 8), "name length occupies bits 16..29");
    assert_eq!(0x8000_4521, EVIOCGBIT | u64::from(EV_KEY), "EV_KEY selects command 0x21");
}

#[test]
fn input_ioctl_reports_exact_evdev_identity_and_strings() {
    let mut fixture = Fixture::new();
    let input = fixture.guest_open(INPUT_PATH, AT_FDCWD, O_RDONLY);

    fixture.machine.mem.initialize(INFO_PAGE, &[0xAA; 160]).unwrap();
    assert_eq!(
        0,
        fixture.guest_ioctl(input, EVIOCGVERSION, INFO_PAGE),
        "EVIOCGVERSION returns zero"
    );
    let mut version = [0u8; 4];
    fixture.machine.mem.read(INFO_PAGE, &mut version).unwrap();
    assert_eq!([0x01, 0x00, 0x01, 0x00], version, "EV_VERSION 0x00010001 little-endian");
    assert_eq!(0xAA, fixture.machine.mem.read_u8(INFO_PAGE + 4).unwrap(), "only the int is written");

    fixture.machine.mem.initialize(INFO_PAGE, &[0xAA; 16]).unwrap();
    assert_eq!(0, fixture.guest_ioctl(input, EVIOCGID, INFO_PAGE), "EVIOCGID returns zero");
    let mut id = [0u8; INPUT_ID_SIZE];
    fixture.machine.mem.read(INFO_PAGE, &mut id).unwrap();
    let expected_id = [0x06, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01];
    assert_eq!(expected_id, id, "BUS_VIRTUAL, vendor 1, product 1, version 0x0100");
    assert_eq!(0xAA, fixture.machine.mem.read_u8(INFO_PAGE + INPUT_ID_SIZE as u64).unwrap());

    fixture.machine.mem.initialize(INFO_PAGE, &[0xAA; 32]).unwrap();
    let request = evdev_ioctl(EVIOCGNAME, 16);
    assert_eq!(12, fixture.guest_ioctl(input, request, INFO_PAGE), "name length includes the NUL");
    let mut name = [0u8; 32];
    fixture.machine.mem.read(INFO_PAGE, &mut name).unwrap();
    assert_eq!(&b"aemu-input0\0"[..], &name[..12]);
    assert_eq!(INPUT_DEVICE_NAME.as_bytes(), &name[..11], "the ABI name matches the constant");
    assert!(name[12..].iter().all(|byte| *byte == 0xAA), "bytes after the NUL stay untouched");

    fixture.machine.mem.initialize(INFO_PAGE, &[0xAA; 16]).unwrap();
    let request = evdev_ioctl(EVIOCGNAME, 8);
    assert_eq!(8, fixture.guest_ioctl(input, request, INFO_PAGE), "a short name buffer truncates");
    let mut prefix = [0u8; 16];
    fixture.machine.mem.read(INFO_PAGE, &mut prefix).unwrap();
    assert_eq!(&b"aemu-inp"[..], &prefix[..8], "the truncated name has no NUL");
    assert!(prefix[8..].iter().all(|byte| *byte == 0xAA));
    assert_eq!(
        0,
        fixture.guest_ioctl(input, evdev_ioctl(EVIOCGNAME, 0), 0xdead_0000),
        "zero length ignores the pointer"
    );

    fixture.machine.mem.initialize(INFO_PAGE, &[0xAA; 16]).unwrap();
    let request = evdev_ioctl(EVIOCGPROP, 16);
    assert_eq!(8, fixture.guest_ioctl(input, request, INFO_PAGE), "EVIOCGPROP caps at one word");
    let mut properties = [0u8; 16];
    fixture.machine.mem.read(INFO_PAGE, &mut properties).unwrap();
    assert_eq!(0x02, properties[0], "INPUT_PROP_DIRECT is bit 1");
    assert!(properties[1..8].iter().all(|byte| *byte == 0));
    assert!(
        properties[8..].iter().all(|byte| *byte == 0xAA),
        "oversized writes stop at the bitmap"
    );
    assert_eq!(
        0,
        fixture.guest_ioctl(input, evdev_ioctl(EVIOCGPROP, 0), 0xdead_0000),
        "zero length ignores the pointer"
    );
}

#[test]
fn input_ioctl_reports_exact_evdev_capability_bitmaps() {
    let mut fixture = Fixture::new();
    let input = fixture.guest_open(INPUT_PATH, AT_FDCWD, O_RDONLY);

    fixture.machine.mem.initialize(INFO_PAGE, &[0xAA; 16]).unwrap();
    let request = evdev_ioctl(EVIOCGBIT, 16);
    assert_eq!(8, fixture.guest_ioctl(input, request, INFO_PAGE), "EVIOCGBIT(0) returns one word");
    let mut event_types = [0u8; 16];
    fixture.machine.mem.read(INFO_PAGE, &mut event_types).unwrap();
    let expected_events: [u8; 8] = [0x0B, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(expected_events.as_slice(), &event_types[..8], "EV_SYN, EV_KEY, EV_ABS");
    assert!(event_types[8..].iter().all(|byte| *byte == 0xAA));

    fixture.machine.mem.initialize(INFO_PAGE, &[0xAA; 104]).unwrap();
    let request = evdev_ioctl(EVIOCGBIT | u64::from(EV_KEY), 96);
    assert_eq!(96, fixture.guest_ioctl(input, request, INFO_PAGE), "key bitmap is 768 bits");
    let mut keys = [0u8; 104];
    fixture.machine.mem.read(INFO_PAGE, &mut keys).unwrap();
    let mut expected_keys = [0u8; 96];
    expected_keys[3] = 0x10; // KEY_ENTER = 28
    expected_keys[12] = 0x40; // KEY_HOME = 102
    expected_keys[14] = 0x1C; // KEY_VOLUMEDOWN=114, KEY_VOLUMEUP=115, KEY_POWER=116
    expected_keys[19] = 0x40; // KEY_BACK = 158
    expected_keys[41] = 0x04; // BTN_TOUCH = 330
    assert_eq!(expected_keys.as_slice(), &keys[..96]);
    assert!(keys[96..].iter().all(|byte| *byte == 0xAA), "the request stops at 96 bytes");

    fixture.machine.mem.initialize(INFO_PAGE, &[0xAA; 8]).unwrap();
    let request = evdev_ioctl(EVIOCGBIT | u64::from(EV_KEY), 8);
    assert_eq!(8, fixture.guest_ioctl(input, request, INFO_PAGE), "a short key query truncates");
    let mut short_keys = [0u8; 8];
    fixture.machine.mem.read(INFO_PAGE, &mut short_keys).unwrap();
    let expected_prefix: [u8; 8] = [0, 0, 0, 0x10, 0, 0, 0, 0];
    assert_eq!(expected_prefix.as_slice(), &short_keys[..]);

    fixture.machine.mem.initialize(INFO_PAGE, &[0xAA; 8]).unwrap();
    let request = evdev_ioctl(EVIOCGBIT | u64::from(EV_ABS), 8);
    assert_eq!(
        8,
        fixture.guest_ioctl(input, request, INFO_PAGE),
        "EVIOCGBIT(EV_ABS) returns one word"
    );
    let mut axes = [0u8; 8];
    fixture.machine.mem.read(INFO_PAGE, &mut axes).unwrap();
    let expected_axes: [u8; 8] = [0x03, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(expected_axes.as_slice(), &axes[..], "ABS_X and ABS_Y are the only axes");

    let empty_cases: [(u16, u64); 6] = [(EV_REL, 8), (EV_MSC, 8), (EV_SW, 8), (EV_LED, 8), (EV_SND, 8), (EV_FF, 16)];
    for (event_type, expected_len) in empty_cases {
        fixture.machine.mem.initialize(INFO_PAGE, &[0xAA; 24]).unwrap();
        let request = evdev_ioctl(EVIOCGBIT | u64::from(event_type), 24);
        let returned = fixture.guest_ioctl(input, request, INFO_PAGE);
        assert_eq!(expected_len, returned, "empty capability keeps its kernel width");
        let mut bits = [0u8; 24];
        fixture.machine.mem.read(INFO_PAGE, &mut bits).unwrap();
        assert!(bits[..expected_len as usize].iter().all(|byte| *byte == 0));
        assert!(bits[expected_len as usize..].iter().all(|byte| *byte == 0xAA));
    }
}

#[test]
fn input_ioctl_rejects_bad_targets_and_foreign_requests() {
    let mut fixture = Fixture::new();
    let input = fixture.guest_open(INPUT_PATH, AT_FDCWD, O_RDONLY);
    let console = fixture.guest_open(CONSOLE_PATH, AT_FDCWD, O_RDONLY);
    let properties = fixture.guest_open(PROPERTIES_PATH, AT_FDCWD, O_RDONLY);
    let framebuffer = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD, O_RDONLY);

    assert_eq!(
        (-EFAULT) as u64,
        fixture.guest_ioctl(input, EVIOCGVERSION, 0xdead_0000),
        "version faults"
    );
    assert_eq!((-EFAULT) as u64, fixture.guest_ioctl(input, EVIOCGID, 0xdead_0000), "id faults");
    let name_request = evdev_ioctl(EVIOCGNAME, 16);
    assert_eq!(
        (-EFAULT) as u64,
        fixture.guest_ioctl(input, name_request, 0xdead_0000),
        "name faults"
    );
    let prop_request = evdev_ioctl(EVIOCGPROP, 8);
    assert_eq!(
        (-EFAULT) as u64,
        fixture.guest_ioctl(input, prop_request, 0xdead_0000),
        "props fault"
    );
    let key_request = evdev_ioctl(EVIOCGBIT | u64::from(EV_KEY), 96);
    assert_eq!((-EFAULT) as u64, fixture.guest_ioctl(input, key_request, 0xdead_0000), "bits fault");

    let zero_name = evdev_ioctl(EVIOCGNAME, 0);
    assert_eq!(0, fixture.guest_ioctl(input, zero_name, 0xdead_0000), "zero name ignores pointer");
    let zero_prop = evdev_ioctl(EVIOCGPROP, 0);
    assert_eq!(0, fixture.guest_ioctl(input, zero_prop, 0xdead_0000), "zero prop ignores pointer");
    let zero_key = evdev_ioctl(EVIOCGBIT | u64::from(EV_KEY), 0);
    assert_eq!(0, fixture.guest_ioctl(input, zero_key, 0xdead_0000), "zero bits ignore pointer");

    let bad_version_size = evdev_ioctl(EVIOCGVERSION, 8);
    assert_eq!(
        (-EINVAL) as u64,
        fixture.guest_ioctl(input, bad_version_size, INFO_PAGE),
        "version size 8"
    );
    let bad_id_size = evdev_ioctl(EVIOCGID, 4);
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(input, bad_id_size, INFO_PAGE), "id size 4");
    let write_name = evdev_ioctl(0x4000_4506, 16);
    assert_eq!(
        (-EINVAL) as u64,
        fixture.guest_ioctl(input, write_name, INFO_PAGE),
        "write-direction name"
    );
    let write_prop = evdev_ioctl(0x4000_4509, 8);
    assert_eq!(
        (-EINVAL) as u64,
        fixture.guest_ioctl(input, write_prop, INFO_PAGE),
        "write-direction prop"
    );
    let write_bits = evdev_ioctl(0x4000_4521, 8);
    assert_eq!(
        (-EINVAL) as u64,
        fixture.guest_ioctl(input, write_bits, INFO_PAGE),
        "write-direction bits"
    );
    let unknown_type = evdev_ioctl(EVIOCGBIT | 28, 8);
    assert_eq!(
        (-EINVAL) as u64,
        fixture.guest_ioctl(input, unknown_type, INFO_PAGE),
        "unknown event type 28"
    );
    let unsupported_type = evdev_ioctl(EVIOCGBIT | 0x14, 8);
    assert_eq!(
        (-EINVAL) as u64,
        fixture.guest_ioctl(input, unsupported_type, INFO_PAGE),
        "EV_REP is unsupported"
    );

    assert_eq!(
        (-EINVAL) as u64,
        fixture.guest_ioctl(input, FBIOGET_VSCREENINFO, INFO_PAGE),
        "foreign type"
    );
    assert_eq!(
        (-EINVAL) as u64,
        fixture.guest_ioctl(input, 0x4601, INFO_PAGE),
        "unknown fixed request"
    );
    let evdev_on_framebuffer = fixture.guest_ioctl(framebuffer, EVIOCGVERSION, INFO_PAGE);
    assert_eq!((-ENOTTY) as u64, evdev_on_framebuffer, "evdev ioctls stay off fb0");
    let evdev_on_console = fixture.guest_ioctl(console, EVIOCGVERSION, INFO_PAGE);
    assert_eq!((-ENOTTY) as u64, evdev_on_console, "console has no ioctl surface");
    let evdev_on_properties = fixture.guest_ioctl(properties, EVIOCGVERSION, INFO_PAGE);
    assert_eq!((-ENOTTY) as u64, evdev_on_properties, "properties have no ioctl surface");
    assert_eq!((-EBADF) as u64, fixture.guest_ioctl(999, EVIOCGVERSION, INFO_PAGE), "unknown fd");

    assert_eq!(0, fixture.guest_close(input));
    let closed_input = fixture.guest_ioctl(input, EVIOCGVERSION, INFO_PAGE);
    assert_eq!((-EBADF) as u64, closed_input, "a closed input descriptor reports EBADF");
}

#[test]
fn input_ioctl_queries_leave_event_queue_and_framebuffer_untouched() {
    let mut fixture = Fixture::new();
    let queued = InputEvent::new(7, 8, EV_KEY, 116, 1).unwrap();
    fixture.machine.devices.input.push_event(queued).unwrap();
    fixture.machine.devices.framebuffer.write(0, &[0xAB, 0xCD]).unwrap();
    let input = fixture.guest_open(INPUT_PATH, AT_FDCWD, O_RDONLY);
    let framebuffer = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD, O_RDONLY);

    assert_eq!(0, fixture.guest_ioctl(input, EVIOCGVERSION, INFO_PAGE));
    assert_eq!(0, fixture.guest_ioctl(input, EVIOCGID, INFO_PAGE));
    let name_request = evdev_ioctl(EVIOCGNAME, 16);
    assert_eq!(12, fixture.guest_ioctl(input, name_request, INFO_PAGE));
    let prop_request = evdev_ioctl(EVIOCGPROP, 8);
    assert_eq!(8, fixture.guest_ioctl(input, prop_request, INFO_PAGE));
    let type_request = evdev_ioctl(EVIOCGBIT, 8);
    assert_eq!(8, fixture.guest_ioctl(input, type_request, INFO_PAGE));
    let key_request = evdev_ioctl(EVIOCGBIT | u64::from(EV_KEY), 96);
    assert_eq!(96, fixture.guest_ioctl(input, key_request, INFO_PAGE));

    assert_eq!(Some(0), fixture.device_offset(input), "input cursor is unchanged");
    assert_eq!(Some(0), fixture.device_offset(framebuffer), "fb0 cursor is unchanged");
    let surface: &[u8] = &[0xAB, 0xCD];
    assert_eq!(surface, fixture.machine.devices.framebuffer.bytes(), "fb0 bytes are unchanged");

    let (returned, buffer) = fixture.guest_read(input, 24);
    assert_eq!(24, returned, "the queued event survives every query");
    assert_eq!(queued.to_bytes(), buffer.as_slice());
    assert!(fixture.machine.devices.console.output().is_empty());
    assert!(fixture.host.writes.is_empty());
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
        fixture.syscall(NR_IOCTL, [framebuffer, 0x4607, INFO_PAGE, 0, 0, 0]),
        "unimplemented framebuffer ioctls fail closed"
    );
    assert_eq!(
        (-ENOTTY) as u64,
        fixture.syscall(NR_IOCTL, [console, FBIOGET_VSCREENINFO, INFO_PAGE, 0, 0, 0]),
        "framebuffer ioctls do not leak onto the console"
    );
}

#[test]
fn framebuffer_put_vscreeninfo_accepts_only_the_current_geometry() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD, O_RDWR);
    let current = fixture.machine.devices.framebuffer.var_screeninfo_bytes();

    fixture.machine.mem.initialize(INFO_PAGE, &current).unwrap();
    assert_eq!(
        0,
        fixture.guest_ioctl(fd, FBIOPUT_VSCREENINFO, INFO_PAGE),
        "the exact current geometry is a no-op accept"
    );

    let mut changed = current;
    changed[24..28].copy_from_slice(&32u32.to_le_bytes());
    fixture.machine.mem.initialize(INFO_PAGE, &changed).unwrap();
    assert_eq!(
        (-EINVAL) as u64,
        fixture.guest_ioctl(fd, FBIOPUT_VSCREENINFO, INFO_PAGE),
        "a 32bpp request is a different mode"
    );

    let mut changed = current;
    changed[0..4].copy_from_slice(&2u32.to_le_bytes());
    fixture.machine.mem.initialize(INFO_PAGE, &changed).unwrap();
    assert_eq!(
        (-EINVAL) as u64,
        fixture.guest_ioctl(fd, FBIOPUT_VSCREENINFO, INFO_PAGE),
        "a different xres is a different mode"
    );

    let mut changed = current;
    changed[20..24].copy_from_slice(&1u32.to_le_bytes());
    fixture.machine.mem.initialize(INFO_PAGE, &changed).unwrap();
    assert_eq!(
        (-EINVAL) as u64,
        fixture.guest_ioctl(fd, FBIOPUT_VSCREENINFO, INFO_PAGE),
        "a nonzero yoffset is a different mode"
    );

    assert_eq!(
        current,
        fixture.machine.devices.framebuffer.var_screeninfo_bytes(),
        "a rejected var never mutates the device"
    );
    assert_eq!(1, fixture.machine.devices.framebuffer.width());
    assert_eq!(1, fixture.machine.devices.framebuffer.height());
}

#[test]
fn framebuffer_pan_display_is_always_einval_on_a_valid_pointer() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD, O_RDWR);
    let current = fixture.machine.devices.framebuffer.var_screeninfo_bytes();

    fixture.machine.mem.initialize(INFO_PAGE, &current).unwrap();
    assert_eq!(
        (-EINVAL) as u64,
        fixture.syscall(NR_IOCTL, [fd, FBIOPAN_DISPLAY, INFO_PAGE, 0, 0, 0]),
        "a surface without a pan op rejects every pan request, zero offsets included"
    );

    let mut moved = current;
    moved[20..24].copy_from_slice(&1u32.to_le_bytes());
    fixture.machine.mem.initialize(INFO_PAGE, &moved).unwrap();
    assert_eq!(
        (-EINVAL) as u64,
        fixture.syscall(NR_IOCTL, [fd, FBIOPAN_DISPLAY, INFO_PAGE, 0, 0, 0]),
        "a nonzero yoffset pan is rejected too"
    );

    assert_eq!(current, fixture.machine.devices.framebuffer.var_screeninfo_bytes());
    assert!(fixture.host.writes.is_empty());
}

#[test]
fn framebuffer_mutating_ioctl_rejects_bad_targets_and_foreign_requests() {
    let mut fixture = Fixture::new();
    let framebuffer = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD, O_RDWR);
    let console = fixture.guest_open(CONSOLE_PATH, AT_FDCWD, O_RDONLY);
    let input = fixture.guest_open(INPUT_PATH, AT_FDCWD, O_RDONLY);
    let current = fixture.machine.devices.framebuffer.var_screeninfo_bytes();
    fixture.machine.mem.initialize(INFO_PAGE, &current).unwrap();

    assert_eq!(
        (-EFAULT) as u64,
        fixture.syscall(NR_IOCTL, [framebuffer, FBIOPUT_VSCREENINFO, 0xdead_0000, 0, 0, 0]),
        "PUT faults before validation on an unmapped buffer"
    );
    assert_eq!(
        (-EFAULT) as u64,
        fixture.syscall(NR_IOCTL, [framebuffer, FBIOPAN_DISPLAY, 0xdead_0000, 0, 0, 0]),
        "PAN faults before validation on an unmapped buffer"
    );
    assert_eq!(
        (-ENOTTY) as u64,
        fixture.syscall(NR_IOCTL, [console, FBIOPUT_VSCREENINFO, INFO_PAGE, 0, 0, 0]),
        "mutating framebuffer ioctls do not leak onto the console"
    );
    assert_eq!(
        (-EINVAL) as u64,
        fixture.syscall(NR_IOCTL, [input, FBIOPAN_DISPLAY, INFO_PAGE, 0, 0, 0]),
        "a framebuffer request on the input node is a foreign request"
    );
    assert_eq!(
        (-EFAULT) as u64,
        fixture.syscall(NR_IOCTL, [framebuffer, FBIOPAN_DISPLAY, 0x6FF0, 0, 0, 0]),
        "a var buffer that crosses the end of the mapping faults page-wise"
    );
    assert_eq!(
        (-ENOTTY) as u64,
        fixture.syscall(NR_IOCTL, [framebuffer, 0x4607, INFO_PAGE, 0, 0, 0]),
        "an undefined framebuffer ioctl still fails closed"
    );
    assert_eq!(
        (-ENOTTY) as u64,
        fixture.syscall(NR_IOCTL, [framebuffer, 0xC0A0_4601, INFO_PAGE, 0, 0, 0]),
        "a size/direction-annotated encoding is not the legacy cmd and fails closed"
    );
    assert_eq!(
        (-EBADF) as u64,
        fixture.syscall(NR_IOCTL, [999, FBIOPUT_VSCREENINFO, INFO_PAGE, 0, 0, 0]),
        "an unknown descriptor cannot use the mutating surface"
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
    assert_ne!(0, shared, "a MAP_SHARED framebuffer mapping is now a live window");
    let mut shared_bytes = [0u8; 2];
    fixture.machine.mem.read(shared, &mut shared_bytes).unwrap();
    assert_eq!([0xAB, 0xCD], shared_bytes, "the shared window starts as the current device bytes");
    assert!(
        fixture.machine.mem.write_u8(shared, 0x11).is_ok(),
        "MAP_SHARED framebuffer windows are writable"
    );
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
fn framebuffer_shared_mmap_writes_reach_the_device_live() {
    let mut fixture = Fixture::new();
    let writer = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD, O_RDWR);
    assert_eq!(2, fixture.guest_write(writer, &[0x11, 0x22]));

    let returned = fixture.syscall(NR_MMAP, [0, 2, (READ | WRITE) as u64, MAP_SHARED, writer, 0]);
    let base = i64::try_from(returned).unwrap();
    assert!(base > 0, "MAP_SHARED framebuffer mapping failed: {returned:#x}");
    let base = base as u64;
    let mut mapped = [0u8; 2];
    fixture.machine.mem.read(base, &mut mapped).unwrap();
    assert_eq!([0x11, 0x22], mapped, "the shared window starts as the current device bytes");

    // Guest stores through the mapping reach the device before the next framebuffer read.
    fixture.machine.mem.write(base, &[0x33, 0x44]).unwrap();
    let reader = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD, O_RDONLY);
    let (returned, device_bytes) = fixture.guest_read(reader, 2);
    assert_eq!(2, returned);
    assert_eq!(&[0x33, 0x44][..], device_bytes.as_slice());
    assert_eq!(&[0x33, 0x44][..], fixture.machine.devices.framebuffer.bytes());

    // A device write is copied back into the shared window, so a later guest load sees it.
    let device_writer = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD, O_WRONLY);
    assert_eq!(2, fixture.guest_write(device_writer, &[0xAB, 0xCD]));
    let mut mirrored = [0u8; 2];
    fixture.machine.mem.read(base, &mut mirrored).unwrap();
    assert_eq!([0xAB, 0xCD], mirrored);
}

#[test]
fn framebuffer_shared_mmap_rejects_bad_requests_and_bounded_exclusivity() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD, O_RDWR);

    assert_eq!(
        (-EINVAL) as u64,
        fixture.syscall(NR_MMAP, [0, 2, (READ | WRITE) as u64, MAP_SHARED, fd, 4096]),
        "a nonzero framebuffer offset is not claimed"
    );
    assert_eq!(
        (-EINVAL) as u64,
        fixture.syscall(NR_MMAP, [0, 3, (READ | WRITE) as u64, MAP_SHARED, fd, 0]),
        "a length past the 2-byte device is not claimed"
    );
    assert_eq!(
        (-EACCES) as u64,
        fixture.syscall(NR_MMAP, [0, 2, EXEC as u64, MAP_SHARED, fd, 0]),
        "an unreadable shared window is rejected"
    );

    let returned = fixture.syscall(NR_MMAP, [0, 2, (READ | WRITE) as u64, MAP_SHARED, fd, 0]);
    let base = i64::try_from(returned).unwrap();
    assert!(base > 0, "MAP_SHARED framebuffer mapping failed: {returned:#x}");
    let base = base as u64;
    assert_eq!(
        (-ENOMEM) as u64,
        fixture.syscall(NR_MMAP, [0, 2, (READ | WRITE) as u64, MAP_SHARED, fd, 0]),
        "the bounded surface allows only one live shared window"
    );

    assert_eq!(0, fixture.syscall(NR_MUNMAP, [base, 2, 0, 0, 0, 0]));
    let remapped = fixture.syscall(NR_MMAP, [0, 2, READ as u64, MAP_SHARED, fd, 0]);
    let remapped_base = i64::try_from(remapped).unwrap();
    assert!(remapped_base > 0, "releasing the exact share allows a new mapping: {remapped:#x}");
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

#[test]
fn ashmem_ioctl_encodings_match_the_aarch64_linux_abi() {
    assert_eq!(0x4100_7701, ASHMEM_SET_NAME);
    assert_eq!(0x8100_7702, ASHMEM_GET_NAME);
    assert_eq!(0x4008_7703, ASHMEM_SET_SIZE);
    assert_eq!(0x0000_7704, ASHMEM_GET_SIZE);
    assert_eq!(0x4008_7705, ASHMEM_SET_PROT_MASK);
    assert_eq!(0x0000_7706, ASHMEM_GET_PROT_MASK);
    assert_eq!(0x4008_7707, ASHMEM_PIN);
    assert_eq!(0x4008_7708, ASHMEM_UNPIN);
    assert_eq!(0x0000_7709, ASHMEM_GET_PIN_STATUS);
    assert_eq!(256, ASHMEM_NAME_LEN);
}

#[test]
fn ashmem_name_size_and_protection_metadata_round_trip() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(ASHMEM_PATH, AT_FDCWD, O_RDWR);
    assert_eq!(Some(DeviceKind::Ashmem), fixture.device_kind(fd));
    assert_eq!((CHAR_DEVICE_MODE, 0), fixture.guest_fstat(fd));

    assert_eq!(0, fixture.guest_ioctl(fd, ASHMEM_GET_NAME, INFO_PAGE));
    let mut default_name = [0u8; 11];
    fixture.machine.mem.read(INFO_PAGE, &mut default_name).unwrap();
    assert_eq!(&b"dev/ashmem\0"[..], &default_name[..]);

    fixture.machine.mem.initialize(PATH_PAGE, b"surface\0").unwrap();
    assert_eq!(0, fixture.guest_ioctl(fd, ASHMEM_SET_NAME, PATH_PAGE));
    assert_eq!(0, fixture.guest_ioctl(fd, ASHMEM_GET_NAME, INFO_PAGE));
    let mut name = [0u8; 8];
    fixture.machine.mem.read(INFO_PAGE, &mut name).unwrap();
    assert_eq!(&b"surface\0"[..], &name[..]);

    assert_eq!(0, fixture.guest_ioctl(fd, ASHMEM_SET_SIZE, 4096));
    assert_eq!(4096, fixture.guest_ioctl(fd, ASHMEM_GET_SIZE, 0));
    assert_eq!(0, fixture.guest_ioctl(fd, ASHMEM_SET_PROT_MASK, 0x3));
    assert_eq!(3, fixture.guest_ioctl(fd, ASHMEM_GET_PROT_MASK, 0));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, ASHMEM_SET_SIZE, 16 * 1024 * 1024 + 1));
    assert_eq!(
        4096,
        fixture.guest_ioctl(fd, ASHMEM_GET_SIZE, 0),
        "a rejected size leaves the old value"
    );
}

#[test]
fn ashmem_rejects_bad_pointers_and_defers_pin_and_data_paths() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(ASHMEM_PATH, AT_FDCWD, O_RDWR);

    assert_eq!((-EFAULT) as u64, fixture.guest_ioctl(fd, ASHMEM_SET_NAME, 0xdead_0000));
    assert_eq!((-EFAULT) as u64, fixture.guest_ioctl(fd, ASHMEM_GET_NAME, 0xdead_0000));

    let long_name = vec![b'x'; ASHMEM_NAME_LEN];
    fixture.machine.mem.initialize(DATA_PAGE, &long_name).unwrap();
    assert_eq!(0, fixture.guest_ioctl(fd, ASHMEM_SET_NAME, DATA_PAGE));
    assert_eq!(0, fixture.guest_ioctl(fd, ASHMEM_GET_NAME, INFO_PAGE));
    let mut truncated = vec![0u8; ASHMEM_NAME_LEN];
    fixture.machine.mem.read(INFO_PAGE, &mut truncated).unwrap();
    assert_eq!(&long_name[..ASHMEM_NAME_LEN - 1], &truncated[..ASHMEM_NAME_LEN - 1]);
    assert_eq!(
        0,
        truncated[ASHMEM_NAME_LEN - 1],
        "an unterminated 256-byte name is truncated with a final NUL"
    );

    assert_eq!((-ENOTTY) as u64, fixture.guest_ioctl(fd, ASHMEM_PIN, INFO_PAGE));
    assert_eq!((-ENOTTY) as u64, fixture.guest_ioctl(fd, ASHMEM_UNPIN, INFO_PAGE));
    assert_eq!((-ENOTTY) as u64, fixture.guest_ioctl(fd, ASHMEM_GET_PIN_STATUS, INFO_PAGE));
    assert_eq!((-ENOSPC) as u64, fixture.guest_write(fd, &[0xAA]));
    let (read_result, _) = fixture.guest_read(fd, 1);
    assert_eq!(0, read_result, "a zero-size ashmem region reads as end of file");
    assert_eq!(
        (-EINVAL) as u64,
        fixture.guest_lseek(fd, 0, 0),
        "an unsized ashmem region cannot seek"
    );
    assert_eq!(
        (-EINVAL) as u64,
        fixture.syscall(NR_MMAP, [0, 4096, READ as u64, MAP_PRIVATE, fd, 0]),
        "bounded ashmem does not emulate MAP_PRIVATE anonymous windows"
    );
}

#[test]
fn ashmem_shared_mmap_writes_reach_region_and_read_syscall() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(ASHMEM_PATH, AT_FDCWD, O_RDWR);
    assert_eq!(0, fixture.guest_ioctl(fd, ASHMEM_SET_SIZE, 4096));
    assert_eq!(4096, fixture.guest_ioctl(fd, ASHMEM_GET_SIZE, 0));

    let returned = fixture.syscall(NR_MMAP, [0, 4096, (READ | WRITE) as u64, MAP_SHARED, fd, 0]);
    let base = i64::try_from(returned).unwrap();
    assert!(base > 0, "MAP_SHARED ashmem mapping failed: {returned:#x}");
    let base = base as u64;
    let mut mapped = vec![0u8; 4096];
    fixture.machine.mem.read(base, &mut mapped).unwrap();
    assert!(mapped.iter().all(|byte| *byte == 0), "a new ashmem window is zeroed");

    let mut pattern = [0u8; 4096];
    for (index, byte) in pattern.iter_mut().enumerate() {
        *byte = (index % 251) as u8;
    }
    fixture.machine.mem.write(base, &pattern).unwrap();
    assert_eq!(
        (-EINVAL) as u64,
        fixture.guest_ioctl(fd, ASHMEM_SET_SIZE, 8192),
        "a mapped ashmem region rejects a size change"
    );
    assert_eq!(4096, fixture.guest_ioctl(fd, ASHMEM_GET_SIZE, 0));
    let (returned, device_bytes) = fixture.guest_read(fd, 4096);
    assert_eq!(4096, returned, "the ashmem read path returns the full sized region");
    assert_eq!(pattern.as_slice(), device_bytes.as_slice(), "guest mapping stores reach the region");

    let (end, drained) = fixture.guest_read(fd, 8);
    assert_eq!(0, end, "a completed region read reports end of file");
    assert!(drained.is_empty());
    assert_eq!(8, fixture.guest_lseek(fd, 8, 0), "ashmem lseek is bounded by the region size");
    let (after, bytes) = fixture.guest_read(fd, 4);
    assert_eq!(4, after);
    assert_eq!(&pattern[8..12], bytes.as_slice());
    assert_eq!(0, fixture.syscall(NR_MUNMAP, [base, 4096, 0, 0, 0, 0]));
    assert_eq!(
        0,
        fixture.guest_ioctl(fd, ASHMEM_SET_SIZE, 8192),
        "an unmapped region accepts a new size"
    );
    assert_eq!(8192, fixture.guest_ioctl(fd, ASHMEM_GET_SIZE, 0));
}

#[test]
fn ashmem_shared_mmap_rejects_bad_requests_and_bounded_exclusivity() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(ASHMEM_PATH, AT_FDCWD, O_RDWR);
    assert_eq!(
        (-EINVAL) as u64,
        fixture.syscall(NR_MMAP, [0, 4096, (READ | WRITE) as u64, MAP_SHARED, fd, 0]),
        "mapping before ASHMEM_SET_SIZE is rejected"
    );
    assert_eq!(0, fixture.guest_ioctl(fd, ASHMEM_SET_SIZE, 4096));

    assert_eq!(
        (-EINVAL) as u64,
        fixture.syscall(NR_MMAP, [0, 4097, (READ | WRITE) as u64, MAP_SHARED, fd, 0]),
        "a length past the region is rejected"
    );
    assert_eq!(
        (-EINVAL) as u64,
        fixture.syscall(NR_MMAP, [0, 4096, (READ | WRITE) as u64, MAP_SHARED, fd, 4096]),
        "a nonzero ashmem offset is not claimed"
    );
    assert_eq!(
        (-EACCES) as u64,
        fixture.syscall(NR_MMAP, [0, 4096, WRITE as u64, MAP_SHARED, fd, 0]),
        "an unreadable shared window is rejected"
    );

    let returned = fixture.syscall(NR_MMAP, [0, 4096, (READ | WRITE) as u64, MAP_SHARED, fd, 0]);
    let base = i64::try_from(returned).unwrap();
    assert!(base > 0, "MAP_SHARED ashmem mapping failed: {returned:#x}");
    let base = base as u64;
    assert_eq!(
        (-ENOMEM) as u64,
        fixture.syscall(NR_MMAP, [0, 4096, (READ | WRITE) as u64, MAP_SHARED, fd, 0]),
        "the bounded surface allows only one live ashmem share"
    );

    assert_eq!(0, fixture.guest_ioctl(fd, ASHMEM_SET_PROT_MASK, 3));
    assert_eq!(
        (-EINVAL) as u64,
        fixture.guest_ioctl(fd, ASHMEM_SET_PROT_MASK, 7),
        "the ashmem protection mask may only remove bits"
    );
    assert_eq!(0, fixture.syscall(NR_MUNMAP, [base, 4096, 0, 0, 0, 0]));
    let remapped = fixture.syscall(NR_MMAP, [0, 4096, READ as u64, MAP_SHARED, fd, 0]);
    let remapped_base = i64::try_from(remapped).unwrap();
    assert!(remapped_base > 0, "releasing the exact share allows a new mapping: {remapped:#x}");
}

#[test]
fn ashmem_descriptors_have_independent_regions_and_live_windows() {
    let mut fixture = Fixture::new();
    let first = fixture.guest_open(ASHMEM_PATH, AT_FDCWD, O_RDWR);
    let second = fixture.guest_open(ASHMEM_PATH, AT_FDCWD, O_RDWR);
    assert_ne!(first, second, "each open creates a new independent ashmem region");
    assert_eq!(Some(0), fixture.host.device_entry(first).unwrap().region());
    assert_eq!(Some(1), fixture.host.device_entry(second).unwrap().region());

    fixture.machine.mem.initialize(PATH_PAGE, b"first\0").unwrap();
    assert_eq!(0, fixture.guest_ioctl(first, ASHMEM_SET_NAME, PATH_PAGE));
    fixture.machine.mem.initialize(PATH_PAGE + 16, b"second\0").unwrap();
    assert_eq!(0, fixture.guest_ioctl(second, ASHMEM_SET_NAME, PATH_PAGE + 16));
    assert_eq!(0, fixture.guest_ioctl(first, ASHMEM_SET_SIZE, 4096));
    assert_eq!(0, fixture.guest_ioctl(second, ASHMEM_SET_SIZE, 4096));

    let first_base = i64::try_from(fixture.syscall(NR_MMAP, [0, 4096, (READ | WRITE) as u64, MAP_SHARED, first, 0])).unwrap();
    assert!(first_base > 0, "the first ashmem mapping failed");
    let first_base = first_base as u64;
    let second_base = i64::try_from(fixture.syscall(NR_MMAP, [0, 4096, (READ | WRITE) as u64, MAP_SHARED, second, 0])).unwrap();
    assert!(second_base > 0, "the second ashmem mapping failed");
    let second_base = second_base as u64;
    assert_ne!(first_base, second_base, "independent live windows have different guest ranges");

    let mut first_pattern = [0u8; 4096];
    let mut second_pattern = [0u8; 4096];
    for index in 0..4096 {
        first_pattern[index] = (index % 251) as u8;
        second_pattern[index] = (index % 253) as u8;
    }
    fixture.machine.mem.write(first_base, &first_pattern).unwrap();
    fixture.machine.mem.write(second_base, &second_pattern).unwrap();

    let (first_count, first_bytes) = fixture.guest_read(first, 4096);
    assert_eq!(4096, first_count);
    assert_eq!(first_pattern.as_slice(), first_bytes.as_slice());
    let (second_count, second_bytes) = fixture.guest_read(second, 4096);
    assert_eq!(4096, second_count);
    assert_eq!(second_pattern.as_slice(), second_bytes.as_slice());
    assert_eq!(first_pattern.as_slice(), fixture.machine.devices.ashmem_region(0).data());
    assert_eq!(second_pattern.as_slice(), fixture.machine.devices.ashmem_region(1).data());
}

#[test]
fn ashmem_size_changes_are_rejected_only_for_the_mapped_region() {
    let mut fixture = Fixture::new();
    let first = fixture.guest_open(ASHMEM_PATH, AT_FDCWD, O_RDWR);
    let second = fixture.guest_open(ASHMEM_PATH, AT_FDCWD, O_RDWR);
    assert_eq!(0, fixture.guest_ioctl(first, ASHMEM_SET_SIZE, 4096));
    assert_eq!(0, fixture.guest_ioctl(second, ASHMEM_SET_SIZE, 4096));

    let returned = fixture.syscall(NR_MMAP, [0, 4096, (READ | WRITE) as u64, MAP_SHARED, first, 0]);
    let base = i64::try_from(returned).unwrap();
    assert!(base > 0, "the first ashmem mapping failed: {returned:#x}");
    assert_eq!(
        (-EINVAL) as u64,
        fixture.guest_ioctl(first, ASHMEM_SET_SIZE, 8192),
        "the mapped first region rejects a size change"
    );
    assert_eq!(
        0,
        fixture.guest_ioctl(second, ASHMEM_SET_SIZE, 8192),
        "the unmapped second region accepts a new size"
    );
    assert_eq!(8192, fixture.guest_ioctl(second, ASHMEM_GET_SIZE, 0));

    assert_eq!(0, fixture.syscall(NR_MUNMAP, [base as u64, 4096, 0, 0, 0, 0]));
    assert_eq!(
        0,
        fixture.guest_ioctl(first, ASHMEM_SET_SIZE, 8192),
        "the unmapped first region now accepts a size"
    );
}

/// One guest binder call argument: the 48-byte ioctl payload written field by field.
struct BinderCall {
    pid: u32,
    handle: u32,
    code: u32,
    id: u64,
    payload_ptr: u64,
    payload_len: u64,
}

impl BinderCall {
    fn new(pid: u32, handle: u32, code: u32, id: u64, payload_ptr: u64, payload_len: u64) -> Self {
        Self {
            pid,
            handle,
            code,
            id,
            payload_ptr,
            payload_len,
        }
    }

    /// A registration or lookup request: only the pid and the name pointer carry meaning.
    fn name(pid: u32, pointer: u64, length: u64) -> Self {
        Self::new(pid, 0, 0, 0, pointer, length)
    }

    /// A death link: only the pid and the service handle carry meaning.
    fn link(pid: u32, handle: u32) -> Self {
        Self::new(pid, handle, 0, 0, 0, 0)
    }

    fn transact(pid: u32, handle: u32, code: u32, pointer: u64, length: u64) -> Self {
        Self::new(pid, handle, code, 0, pointer, length)
    }

    fn reply(pid: u32, id: u64, pointer: u64, length: u64) -> Self {
        Self::new(pid, 0, 0, id, pointer, length)
    }

    /// A process close: only the pid carries meaning.
    fn close(pid: u32) -> Self {
        Self::new(pid, 0, 0, 0, 0, 0)
    }
}

fn write_binder_call(fixture: &mut Fixture, address: u64, call: BinderCall) {
    fixture.machine.mem.write_u32(address, call.pid).unwrap();
    fixture.machine.mem.write_u32(address + 4, call.handle).unwrap();
    fixture.machine.mem.write_u32(address + 8, call.code).unwrap();
    fixture.machine.mem.write_u32(address + 12, 0).unwrap();
    fixture.machine.mem.write_u64(address + 16, call.id).unwrap();
    fixture.machine.mem.write_u64(address + 24, call.payload_ptr).unwrap();
    fixture.machine.mem.write_u64(address + 32, call.payload_len).unwrap();
    fixture.machine.mem.write_u64(address + 40, 0).unwrap();
}

fn write_binder_drain(fixture: &mut Fixture, address: u64, pid: u32, max: u32, out: u64) {
    fixture.machine.mem.write_u32(address, pid).unwrap();
    fixture.machine.mem.write_u32(address + 4, max).unwrap();
    fixture.machine.mem.write_u64(address + 8, out).unwrap();
}

/// The numbers are this adapter's own `_IOC`-derived scheme, not the kernel binder ABI; the test pins their internal
/// consistency and the LP64 macro layout that produced them.
#[test]
fn binder_ioctl_encodings_are_internally_consistent() {
    assert_eq!(0xC030_4201, BINDER_REGISTER);
    assert_eq!(0xC030_4202, BINDER_LOOKUP);
    assert_eq!(0xC030_4203, BINDER_TRANSACT);
    assert_eq!(0xC030_4204, BINDER_LINK_TO_DEATH);
    assert_eq!(0xC030_4205, BINDER_REPLY);
    assert_eq!(0xC030_4206, BINDER_CLOSE);
    assert_eq!(0xC010_4207, BINDER_DRAIN_INCOMING);
    assert_eq!(0xC010_4208, BINDER_DRAIN_REPLIES);
    assert_eq!(0xC010_4209, BINDER_DRAIN_DEATHS);
}

#[test]
fn binder_register_lookup_transact_reply_and_death_roundtrip() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(BINDER_PATH, AT_FDCWD, O_RDWR);
    assert_eq!(Some(DeviceKind::Binder), fixture.device_kind(fd));

    fixture.machine.mem.initialize(PATH_PAGE, b"svc").unwrap();
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::name(10, PATH_PAGE, 3));
    assert_eq!(1, fixture.guest_ioctl(fd, BINDER_REGISTER, INFO_PAGE));
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::name(20, PATH_PAGE, 3));
    assert_eq!(1, fixture.guest_ioctl(fd, BINDER_LOOKUP, INFO_PAGE));
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::link(20, 1));
    assert_eq!(0, fixture.guest_ioctl(fd, BINDER_LINK_TO_DEATH, INFO_PAGE));

    fixture.machine.mem.initialize(DATA_PAGE, b"ping").unwrap();
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::transact(20, 1, 7, DATA_PAGE, 4));
    assert_eq!(1, fixture.guest_ioctl(fd, BINDER_TRANSACT, INFO_PAGE));

    write_binder_drain(&mut fixture, STAT_PAGE, 10, 1, STAT_PAGE + 64);
    assert_eq!(1, fixture.guest_ioctl(fd, BINDER_DRAIN_INCOMING, STAT_PAGE));
    assert_eq!(1, fixture.machine.mem.read_u64(STAT_PAGE + 64).unwrap());
    assert_eq!(20, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 8).unwrap());
    assert_eq!(10, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 12).unwrap());
    assert_eq!(1, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 16).unwrap());
    assert_eq!(7, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 20).unwrap());
    assert_eq!(4, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 24).unwrap());
    let mut ping = [0u8; 4];
    fixture.machine.mem.read(STAT_PAGE + 64 + 28, &mut ping).unwrap();
    assert_eq!(&b"ping"[..], &ping[..]);

    fixture.machine.mem.initialize(DATA_PAGE, b"pong").unwrap();
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::reply(10, 1, DATA_PAGE, 4));
    assert_eq!(0, fixture.guest_ioctl(fd, BINDER_REPLY, INFO_PAGE));
    write_binder_drain(&mut fixture, STAT_PAGE, 20, 1, STAT_PAGE + 64);
    assert_eq!(1, fixture.guest_ioctl(fd, BINDER_DRAIN_REPLIES, STAT_PAGE));
    assert_eq!(1, fixture.machine.mem.read_u64(STAT_PAGE + 64).unwrap());
    assert_eq!(10, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 8).unwrap());
    assert_eq!(20, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 12).unwrap());
    assert_eq!(7, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 16).unwrap());
    assert_eq!(4, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 20).unwrap());
    let mut pong = [0u8; 4];
    fixture.machine.mem.read(STAT_PAGE + 64 + 24, &mut pong).unwrap();
    assert_eq!(&b"pong"[..], &pong[..]);

    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::close(10));
    assert_eq!(0, fixture.guest_ioctl(fd, BINDER_CLOSE, INFO_PAGE));
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::name(20, PATH_PAGE, 3));
    assert_eq!((-ENOENT) as u64, fixture.guest_ioctl(fd, BINDER_LOOKUP, INFO_PAGE));
    write_binder_drain(&mut fixture, STAT_PAGE, 20, 1, STAT_PAGE + 64);
    assert_eq!(1, fixture.guest_ioctl(fd, BINDER_DRAIN_DEATHS, STAT_PAGE));
    assert_eq!(20, fixture.machine.mem.read_u32(STAT_PAGE + 64).unwrap());
    assert_eq!(1, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 4).unwrap());
    assert_eq!(3, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 8).unwrap());
    let mut name = [0u8; 3];
    fixture.machine.mem.read(STAT_PAGE + 64 + 12, &mut name).unwrap();
    assert_eq!(&b"svc"[..], &name[..]);
    assert_eq!(0, fixture.guest_ioctl(fd, BINDER_DRAIN_DEATHS, STAT_PAGE));
}

#[test]
fn binder_rejects_unknown_and_invalid_requests() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(BINDER_PATH, AT_FDCWD, O_RDWR);
    assert_eq!((-ENOTTY) as u64, fixture.guest_ioctl(fd, 0, INFO_PAGE));
    assert_eq!((-ENOTTY) as u64, fixture.guest_ioctl(fd, 0xC030_420A, INFO_PAGE));
    fixture.machine.mem.initialize(PATH_PAGE, b"missing").unwrap();
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::name(20, PATH_PAGE, 7));
    assert_eq!((-ENOENT) as u64, fixture.guest_ioctl(fd, BINDER_LOOKUP, INFO_PAGE));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, BINDER_TRANSACT, INFO_PAGE));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, BINDER_LINK_TO_DEATH, INFO_PAGE));
    assert_eq!((-EFAULT) as u64, fixture.guest_ioctl(fd, BINDER_TRANSACT, 0xdead_0000));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, BINDER_REPLY, INFO_PAGE));

    fixture.machine.mem.initialize(PATH_PAGE, b"svc").unwrap();
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::name(10, PATH_PAGE, 3));
    assert_eq!(1, fixture.guest_ioctl(fd, BINDER_REGISTER, INFO_PAGE));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, BINDER_REGISTER, INFO_PAGE));

    fixture.machine.mem.initialize(DATA_PAGE, b"ping").unwrap();
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::transact(20, 1, 7, DATA_PAGE, 4));
    assert_eq!(1, fixture.guest_ioctl(fd, BINDER_TRANSACT, INFO_PAGE));
    // A client has no incoming queue: a bad output pointer is never touched and nothing is consumed.
    write_binder_drain(&mut fixture, STAT_PAGE, 20, 1, 0xdead_0000);
    assert_eq!(0, fixture.guest_ioctl(fd, BINDER_DRAIN_INCOMING, STAT_PAGE));
    // A zero cap never consumes; a bad output pointer under a live cap faults without consuming.
    write_binder_drain(&mut fixture, STAT_PAGE, 10, 0, STAT_PAGE + 64);
    assert_eq!(0, fixture.guest_ioctl(fd, BINDER_DRAIN_INCOMING, STAT_PAGE));
    write_binder_drain(&mut fixture, STAT_PAGE, 10, 1, 0xdead_0000);
    assert_eq!((-EFAULT) as u64, fixture.guest_ioctl(fd, BINDER_DRAIN_INCOMING, STAT_PAGE));
    // The record stayed queued and the next valid drain delivers it exactly once.
    write_binder_drain(&mut fixture, STAT_PAGE, 10, 1, STAT_PAGE + 64);
    assert_eq!(1, fixture.guest_ioctl(fd, BINDER_DRAIN_INCOMING, STAT_PAGE));
    assert_eq!(1, fixture.machine.mem.read_u64(STAT_PAGE + 64).unwrap());
    assert_eq!(0, fixture.guest_ioctl(fd, BINDER_DRAIN_INCOMING, STAT_PAGE));

    let over_limit = aemu_cli::binder::MAX_BINDER_PAYLOAD_BYTES as u64 + 1;
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::transact(20, 1, 7, DATA_PAGE, over_limit));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, BINDER_TRANSACT, INFO_PAGE));
}

#[test]
fn binder_ioctl_reads_the_whole_declared_argument_struct() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(BINDER_PATH, AT_FDCWD, O_RDWR);
    fixture.machine.mem.initialize(PATH_PAGE, b"svc").unwrap();
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::name(10, PATH_PAGE, 3));
    assert_eq!(1, fixture.guest_ioctl(fd, BINDER_REGISTER, INFO_PAGE));
    fixture.machine.mem.initialize(DATA_PAGE, b"ping").unwrap();
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::transact(20, 1, 7, DATA_PAGE, 4));
    assert_eq!(1, fixture.guest_ioctl(fd, BINDER_TRANSACT, INFO_PAGE));

    // 40 of the 48 call bytes fit in the last mapped page; the reserved tail faults the whole call, so the name
    // request is never attempted.
    fixture.machine.mem.initialize(PATH_PAGE, b"other").unwrap();
    let truncated_call = INFO_PAGE + 0x1000 - 40;
    fixture.machine.mem.write_u32(truncated_call, 30).unwrap();
    fixture.machine.mem.write_u32(truncated_call + 4, 0).unwrap();
    fixture.machine.mem.write_u32(truncated_call + 8, 0).unwrap();
    fixture.machine.mem.write_u32(truncated_call + 12, 0).unwrap();
    fixture.machine.mem.write_u64(truncated_call + 16, 0).unwrap();
    fixture.machine.mem.write_u64(truncated_call + 24, PATH_PAGE).unwrap();
    fixture.machine.mem.write_u64(truncated_call + 32, 5).unwrap();
    let result = fixture.guest_ioctl(fd, BINDER_REGISTER, truncated_call);
    assert_eq!((-EFAULT) as u64, result);
    let lookup = fixture.machine.devices.binder.lookup(30, "other").unwrap();
    assert_eq!(None, lookup);

    // All 48 bytes ending exactly at the page boundary decode and register the next service.
    let full_call = INFO_PAGE + 0x1000 - 48;
    write_binder_call(&mut fixture, full_call, BinderCall::name(30, PATH_PAGE, 5));
    assert_eq!(2, fixture.guest_ioctl(fd, BINDER_REGISTER, full_call));
    let lookup = fixture.machine.devices.binder.lookup(30, "other").unwrap();
    assert_eq!(Some(2), lookup);

    // A zero-cap drain still reads the output pointer field, which here lies past the mapped page.
    let truncated_drain = INFO_PAGE + 0x1000 - 8;
    fixture.machine.mem.write_u32(truncated_drain, 10).unwrap();
    fixture.machine.mem.write_u32(truncated_drain + 4, 0).unwrap();
    let result = fixture.guest_ioctl(fd, BINDER_DRAIN_INCOMING, truncated_drain);
    assert_eq!((-EFAULT) as u64, result);

    // The full 16-byte drain struct fits at the page boundary and leaves the queued record intact after the fault.
    let full_drain = INFO_PAGE + 0x1000 - 16;
    write_binder_drain(&mut fixture, full_drain, 10, 1, STAT_PAGE + 64);
    assert_eq!(1, fixture.guest_ioctl(fd, BINDER_DRAIN_INCOMING, full_drain));
    assert_eq!(1, fixture.machine.mem.read_u64(STAT_PAGE + 64).unwrap());
    assert_eq!(20, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 8).unwrap());
    assert_eq!(0, fixture.guest_ioctl(fd, BINDER_DRAIN_INCOMING, full_drain));
}

#[test]
fn binder_ioctl_validates_names_pids_and_payload_limits() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(BINDER_PATH, AT_FDCWD, O_RDWR);

    fixture.machine.mem.initialize(PATH_PAGE, &[0xFF, 0xFE]).unwrap();
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::name(10, PATH_PAGE, 2));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, BINDER_REGISTER, INFO_PAGE));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, BINDER_LOOKUP, INFO_PAGE));

    fixture.machine.mem.initialize(PATH_PAGE, b"a\0b").unwrap();
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::name(10, PATH_PAGE, 3));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, BINDER_REGISTER, INFO_PAGE));

    // An empty name fails validation without dereferencing the payload pointer.
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::name(10, 0xdead_0000, 0));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, BINDER_REGISTER, INFO_PAGE));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, BINDER_LOOKUP, INFO_PAGE));

    // Unreadable and page-crossing name payloads fault without registering anything.
    fixture.machine.mem.initialize(PATH_PAGE, b"svc").unwrap();
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::name(10, 0xdead_0000, 3));
    assert_eq!((-EFAULT) as u64, fixture.guest_ioctl(fd, BINDER_REGISTER, INFO_PAGE));
    assert_eq!((-EFAULT) as u64, fixture.guest_ioctl(fd, BINDER_LOOKUP, INFO_PAGE));
    let crossing = INFO_PAGE + 0x1000 - 2;
    fixture.machine.mem.initialize(crossing, b"xy").unwrap();
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::name(10, crossing, 4));
    assert_eq!((-EFAULT) as u64, fixture.guest_ioctl(fd, BINDER_REGISTER, INFO_PAGE));
    let missing = fixture.machine.devices.binder.lookup(10, "svc").unwrap();
    assert_eq!(None, missing);

    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::name(10, PATH_PAGE, 3));
    assert_eq!(1, fixture.guest_ioctl(fd, BINDER_REGISTER, INFO_PAGE));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, BINDER_REGISTER, INFO_PAGE));

    // The name limit is inclusive at 64 bytes; 65 bytes is rejected before any registration.
    let max_name = vec![b'x'; aemu_cli::binder::MAX_BINDER_NAME_BYTES];
    fixture.machine.mem.initialize(PATH_PAGE, &max_name).unwrap();
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::name(20, PATH_PAGE, 64));
    assert_eq!(2, fixture.guest_ioctl(fd, BINDER_REGISTER, INFO_PAGE));
    let overlong = vec![b'y'; aemu_cli::binder::MAX_BINDER_NAME_BYTES + 1];
    fixture.machine.mem.initialize(PATH_PAGE, &overlong).unwrap();
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::name(20, PATH_PAGE, 65));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, BINDER_REGISTER, INFO_PAGE));

    // Pid zero is not a process for any broker operation.
    fixture.machine.mem.initialize(PATH_PAGE, b"zero").unwrap();
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::name(0, PATH_PAGE, 4));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, BINDER_REGISTER, INFO_PAGE));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, BINDER_LOOKUP, INFO_PAGE));
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::link(0, 1));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, BINDER_LINK_TO_DEATH, INFO_PAGE));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, BINDER_TRANSACT, INFO_PAGE));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, BINDER_REPLY, INFO_PAGE));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, BINDER_CLOSE, INFO_PAGE));

    // Payload pointer faults propagate as EFAULT; the size limit is checked at exactly 64 KiB.
    fixture.machine.mem.initialize(DATA_PAGE, b"data").unwrap();
    let limit = aemu_cli::binder::MAX_BINDER_PAYLOAD_BYTES as u64;
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::transact(20, 1, 1, 0xdead_0000, 4));
    assert_eq!((-EFAULT) as u64, fixture.guest_ioctl(fd, BINDER_TRANSACT, INFO_PAGE));
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::reply(10, 1, 0xdead_0000, 4));
    assert_eq!((-EFAULT) as u64, fixture.guest_ioctl(fd, BINDER_REPLY, INFO_PAGE));
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::transact(20, 1, 1, DATA_PAGE, limit + 1));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, BINDER_TRANSACT, INFO_PAGE));
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::reply(10, 1, DATA_PAGE, limit + 1));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, BINDER_REPLY, INFO_PAGE));
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::transact(20, 1, 1, 0xdead_0000, limit));
    assert_eq!((-EFAULT) as u64, fixture.guest_ioctl(fd, BINDER_TRANSACT, INFO_PAGE));

    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::transact(20, 99, 1, DATA_PAGE, 4));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, BINDER_TRANSACT, INFO_PAGE));
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::link(20, 1));
    assert_eq!(0, fixture.guest_ioctl(fd, BINDER_LINK_TO_DEATH, INFO_PAGE));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, BINDER_LINK_TO_DEATH, INFO_PAGE));
}

#[test]
fn binder_drains_records_one_at_a_time_with_owner_isolation() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(BINDER_PATH, AT_FDCWD, O_RDWR);
    fixture.machine.mem.initialize(PATH_PAGE, b"svc").unwrap();
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::name(10, PATH_PAGE, 3));
    assert_eq!(1, fixture.guest_ioctl(fd, BINDER_REGISTER, INFO_PAGE));
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::link(20, 1));
    assert_eq!(0, fixture.guest_ioctl(fd, BINDER_LINK_TO_DEATH, INFO_PAGE));
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::link(30, 1));
    assert_eq!(0, fixture.guest_ioctl(fd, BINDER_LINK_TO_DEATH, INFO_PAGE));

    fixture.machine.mem.initialize(DATA_PAGE, b"one").unwrap();
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::transact(20, 1, 7, DATA_PAGE, 3));
    assert_eq!(1, fixture.guest_ioctl(fd, BINDER_TRANSACT, INFO_PAGE));
    fixture.machine.mem.initialize(DATA_PAGE, b"two").unwrap();
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::transact(30, 1, 8, DATA_PAGE, 3));
    assert_eq!(2, fixture.guest_ioctl(fd, BINDER_TRANSACT, INFO_PAGE));

    write_binder_drain(&mut fixture, STAT_PAGE, 20, 1, STAT_PAGE + 64);
    assert_eq!(0, fixture.guest_ioctl(fd, BINDER_DRAIN_INCOMING, STAT_PAGE));
    write_binder_drain(&mut fixture, STAT_PAGE, 10, 0, STAT_PAGE + 64);
    assert_eq!(0, fixture.guest_ioctl(fd, BINDER_DRAIN_INCOMING, STAT_PAGE));
    write_binder_drain(&mut fixture, STAT_PAGE, 10, 4, 0xdead_0000);
    let faulted = fixture.guest_ioctl(fd, BINDER_DRAIN_INCOMING, STAT_PAGE);
    assert_eq!((-EFAULT) as u64, faulted);

    // One record per call even when the cap is larger, in queue order, with every payload intact.
    write_binder_drain(&mut fixture, STAT_PAGE, 10, 2, STAT_PAGE + 64);
    assert_eq!(1, fixture.guest_ioctl(fd, BINDER_DRAIN_INCOMING, STAT_PAGE));
    assert_eq!(1, fixture.machine.mem.read_u64(STAT_PAGE + 64).unwrap());
    assert_eq!(20, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 8).unwrap());
    assert_eq!(10, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 12).unwrap());
    assert_eq!(1, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 16).unwrap());
    assert_eq!(7, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 20).unwrap());
    assert_eq!(3, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 24).unwrap());
    let mut payload = [0u8; 3];
    fixture.machine.mem.read(STAT_PAGE + 64 + 28, &mut payload).unwrap();
    assert_eq!(&b"one"[..], &payload[..]);
    write_binder_drain(&mut fixture, STAT_PAGE, 10, 1, STAT_PAGE + 64);
    assert_eq!(1, fixture.guest_ioctl(fd, BINDER_DRAIN_INCOMING, STAT_PAGE));
    assert_eq!(2, fixture.machine.mem.read_u64(STAT_PAGE + 64).unwrap());
    assert_eq!(30, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 8).unwrap());
    assert_eq!(8, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 20).unwrap());
    fixture.machine.mem.read(STAT_PAGE + 64 + 28, &mut payload).unwrap();
    assert_eq!(&b"two"[..], &payload[..]);
    assert_eq!(0, fixture.guest_ioctl(fd, BINDER_DRAIN_INCOMING, STAT_PAGE));

    // Only the addressed owner may reply; a client attempt neither succeeds nor consumes the in-flight record.
    fixture.machine.mem.initialize(DATA_PAGE, b"r1").unwrap();
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::reply(20, 1, DATA_PAGE, 2));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, BINDER_REPLY, INFO_PAGE));
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::reply(10, 1, DATA_PAGE, 2));
    assert_eq!(0, fixture.guest_ioctl(fd, BINDER_REPLY, INFO_PAGE));
    fixture.machine.mem.initialize(DATA_PAGE, b"r2").unwrap();
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::reply(10, 2, DATA_PAGE, 2));
    assert_eq!(0, fixture.guest_ioctl(fd, BINDER_REPLY, INFO_PAGE));

    // Replies are isolated per client and survive a bad output pointer.
    write_binder_drain(&mut fixture, STAT_PAGE, 20, 1, 0xdead_0000);
    let faulted = fixture.guest_ioctl(fd, BINDER_DRAIN_REPLIES, STAT_PAGE);
    assert_eq!((-EFAULT) as u64, faulted);
    write_binder_drain(&mut fixture, STAT_PAGE, 20, 3, STAT_PAGE + 64);
    assert_eq!(1, fixture.guest_ioctl(fd, BINDER_DRAIN_REPLIES, STAT_PAGE));
    assert_eq!(1, fixture.machine.mem.read_u64(STAT_PAGE + 64).unwrap());
    assert_eq!(10, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 8).unwrap());
    assert_eq!(20, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 12).unwrap());
    assert_eq!(7, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 16).unwrap());
    assert_eq!(2, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 20).unwrap());
    let mut response = [0u8; 2];
    fixture.machine.mem.read(STAT_PAGE + 64 + 24, &mut response).unwrap();
    assert_eq!(&b"r1"[..], &response[..]);
    assert_eq!(0, fixture.guest_ioctl(fd, BINDER_DRAIN_REPLIES, STAT_PAGE));
    write_binder_drain(&mut fixture, STAT_PAGE, 30, 1, STAT_PAGE + 64);
    assert_eq!(1, fixture.guest_ioctl(fd, BINDER_DRAIN_REPLIES, STAT_PAGE));
    assert_eq!(2, fixture.machine.mem.read_u64(STAT_PAGE + 64).unwrap());
    assert_eq!(10, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 8).unwrap());
    assert_eq!(30, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 12).unwrap());
    assert_eq!(8, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 16).unwrap());
    fixture.machine.mem.read(STAT_PAGE + 64 + 24, &mut response).unwrap();
    assert_eq!(&b"r2"[..], &response[..]);
    assert_eq!(0, fixture.guest_ioctl(fd, BINDER_DRAIN_REPLIES, STAT_PAGE));

    // Closing the owner queues one death notice per linked client; faults leave both notices queued.
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::close(10));
    assert_eq!(0, fixture.guest_ioctl(fd, BINDER_CLOSE, INFO_PAGE));
    write_binder_drain(&mut fixture, STAT_PAGE, 20, 1, 0xdead_0000);
    let faulted = fixture.guest_ioctl(fd, BINDER_DRAIN_DEATHS, STAT_PAGE);
    assert_eq!((-EFAULT) as u64, faulted);
    write_binder_drain(&mut fixture, STAT_PAGE, 20, 2, STAT_PAGE + 64);
    assert_eq!(1, fixture.guest_ioctl(fd, BINDER_DRAIN_DEATHS, STAT_PAGE));
    assert_eq!(20, fixture.machine.mem.read_u32(STAT_PAGE + 64).unwrap());
    assert_eq!(1, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 4).unwrap());
    assert_eq!(3, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 8).unwrap());
    let mut name = [0u8; 3];
    fixture.machine.mem.read(STAT_PAGE + 64 + 12, &mut name).unwrap();
    assert_eq!(&b"svc"[..], &name[..]);
    assert_eq!(0, fixture.guest_ioctl(fd, BINDER_DRAIN_DEATHS, STAT_PAGE));
    write_binder_drain(&mut fixture, STAT_PAGE, 30, 1, STAT_PAGE + 64);
    assert_eq!(1, fixture.guest_ioctl(fd, BINDER_DRAIN_DEATHS, STAT_PAGE));
    assert_eq!(30, fixture.machine.mem.read_u32(STAT_PAGE + 64).unwrap());
    assert_eq!(0, fixture.guest_ioctl(fd, BINDER_DRAIN_DEATHS, STAT_PAGE));
}

#[test]
fn binder_descriptor_is_ioctl_only_and_fail_closed() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(BINDER_PATH, AT_FDCWD, O_RDWR);
    assert_eq!(Some(DeviceKind::Binder), fixture.device_kind(fd));
    let (mode, size) = fixture.guest_fstat(fd);
    assert_eq!(CHAR_DEVICE_MODE, mode);
    assert_eq!(0, size);
    assert_eq!((-ESPIPE) as u64, fixture.guest_lseek(fd, 0, 0));
    assert_eq!((-ESPIPE) as u64, fixture.guest_lseek(fd, 4, 1));
    assert_eq!(Some(0), fixture.device_offset(fd));
    assert_eq!((-EIO) as u64, fixture.guest_read(fd, 4).0);
    assert_eq!((-ENOSPC) as u64, fixture.guest_write(fd, b"x"));
    assert_eq!((-ESPIPE) as u64, fixture.guest_pread(fd, 1, 0));
    let private = fixture.syscall(NR_MMAP, [0, 2, READ as u64, MAP_PRIVATE, fd, 0]);
    assert_eq!((-ENXIO) as u64, private);
    let shared = fixture.syscall(NR_MMAP, [0, 2, READ as u64, MAP_SHARED, fd, 0]);
    assert_eq!((-ENXIO) as u64, shared);

    let read_only = fixture.guest_open(BINDER_PATH, AT_FDCWD, O_RDONLY);
    assert_eq!((-EBADF) as u64, fixture.guest_write(read_only, b"x"));
    assert_eq!((-EIO) as u64, fixture.guest_read(read_only, 1).0);
    let write_only = fixture.guest_open(BINDER_PATH, AT_FDCWD, O_WRONLY);
    assert_eq!((-EBADF) as u64, fixture.guest_read(write_only, 1).0);
    assert_eq!((-ENOSPC) as u64, fixture.guest_write(write_only, b"x"));
    assert_eq!(Some(0), fixture.device_offset(write_only));

    assert_eq!(0, fixture.guest_close(fd));
    assert_eq!((-EBADF) as u64, fixture.guest_ioctl(fd, BINDER_LOOKUP, INFO_PAGE));
}

#[test]
fn prctl_answers_the_bounded_thread_options_over_the_syscall_abi() {
    let mut fixture = Fixture::new();

    // The 16-byte comm is written by PR_SET_NAME and read back verbatim by PR_GET_NAME.
    fixture.machine.mem.initialize(DATA_PAGE, b"hwuiTask0\0").unwrap();
    assert_eq!(0, fixture.syscall(167, [15, DATA_PAGE, 0, 0, 0, 0]));
    fixture.machine.mem.initialize(DATA_PAGE, &[0xFF; 16]).unwrap();
    assert_eq!(0, fixture.syscall(167, [16, DATA_PAGE, 0, 0, 0, 0]));
    let mut comm = [0u8; 16];
    fixture.machine.mem.read(DATA_PAGE, &mut comm).unwrap();
    assert_eq!(b"hwuiTask0\0\0\0\0\0\0\0", &comm[..16]);

    // A name without a NUL inside 16 bytes is refused, and an unmapped pointer faults.
    fixture.machine.mem.initialize(DATA_PAGE, &[b'z'; 16]).unwrap();
    assert_eq!((-EINVAL) as u64, fixture.syscall(167, [15, DATA_PAGE, 0, 0, 0, 0]));
    assert_eq!((-EFAULT) as u64, fixture.syscall(167, [15, 0xdead_0000, 0, 0, 0, 0]));

    // Dumpable starts at 1; the only accepted values are 0 and 1.
    assert_eq!(1, fixture.syscall(167, [3, 0, 0, 0, 0, 0]));
    assert_eq!(0, fixture.syscall(167, [4, 0, 0, 0, 0, 0]));
    assert_eq!(0, fixture.syscall(167, [3, 0, 0, 0, 0, 0]));
    assert_eq!(0, fixture.syscall(167, [4, 1, 0, 0, 0, 0]));
    assert_eq!(1, fixture.syscall(167, [3, 0, 0, 0, 0, 0]));
    assert_eq!((-EINVAL) as u64, fixture.syscall(167, [4, 2, 0, 0, 0, 0]));

    // no_new_privs is one-way and takes exactly (1, 0, 0, 0).
    assert_eq!(0, fixture.syscall(167, [39, 0, 0, 0, 0, 0]));
    assert_eq!(0, fixture.syscall(167, [38, 1, 0, 0, 0, 0]));
    assert_eq!(1, fixture.syscall(167, [39, 0, 0, 0, 0, 0]));
    assert_eq!((-EINVAL) as u64, fixture.syscall(167, [38, 1, 5, 0, 0, 0]));

    // AArch64 pointer-authentication keys and the tagged-address control have bounded answers.
    assert_eq!(0, fixture.syscall(167, [54, 0xF, 0, 0, 0, 0]));
    assert_eq!((-EINVAL) as u64, fixture.syscall(167, [54, 0x10, 0, 0, 0, 0]));
    assert_eq!(0, fixture.syscall(167, [55, 0, 0, 0, 0, 0]));
    assert_eq!((-EINVAL) as u64, fixture.syscall(167, [55, 1, 0, 0, 0, 0]));
    assert_eq!(0, fixture.syscall(167, [56, 0, 0, 0, 0, 0]));

    // Map names, seccomp, capability sets, timerslack, pdeath signals, and subreaper are rejected, not faked.
    assert_eq!(
        (-EINVAL) as u64,
        fixture.syscall(167, [0x53564d41, 0, 0x1000, 0x1000, PATH_PAGE, 0])
    );
    assert_eq!((-EINVAL) as u64, fixture.syscall(167, [22, 1, 0, 0, 0, 0]));
    assert_eq!((-EINVAL) as u64, fixture.syscall(167, [29, 5000, 0, 0, 0, 0]));
    assert_eq!((-EINVAL) as u64, fixture.syscall(167, [1, 9, 0, 0, 0, 0]));
    assert_eq!((-EINVAL) as u64, fixture.syscall(167, [36, 1, 0, 0, 0, 0]));
}

#[test]
fn binder_broker_limits_reject_the_sixty_fifth_service_and_the_257th_outstanding_transaction() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(BINDER_PATH, AT_FDCWD, O_RDWR);

    // Services 1..64 register from pids 100..163; the 65th name is refused before any broker state changes.
    for index in 0..aemu_cli::binder::MAX_BINDER_SERVICES {
        let name = format!("svc{index:02}");
        fixture.machine.mem.initialize(PATH_PAGE, name.as_bytes()).unwrap();
        let owner = 100 + index as u32;
        write_binder_call(&mut fixture, INFO_PAGE, BinderCall::name(owner, PATH_PAGE, name.len() as u64));
        assert_eq!(
            (index + 1) as u64,
            fixture.guest_ioctl(fd, BINDER_REGISTER, INFO_PAGE),
            "service {index} is inside the 64-service limit"
        );
    }
    let over_limit_name = "svc64";
    fixture.machine.mem.initialize(PATH_PAGE, over_limit_name.as_bytes()).unwrap();
    let over_limit = over_limit_name.len() as u64;
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::name(999, PATH_PAGE, over_limit));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, BINDER_REGISTER, INFO_PAGE));

    // Outstanding transactions are bounded across the whole broker, so the 257th queued transaction is refused.
    fixture.machine.mem.initialize(DATA_PAGE, b"load").unwrap();
    for index in 0..aemu_cli::binder::MAX_BINDER_TRANSACTIONS as u32 {
        write_binder_call(&mut fixture, INFO_PAGE, BinderCall::transact(20, 1, 7, DATA_PAGE, 4));
        assert_eq!(
            (index + 1) as u64,
            fixture.guest_ioctl(fd, BINDER_TRANSACT, INFO_PAGE),
            "transaction {index} is inside the 256-transaction limit"
        );
    }
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::transact(20, 1, 7, DATA_PAGE, 4));
    assert_eq!((-EINVAL) as u64, fixture.guest_ioctl(fd, BINDER_TRANSACT, INFO_PAGE));

    // The 256 accepted transactions stay queued, so the owner still drains its first record unchanged.
    write_binder_drain(&mut fixture, STAT_PAGE, 100, 1, STAT_PAGE + 64);
    assert_eq!(1, fixture.guest_ioctl(fd, BINDER_DRAIN_INCOMING, STAT_PAGE));
    assert_eq!(1, fixture.machine.mem.read_u64(STAT_PAGE + 64).unwrap());
    assert_eq!(20, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 8).unwrap());
}

#[test]
fn binder_close_process_notifies_a_client_that_linked_to_another_owners_service_once() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(BINDER_PATH, AT_FDCWD, O_RDWR);
    fixture.machine.mem.initialize(PATH_PAGE, b"solo").unwrap();
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::name(10, PATH_PAGE, 4));
    assert_eq!(1, fixture.guest_ioctl(fd, BINDER_REGISTER, INFO_PAGE));
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::link(20, 1));
    assert_eq!(0, fixture.guest_ioctl(fd, BINDER_LINK_TO_DEATH, INFO_PAGE));
    write_binder_call(&mut fixture, INFO_PAGE, BinderCall::close(10));
    assert_eq!(0, fixture.guest_ioctl(fd, BINDER_CLOSE, INFO_PAGE));

    write_binder_drain(&mut fixture, STAT_PAGE, 20, 1, STAT_PAGE + 64);
    assert_eq!(1, fixture.guest_ioctl(fd, BINDER_DRAIN_DEATHS, STAT_PAGE));
    assert_eq!(20, fixture.machine.mem.read_u32(STAT_PAGE + 64).unwrap());
    assert_eq!(1, fixture.machine.mem.read_u32(STAT_PAGE + 64 + 4).unwrap());
    let mut name = [0u8; 4];
    fixture.machine.mem.read(STAT_PAGE + 64 + 12, &mut name).unwrap();
    assert_eq!(b"solo", &name);
    write_binder_drain(&mut fixture, STAT_PAGE, 20, 1, STAT_PAGE + 64);
    assert_eq!(0, fixture.guest_ioctl(fd, BINDER_DRAIN_DEATHS, STAT_PAGE));
}

#[test]
fn epoll_reports_device_readiness_the_guest_can_prove() {
    let mut fixture = Fixture::new();
    let console = fixture.guest_open(CONSOLE_PATH, AT_FDCWD, O_RDWR);
    let epfd = fixture.syscall(NR_EPOLL_CREATE1, [0, 0, 0, 0, 0, 0]);
    assert_eq!(3, console, "the console takes the first free descriptor");
    assert_eq!(4, epfd, "the epoll instance takes the next one");
    let request = |fixture: &mut Fixture, events: u32, data: u64| {
        fixture.machine.mem.write_u32(INFO_PAGE, events).unwrap();
        fixture.machine.mem.write_u64(INFO_PAGE + 8, data).unwrap();
    };
    let poll = |fixture: &mut Fixture| -> u64 {
        fixture.machine.mem.initialize(STAT_PAGE, &[0xFF; 64]).unwrap();
        fixture.syscall(NR_EPOLL_PWAIT, [epfd, STAT_PAGE, 4, 0, 0, 0])
    };

    // An empty console queue is not readable, so the poll reports nothing.
    request(&mut fixture, EPOLLIN, 0x44);
    assert_eq!(
        0,
        fixture.syscall(NR_EPOLL_CTL, [epfd, EPOLL_CTL_ADD, console, INFO_PAGE, 0, 0]),
        "EPOLL_CTL_ADD registers the console descriptor"
    );
    assert_eq!(0, poll(&mut fixture), "an empty queue has no ready record");
    assert_eq!(
        (-EEXIST) as u64,
        fixture.syscall(NR_EPOLL_CTL, [epfd, EPOLL_CTL_ADD, console, INFO_PAGE, 0, 0]),
        "a duplicated descriptor is EEXIST"
    );

    // Pushed input makes the queue readable, and the level query reports it until it is drained.
    fixture.machine.devices.console.push_input(b"ready").unwrap();
    assert_eq!(1, poll(&mut fixture));
    assert_eq!(EPOLLIN, fixture.machine.mem.read_u32(STAT_PAGE).unwrap(), "EPOLLIN is reported");
    assert_eq!(
        0x44,
        fixture.machine.mem.read_u64(STAT_PAGE + 8).unwrap(),
        "the data token round-trips"
    );
    let (_, drained) = fixture.guest_read(console, 16);
    assert_eq!(b"ready", drained.as_slice());
    assert_eq!(0, poll(&mut fixture), "the drained queue is quiet again");

    // Only the requested half is reported: an EPOLLOUT interest never fires for readable console data.
    request(&mut fixture, EPOLLOUT, 0x45);
    assert_eq!(0, fixture.syscall(NR_EPOLL_CTL, [epfd, EPOLL_CTL_MOD, console, INFO_PAGE, 0, 0]));
    fixture.machine.devices.console.push_input(b"more").unwrap();
    assert_eq!(0, poll(&mut fixture), "an EPOLLOUT-only interest stays silent for readable data");
    request(&mut fixture, EPOLLIN, 0x46);
    assert_eq!(0, fixture.syscall(NR_EPOLL_CTL, [epfd, EPOLL_CTL_MOD, console, INFO_PAGE, 0, 0]));
    assert_eq!(1, poll(&mut fixture), "a MOD re-armed interest reports again");

    // A delete after it is silent, and a second delete is ENOENT.
    assert_eq!(0, fixture.syscall(NR_EPOLL_CTL, [epfd, EPOLL_CTL_DEL, console, INFO_PAGE, 0, 0]));
    assert_eq!(
        (-ENOENT) as u64,
        fixture.syscall(NR_EPOLL_CTL, [epfd, EPOLL_CTL_DEL, console, INFO_PAGE, 0, 0])
    );

    // A host file's readiness follows its cursor, which exercises the host-side readiness path.
    fixture.host.files.insert("data.bin".to_string(), b"abcd".to_vec());
    let file = fixture.guest_open("data.bin", AT_FDCWD, O_RDONLY);
    assert!(file > 0, "an in-memory host file opens");
    request(&mut fixture, EPOLLIN, 0x47);
    assert_eq!(
        0,
        fixture.syscall(NR_EPOLL_CTL, [epfd, EPOLL_CTL_ADD, file, INFO_PAGE, 0, 0]),
        "a host file registers like any descriptor"
    );
    assert_eq!(1, poll(&mut fixture), "a file with bytes left is readable");
}

#[test]
fn inotify_reports_guest_file_events_through_the_syscall_abi() {
    let mut fixture = Fixture::new();
    fixture.host.files.insert("witness.bin".to_string(), b"abcd".to_vec());

    // A blocking instance is refused and an unknown flag word is EINVAL, before any descriptor exists.
    assert_eq!((-EOPNOTSUPP) as u64, fixture.syscall(NR_INOTIFY_INIT1, [0, 0, 0, 0, 0, 0]));
    assert_eq!((-EINVAL) as u64, fixture.syscall(NR_INOTIFY_INIT1, [0x1, 0, 0, 0, 0, 0]));
    let inotify = fixture.syscall(NR_INOTIFY_INIT1, [IN_NONBLOCK | IN_CLOEXEC, 0, 0, 0, 0, 0]);
    assert!(inotify > 2, "the inotify instance takes a free descriptor");

    // The watch is registered on the guest path and reports descriptor 1.
    let mask = (IN_OPEN | IN_ACCESS | IN_MODIFY | IN_CLOSE_NOWRITE) as u64;
    fixture.machine.mem.initialize(PATH_PAGE, b"witness.bin").unwrap();
    fixture.machine.mem.write_u8(PATH_PAGE + 11, 0).unwrap();
    assert_eq!(
        1,
        fixture.syscall(NR_INOTIFY_ADD_WATCH, [inotify, PATH_PAGE, mask, 0, 0, 0]),
        "the first watch descriptor is 1"
    );
    fixture.machine.mem.initialize(PATH_PAGE, b"missing.bin").unwrap();
    fixture.machine.mem.write_u8(PATH_PAGE + 11, 0).unwrap();
    assert_eq!(
        (-ENOENT) as u64,
        fixture.syscall(NR_INOTIFY_ADD_WATCH, [inotify, PATH_PAGE, 1, 0, 0, 0]),
        "an unknown path is ENOENT"
    );

    // The guest opens, reads, writes, and closes the watched file, then drains the four records.
    let file = fixture.guest_open("witness.bin", AT_FDCWD, O_RDONLY);
    let (_, contents) = fixture.guest_read(file, 4);
    assert_eq!(b"abcd", contents.as_slice());
    assert_eq!(2, fixture.guest_write(file, b"xy"));
    assert_eq!(0, fixture.syscall(NR_CLOSE, [file, 0, 0, 0, 0, 0]));

    let (returned, events) = fixture.guest_read(inotify, 4 * INOTIFY_EVENT_BYTES);
    assert_eq!(4 * INOTIFY_EVENT_BYTES as u64, returned, "four records of sixteen bytes");
    let expected = [IN_OPEN, IN_ACCESS, IN_MODIFY, IN_CLOSE_NOWRITE];
    for (index, mask) in expected.into_iter().enumerate() {
        let offset = index * INOTIFY_EVENT_BYTES;
        assert_eq!(
            1,
            i32::from_le_bytes(events[offset..offset + 4].try_into().unwrap()),
            "record {index} descriptor"
        );
        assert_eq!(
            mask,
            u32::from_le_bytes(events[offset + 4..offset + 8].try_into().unwrap()),
            "record {index} mask"
        );
        assert_eq!(
            0,
            u32::from_le_bytes(events[offset + 8..offset + 12].try_into().unwrap()),
            "record {index} cookie"
        );
        assert_eq!(
            0,
            u32::from_le_bytes(events[offset + 12..offset + 16].try_into().unwrap()),
            "record {index} length"
        );
    }

    // Removing the watch queues its IN_IGNORED record, and a second removal is EINVAL.
    assert_eq!(0, fixture.syscall(NR_INOTIFY_RM_WATCH, [inotify, 1, 0, 0, 0, 0]));
    let (returned, events) = fixture.guest_read(inotify, INOTIFY_EVENT_BYTES);
    assert_eq!(INOTIFY_EVENT_BYTES as u64, returned);
    assert_eq!(
        IN_IGNORED,
        u32::from_le_bytes(events[4..8].try_into().unwrap()),
        "the removed watch reports IN_IGNORED"
    );
    assert_eq!(
        (-EINVAL) as u64,
        fixture.syscall(NR_INOTIFY_RM_WATCH, [inotify, 1, 0, 0, 0, 0]),
        "a watch that is gone is EINVAL"
    );
}

#[test]
fn memfd_create_gives_the_guest_an_anonymous_file_it_can_use() {
    let mut fixture = Fixture::new();
    fixture.machine.mem.initialize(PATH_PAGE, b"shared").unwrap();
    fixture.machine.mem.write_u8(PATH_PAGE + 6, 0).unwrap();

    // A huge-page request is refused loudly and an unknown flag is EINVAL, before any descriptor exists.
    assert_eq!(
        (-EOPNOTSUPP) as u64,
        fixture.syscall(NR_MEMFD_CREATE, [PATH_PAGE, MFD_HUGETLB as u64, 0, 0, 0, 0])
    );
    assert_eq!((-EINVAL) as u64, fixture.syscall(NR_MEMFD_CREATE, [PATH_PAGE, 0x20, 0, 0, 0, 0]));
    let fd = fixture.syscall(NR_MEMFD_CREATE, [PATH_PAGE, (MFD_CLOEXEC | MFD_ALLOW_SEALING) as u64, 0, 0, 0, 0]);
    assert!(fd > 2, "the memfd takes a free descriptor");

    // The guest writes, seeks back, and reads the same bytes, and fstat reports the size it grew to.
    assert_eq!(5, fixture.guest_write(fd, b"hello"));
    assert_eq!(0, fixture.guest_lseek(fd, 0, 0));
    let (returned, contents) = fixture.guest_read(fd, 5);
    assert_eq!(5, returned);
    assert_eq!(b"hello", contents.as_slice());
    let (mode, size) = fixture.guest_fstat(fd);
    assert_eq!(0o100600, mode, "a memfd is an anonymous regular file");
    assert_eq!(5, size);

    // pread reads at an offset without moving the position, and a read at the end is short.
    assert_eq!(2, fixture.guest_pread(fd, 2, 2));
    let mut prefix = [0u8; 2];
    fixture.machine.mem.read(READ_PAGE, &mut prefix).unwrap();
    assert_eq!(b"ll", prefix.as_slice(), "pread reads at the requested offset");
    assert_eq!(5, fixture.guest_lseek(fd, 0, 1), "pread leaves the position alone");
    assert_eq!(0, fixture.guest_read(fd, 4).0, "a read at the end is short");

    // A write past the bound is EFBIG, and closing the descriptor releases the lease.
    assert_eq!(
        16 * 1024 * 1024 - 2,
        fixture.guest_lseek(fd, 16 * 1024 * 1024 - 2, 0),
        "SEEK_SET moves to the offset near the bound"
    );
    assert_eq!((-EFBIG) as u64, fixture.guest_write(fd, b"abcd"));
    assert_eq!(0, fixture.guest_close(fd));
}
