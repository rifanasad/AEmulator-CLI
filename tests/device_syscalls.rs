//! Device syscall proofs: the guest reaches `/dev/console` and `/dev/graphics/fb0` through the syscall ABI, and every
//! path that only *looks* virtual stays on the host. All expectations are hand-computed: a 1x1 RGB565 surface is
//! 2 bytes, console strings are compared byte for byte, and an over-long framebuffer transfer at offset 1 moves
//! exactly one byte.

use aemu_cli::emu::device::{DeviceKind, CONSOLE_PATH, FRAMEBUFFER_PATH};
use aemu_cli::emu::linux::{
    handle_syscall, FdKind, Host, LinuxState, MemoryHost, NR_CLOSE, NR_FSTAT, NR_MMAP, NR_OPENAT, NR_PREAD64, NR_READ, NR_READV, NR_WRITE,
    NR_WRITEV,
};
use aemu_cli::emu::machine::Machine;
use aemu_cli::emu::memory::{Memory, READ, WRITE};

/// The syscall module keeps `AT_FDCWD` private, so the tests restate the AArch64 ABI value.
const AT_FDCWD: i64 = -100;
const EBADF: i64 = 9;
const ENOENT: i64 = 2;
const ENOSYS: i64 = 38;
const ESPIPE: i64 = 29;

const CHAR_DEVICE_MODE: u32 = 0o020620;
const REGULAR_FILE_MODE: u32 = 0o100644;
const MAP_PRIVATE: u64 = 2;
const BUMP_PAGE: u64 = 0x0000_0000_1000_0000;

/// One guest page per purpose, so a mistaken address is visible in the failure.
const DATA_PAGE: u64 = 0x1000;
const READ_PAGE: u64 = 0x2000;
const STAT_PAGE: u64 = 0x3000;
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
        memory.map(0x1000, 0x5000, READ | WRITE).unwrap();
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

    fn guest_open(&mut self, path: &str, dirfd: i64) -> u64 {
        self.machine.mem.initialize(PATH_PAGE, path.as_bytes()).unwrap();
        self.machine.mem.write_u8(PATH_PAGE + path.len() as u64, 0).unwrap();
        self.syscall(NR_OPENAT, [dirfd as u64, PATH_PAGE, 0, 0, 0, 0])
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
    let fd = fixture.guest_open(CONSOLE_PATH, AT_FDCWD);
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
    let fd = fixture.guest_open(CONSOLE_PATH, AT_FDCWD);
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
    let fd = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD);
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
    let reader = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD);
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
fn framebuffer_write_past_the_end_is_short_and_keeps_the_first_bytes() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD);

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
    let console = fixture.guest_open(CONSOLE_PATH, AT_FDCWD);
    let framebuffer = fixture.guest_open(FRAMEBUFFER_PATH, AT_FDCWD);

    assert_eq!((-ESPIPE) as u64, fixture.guest_pread(console, 4, 0));
    assert_eq!((-ESPIPE) as u64, fixture.guest_pread(framebuffer, 2, 0));
    assert!(fixture.machine.devices.console.output().is_empty());
    assert_eq!(&[0, 0], fixture.machine.devices.framebuffer.bytes());
}

#[test]
fn mmap_on_a_device_descriptor_reports_enosys() {
    let mut fixture = Fixture::new();
    let console = fixture.guest_open(CONSOLE_PATH, AT_FDCWD);
    let pages_before = fixture.machine.mem.allocated_pages();

    let returned = fixture.syscall(NR_MMAP, [0, 4096, READ as u64, MAP_PRIVATE, console, 0]);
    assert_eq!((-ENOSYS) as u64, returned, "no device surface is mappable yet");
    assert_eq!(pages_before, fixture.machine.mem.allocated_pages(), "the failed mmap maps nothing");
    assert!(fixture.machine.mem.is_range_free(BUMP_PAGE, 4096));
}

#[test]
fn double_close_and_unknown_descriptors_report_ebadf() {
    let mut fixture = Fixture::new();
    let fd = fixture.guest_open(CONSOLE_PATH, AT_FDCWD);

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
            fixture.guest_open(path, AT_FDCWD),
            "{path} is not a virtual device path, so the host has no such file yet"
        );

        fixture.host.files.insert(path.to_string(), b"host bytes".to_vec());
        let fd = fixture.guest_open(path, AT_FDCWD);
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
    let fd = fixture.guest_open(CONSOLE_PATH, AT_FDCWD);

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
    let file_fd = fixture.guest_open("host.txt", AT_FDCWD);
    assert!(file_fd >= 3);

    assert_eq!((-EBADF) as u64, fixture.guest_open(CONSOLE_PATH, file_fd as i64));
    assert_eq!((-EBADF) as u64, fixture.guest_open(FRAMEBUFFER_PATH, 7));

    let fd = fixture.guest_open(CONSOLE_PATH, AT_FDCWD);
    assert_eq!(file_fd + 1, fd, "the rejected descriptor must not consume an fd number");
    assert_eq!(Some(DeviceKind::Console), fixture.device_kind(fd));
}
