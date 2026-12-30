//! Minimal Linux syscall layer (milestone E2).
//!
//! The AArch64 ABI is x8 = syscall number, x0..x5 = arguments, and x0 = return value (negative `-errno` on
//! failure). The CPU core stays pure: every host effect goes through the [`Host`] trait, so tests use
//! [`MemoryHost`] while the real binary uses [`StdHost`].

use crate::emu::codec::{Reader, Writer};
use crate::emu::cpu::aarch64::Registers;
use crate::emu::device::{
    DeviceAccess, DeviceEntry, DeviceKind, FBIOGET_FSCREENINFO, FBIOGET_VSCREENINFO, FBIOPAN_DISPLAY, FBIOPUT_VSCREENINFO,
    FB_VAR_SCREENINFO_SIZE,
};
use crate::emu::device::{InputDevice, EVIOCGID, EVIOCGNAME, EVIOCGPROP, EVIOCGVERSION, EV_VERSION, INPUT_DEVICE_NAME};
use crate::emu::device::{PropertyStore, MAX_PROPERTY_SETS, PROPERTY_NAME_MAX, PROPERTY_VALUE_MAX, PROP_GET, PROP_SET};
use crate::emu::device::{ASHMEM_GET_NAME, ASHMEM_GET_SIZE, ASHMEM_NAME_LEN, ASHMEM_SET_NAME, ASHMEM_SET_SIZE};
use crate::emu::device::{ASHMEM_GET_PROT_MASK, ASHMEM_SET_PROT_MASK};
use crate::emu::device::{
    BINDER_CLOSE, BINDER_DRAIN_DEATHS, BINDER_DRAIN_INCOMING, BINDER_DRAIN_REPLIES, BINDER_LINK_TO_DEATH, BINDER_LOOKUP, BINDER_REGISTER,
    BINDER_REPLY, BINDER_TRANSACT,
};
use crate::emu::fd::FdAllocator;
use crate::emu::machine::{Machine, Stop};
use crate::emu::memory::{EXEC, READ, WRITE};
use crate::error::{bail, Error, Result};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const NR_EVENTFD2: u64 = 19;
pub const NR_EPOLL_CREATE1: u64 = 20;
pub const NR_EPOLL_CTL: u64 = 21;
pub const NR_EPOLL_PWAIT: u64 = 22;
pub const NR_INOTIFY_INIT1: u64 = 26;
pub const NR_INOTIFY_ADD_WATCH: u64 = 27;
pub const NR_INOTIFY_RM_WATCH: u64 = 28;
pub const NR_MEMFD_CREATE: u64 = 279;
pub const NR_IOCTL: u64 = 29;
pub const NR_OPENAT: u64 = 56;
pub const NR_CLOSE: u64 = 57;
pub const NR_LSEEK: u64 = 62;
pub const NR_READ: u64 = 63;
pub const NR_WRITE: u64 = 64;
pub const NR_READV: u64 = 65;
pub const NR_WRITEV: u64 = 66;
pub const NR_PREAD64: u64 = 67;
pub const NR_FSTAT: u64 = 80;
pub const NR_EXIT: u64 = 93;
pub const NR_EXIT_GROUP: u64 = 94;
pub const NR_SET_TID_ADDRESS: u64 = 96;
pub const NR_FUTEX: u64 = 98;
pub const NR_SET_ROBUST_LIST: u64 = 99;
pub const NR_NANOSLEEP: u64 = 101;
pub const NR_CLOCK_GETTIME: u64 = 113;
pub const NR_CLOCK_GETRES: u64 = 114;
pub const NR_CLOCK_NANOSLEEP: u64 = 115;
pub const NR_SCHED_YIELD: u64 = 124;
pub const NR_SIGALTSTACK: u64 = 132;
pub const NR_RT_SIGACTION: u64 = 134;
pub const NR_RT_SIGPROCMASK: u64 = 135;
pub const NR_PRCTL: u64 = 167;
pub const NR_GETPID: u64 = 172;
pub const NR_GETTID: u64 = 178;
pub const NR_BRK: u64 = 214;
pub const NR_MUNMAP: u64 = 215;
pub const NR_CLONE: u64 = 220;
pub const NR_MMAP: u64 = 222;
pub const NR_MPROTECT: u64 = 226;
pub const NR_UNAME: u64 = 160;
pub const NR_GETRUSAGE: u64 = 165;
pub const NR_MADVISE: u64 = 233;
pub const NR_PRLIMIT64: u64 = 261;
pub const NR_GETRANDOM: u64 = 278;
pub const NR_RSEQ: u64 = 293;

const ENOENT: i64 = 2;
const EIO: i64 = 5;
const EBADF: i64 = 9;
const ENXIO: i64 = 6;
const EACCES: i64 = 13;
const EAGAIN: i64 = 11;
const ENOMEM: i64 = 12;
const EFAULT: i64 = 14;
const EINVAL: i64 = 22;
const ENOTTY: i64 = 25;
const ENOSPC: i64 = 28;
const ESPIPE: i64 = 29;
const ENOSYS: i64 = 38;
const EEXIST: i64 = 17;
const ENOTDIR: i64 = 20;
const ELOOP: i64 = 40;
const EOPNOTSUPP: i64 = 95;
/// The AArch64 minimum signal stack a guest must request, from `asm/signal.h`; below it the kernel answers ENOMEM.
const MINSIGSTKSZ: u64 = 5120;

/// The `sigaltstack` flags Linux accepts; `SS_ONSTACK` reports the running state and may not be set.
const SS_ONSTACK: u64 = 2;
const SS_DISABLE: u64 = 1;
const AT_FDCWD: i64 = -100;
/// `getrusage` requests; Linux refuses any other target with EINVAL.
const RUSAGE_SELF: u64 = 0;
const RUSAGE_CHILDREN: u64 = u64::MAX;
/// The `rusage` ABI: two `timeval` pairs then fourteen counters.
const RUSAGE_TIMEVAL_BYTES: usize = 16;
const RUSAGE_COUNTERS: usize = 14;
const RUSAGE_TOTAL_BYTES: usize = 2 * RUSAGE_TIMEVAL_BYTES + RUSAGE_COUNTERS * 8;
/// The `uname` ABI: six NUL-padded fields of 64 bytes plus a terminator, as in `include/uapi/linux/utsname.h`.
const UTSNAME_FIELD_BYTES: usize = 65;
const UTSNAME_FIELD_COUNT: usize = 6;
const UTSNAME_TOTAL_BYTES: usize = UTSNAME_FIELD_BYTES * UTSNAME_FIELD_COUNT;
/// The deterministic answers this surface reports. `sysname` and `machine` describe the emulated guest exactly; the
/// release and version fields name this interpreter rather than pretending to be a Linux kernel build.
const UTSNAME_SYSTEM: &str = "Linux";
const UTSNAME_NODE: &str = "localhost";
const UTSNAME_RELEASE: &str = "0.2.0-aemu";
const UTSNAME_VERSION: &str = "AEmulator-CLI bounded AArch64 interpreter";
const UTSNAME_MACHINE: &str = "aarch64";
const UTSNAME_DOMAIN: &str = "(none)";
const MAX_IO: u64 = 16 * 1024 * 1024;
const MMAP_BASE: u64 = 0x1000_0000;
pub(crate) const TIME_SLICE: u64 = 512;

/// The `prctl` options this bounded E7 surface answers, with the values Linux uses in
/// `include/uapi/linux/prctl.h`. Only options whose semantics the interpreter can actually provide are listed;
/// every other option is rejected with `-EINVAL`, so a guest can never mistake a faked success for a real one.
const PR_GET_DUMPABLE: u64 = 3;
const PR_SET_DUMPABLE: u64 = 4;
const PR_SET_NAME: u64 = 15;
const PR_GET_NAME: u64 = 16;
const PR_SET_NO_NEW_PRIVS: u64 = 38;
const PR_GET_NO_NEW_PRIVS: u64 = 39;
/// `PR_PAC_RESET_KEYS` addresses the four AArch64 pointer-authentication key slots; a wider mask is not a request.
const PR_PAC_RESET_KEYS: u64 = 54;
const PR_PAC_KEY_MASK: u64 = 0xF;
/// Top-byte-ignore is never enabled, so any non-zero requested control is refused instead of accepted.
const PR_SET_TAGGED_ADDR_CTRL: u64 = 55;
const PR_GET_TAGGED_ADDR_CTRL: u64 = 56;

const CLONE_VM: u64 = 0x0000_0100;
const CLONE_SETTLS: u64 = 0x0008_0000;
const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
const CLONE_CHILD_SETTID: u64 = 0x0100_0000;

/// The `mmap` flags the bounded E7 surface accepts, with the Linux values. Android's linker and libc use
/// `MAP_FIXED_NOREPLACE`, `MAP_STACK` and `MAP_NORESERVE` alongside the classic ones, while `MAP_SYNC`,
/// `MAP_SHARED_VALIDATE` and `MAP_UNINITIALIZED` are refused rather than silently dropped: a guest must be able to
/// tell a supported mapping from a guessed one.
const MMAP_SHARED: u64 = 0x01;
const MMAP_PRIVATE: u64 = 0x02;
const MMAP_FIXED: u64 = 0x10;
const MMAP_ANONYMOUS: u64 = 0x20;
const MMAP_POPULATE: u64 = 0x8000;
const MMAP_NONBLOCK: u64 = 0x10000;
const MMAP_STACK: u64 = 0x20000;
const MMAP_NORESERVE: u64 = 0x4000;
const MMAP_FIXED_NOREPLACE: u64 = 0x100000;
const MMAP_SUPPORTED: u64 = MMAP_SHARED
    | MMAP_PRIVATE
    | MMAP_FIXED
    | MMAP_ANONYMOUS
    | MMAP_POPULATE
    | MMAP_NONBLOCK
    | MMAP_STACK
    | MMAP_NORESERVE
    | MMAP_FIXED_NOREPLACE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ThreadStatus {
    Runnable,
    WaitingFutex { address: u64, bitset: u32 },
}

/// One thread's `sigaltstack` request. The stack is recorded and reported back, so a guest can observe its own
/// request; this bounded surface does not deliver signals, so no handler ever runs on it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct AltStack {
    base: u64,
    size: u64,
    flags: u64,
}

#[derive(Debug, Clone)]
struct Thread {
    regs: Registers,
    status: ThreadStatus,
    clear_child_tid: u64,
    /// The 16-byte `comm` reported by `prctl(PR_GET_NAME)`; Linux stores it NUL-padded inside the task struct.
    comm: [u8; 16],
    /// The `PR_GET_DUMPABLE` bit; Linux starts every task dumpable.
    dumpable: bool,
    /// The one-way `PR_SET_NO_NEW_PRIVS` bit, never cleared once set.
    no_new_privs: bool,
    /// The `sigaltstack` request recorded for this thread; a zero range with `SS_DISABLE` clears it.
    alt_stack: AltStack,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FdKind {
    Missing,
    Character,
    Regular(u64),
}

/// Every effect a guest may have on the outside world.
pub trait Host {
    fn write(&mut self, fd: u64, bytes: &[u8]) -> i64;
    fn read(&mut self, fd: u64, buffer: &mut [u8]) -> i64;
    /// Positional read used by pread64 and file-backed mmap; it must not change the descriptor's read position.
    fn read_at(&mut self, fd: u64, offset: u64, buffer: &mut [u8]) -> i64;
    fn openat(&mut self, dirfd: i64, path: &str, flags: u64) -> i64;
    fn close(&mut self, fd: u64) -> i64;
    fn fd_kind(&mut self, fd: u64) -> FdKind;
    /// The device lease a descriptor holds, when it was opened on a virtual device path.
    fn device_entry(&mut self, fd: u64) -> Option<DeviceEntry>;
    /// Repositions a device descriptor after a bounded transfer; host-backed descriptors ignore it.
    fn set_device_offset(&mut self, fd: u64, offset: u64);
    /// Repositions a host-backed descriptor for guest `lseek`, returning the new position or a negative errno.
    /// `-ESPIPE` marks a stream with no seek position; regular files may seek past the end.
    fn seek(&mut self, fd: u64, offset: i64, whence: u64) -> i64;
    /// Creates one `eventfd2` descriptor from a validated request, returning the new fd or a negative errno.
    fn create_eventfd(&mut self, initial: u64, flags: u64) -> i64;
    /// Reads one `eventfd` record through the counter ABI, returning the byte count or a negative errno.
    fn eventfd_read(&mut self, fd: u64, buffer: &mut [u8]) -> i64;
    /// Adds one `eventfd` record through the counter ABI, returning the byte count or a negative errno.
    fn eventfd_write(&mut self, fd: u64, bytes: &[u8]) -> i64;
    /// Allocates one `epoll_create1` descriptor whose interest list lives in the device bus.
    fn create_epfd(&mut self) -> i64;
    /// Creates one `inotify_init1` descriptor, refusing an unknown flag word with `EINVAL` and a blocking request
    /// with `EOPNOTSUPP` because the bounded surface cannot park a guest thread.
    fn create_inotify(&mut self, flags: u64) -> i64;
    /// Adds one watch on a guest path, resolving the path the way this host can and reporting only the errno it can
    /// prove. The mask bits are validated by the caller before the path is read.
    fn inotify_add_watch(&mut self, fd: u64, path: &str, mask: u32) -> i64;
    /// Removes one watch and queues its `IN_IGNORED` event behind it.
    fn inotify_rm_watch(&mut self, fd: u64, wd: u64) -> i64;
    /// Copies queued inotify events into the guest buffer, returning the byte count or a negative errno.
    fn inotify_read(&mut self, fd: u64, buffer: &mut [u8]) -> i64;
    /// Allocates one `memfd_create` descriptor whose bytes live in the device bus, reporting `ENOSPC` or `ENOMEM`
    /// when the bounded instance table or the descriptor space is exhausted.
    fn create_memfd(&mut self) -> std::result::Result<i64, i64>;
    /// The readiness this host can prove for one descriptor it owns, or `-EOPNOTSUPP` for a stream only a real poll
    /// could measure. Eventfd counters and in-memory files are answerable; a host stdio stream is not.
    fn poll_ready(&mut self, fd: u64) -> std::result::Result<u32, i64>;
}

/// Mutable syscall-side state: program break, anonymous-mapping bump allocator, and the cooperative thread table.
/// Only one thread executes at a time; switching swaps the architectural registers while memory stays shared.
#[derive(Debug, Clone)]
pub struct LinuxState {
    pub brk: u64,
    pub next_mmap: u64,
    threads: BTreeMap<u64, Thread>,
    current: u64,
    next_tid: u64,
    vtime_ns: u64,
    rng: u64,
    framebuffer_shares: Vec<FramebufferShare>,
    ashmem_shares: Vec<AshmemShare>,
}

/// One active `MAP_SHARED` ashmem mapping. The share is copied in one direction across syscall boundaries: guest
/// stores reach the bounded ashmem region before an ashmem read or process exit.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AshmemShare {
    base: u64,
    length: usize,
    region: usize,
}

/// One active `MAP_SHARED` framebuffer mapping. The share is copied in both directions across syscall boundaries:
/// guest stores reach the device before a framebuffer read/ioctl/exit, and framebuffer writes are copied back so a
/// later guest load sees them.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FramebufferShare {
    base: u64,
    length: usize,
    writable: bool,
}

impl LinuxState {
    pub fn new(initial_brk: u64) -> Self {
        Self {
            brk: initial_brk,
            next_mmap: MMAP_BASE,
            threads: BTreeMap::new(),
            current: 0,
            next_tid: 2,
            vtime_ns: 0,
            rng: 0x9E37_79B9_7F4A_7C15,
            framebuffer_shares: Vec::new(),
            ashmem_shares: Vec::new(),
        }
    }

    /// Records one bounded active `MAP_SHARED` framebuffer mapping. A second concurrent share is rejected; the
    /// bounded E6 surface does not emulate multiple overlapping shared windows.
    pub(crate) fn register_framebuffer_share(&mut self, base: u64, length: usize, writable: bool) -> Result<()> {
        if self.framebuffer_shares.len() >= MAX_FRAMEBUFFER_SHARES {
            return bail(format!(
                "the bounded framebuffer surface already has its {MAX_FRAMEBUFFER_SHARES} shared mapping"
            ));
        }
        if length == 0 {
            return bail("a shared framebuffer mapping cannot be empty");
        }
        if base.checked_add(length as u64).is_none() {
            return bail("shared framebuffer mapping range wraps around");
        }
        self.framebuffer_shares.push(FramebufferShare { base, length, writable });
        Ok(())
    }

    /// Drops the live share whose guest range matches exactly; returns false when nothing was released.
    pub(crate) fn release_framebuffer_share(&mut self, base: u64, length: usize) -> bool {
        let before = self.framebuffer_shares.len();
        self.framebuffer_shares
            .retain(|share| !(share.base == base && share.length == length));
        self.framebuffer_shares.len() != before
    }

    /// Reports whether an active share covers the exact guest range.
    pub(crate) fn has_framebuffer_share(&self, base: u64, length: usize) -> bool {
        self.framebuffer_shares
            .iter()
            .any(|share| share.base == base && share.length == length)
    }

    /// Records one bounded active `MAP_SHARED` ashmem mapping. A region may only have one live window, and the total
    /// number of live windows is bounded by the region limit.
    pub(crate) fn register_ashmem_share(&mut self, base: u64, length: usize, region: usize) -> Result<()> {
        if self.ashmem_shares.len() >= MAX_ASHMEM_SHARES {
            return bail(format!(
                "the bounded ashmem surface already has its {MAX_ASHMEM_SHARES} shared mapping"
            ));
        }
        if self.ashmem_shares.iter().any(|share| share.region == region) {
            return bail(format!("ashmem region {region} already has a live shared mapping"));
        }
        if length == 0 {
            return bail("a shared ashmem mapping cannot be empty");
        }
        if base.checked_add(length as u64).is_none() {
            return bail("shared ashmem mapping range wraps around");
        }
        self.ashmem_shares.push(AshmemShare { base, length, region });
        Ok(())
    }

    /// Drops the live share whose guest range matches exactly; returns false when nothing was released.
    pub(crate) fn release_ashmem_share(&mut self, base: u64, length: usize) -> bool {
        let before = self.ashmem_shares.len();
        self.ashmem_shares.retain(|share| !(share.base == base && share.length == length));
        self.ashmem_shares.len() != before
    }

    /// Reports whether an active ashmem share covers the exact guest range.
    pub(crate) fn has_ashmem_share(&self, base: u64, length: usize) -> bool {
        self.ashmem_shares.iter().any(|share| share.base == base && share.length == length)
    }

    /// Reports whether a particular ashmem region has a live mapping; a size change is rejected only for that region.
    pub(crate) fn has_ashmem_share_for(&self, region: usize) -> bool {
        self.ashmem_shares.iter().any(|share| share.region == region)
    }

    pub(crate) fn ensure_threads(&mut self, machine: &Machine) {
        if self.threads.is_empty() {
            self.threads.insert(
                1,
                Thread {
                    regs: machine.regs.clone(),
                    status: ThreadStatus::Runnable,
                    clear_child_tid: 0,
                    comm: [0; 16],
                    dumpable: true,
                    no_new_privs: false,
                    alt_stack: AltStack::default(),
                },
            );
            self.current = 1;
            self.next_tid = 2;
        }
    }

    /// Snapshot codec for syscall-side state: the program break, mmap bump pointer, RNG/time counters, and every
    /// cooperative thread with its registers, futex wait, clear-child-tid pointer, `prctl` comm, and prctl flags.
    pub(crate) fn encode(&self, out: &mut Writer) -> Result<()> {
        if self.threads.len() > crate::emu::snapshot::MAX_SNAPSHOT_THREADS {
            return bail(format!(
                "snapshot has {} threads, exceeding the {}-thread limit",
                self.threads.len(),
                crate::emu::snapshot::MAX_SNAPSHOT_THREADS
            ));
        }
        if self.framebuffer_shares.len() > MAX_FRAMEBUFFER_SHARES {
            return bail(format!(
                "snapshot has {} shared framebuffer mappings, exceeding the {MAX_FRAMEBUFFER_SHARES}-mapping limit",
                self.framebuffer_shares.len()
            ));
        }
        if self.ashmem_shares.len() > MAX_ASHMEM_SHARES {
            return bail(format!(
                "snapshot has {} shared ashmem mappings, exceeding the {MAX_ASHMEM_SHARES}-mapping limit",
                self.ashmem_shares.len()
            ));
        }
        out.u64(self.brk);
        out.u64(self.next_mmap);
        out.u64(self.current);
        out.u64(self.next_tid);
        out.u64(self.vtime_ns);
        out.u64(self.rng);
        out.u32(self.framebuffer_shares.len() as u32);
        for share in &self.framebuffer_shares {
            out.u64(share.base);
            out.u32(share.length as u32);
            out.boolean(share.writable);
        }
        out.u32(self.ashmem_shares.len() as u32);
        for share in &self.ashmem_shares {
            out.u64(share.base);
            out.u32(share.length as u32);
            out.u32(share.region as u32);
        }
        out.u32(self.threads.len() as u32);
        for (tid, thread) in &self.threads {
            out.u64(*tid);
            thread.regs.encode(out);
            match thread.status {
                ThreadStatus::Runnable => out.u8(0),
                ThreadStatus::WaitingFutex { address, bitset } => {
                    out.u8(1);
                    out.u64(address);
                    out.u32(bitset);
                }
            }
            out.u64(thread.clear_child_tid);
            out.bytes(&thread.comm);
            out.boolean(thread.dumpable);
            out.boolean(thread.no_new_privs);
            out.u64(thread.alt_stack.base);
            out.u64(thread.alt_stack.size);
            out.u64(thread.alt_stack.flags);
        }
        Ok(())
    }

    pub(crate) fn decode(input: &mut Reader<'_>) -> Result<Self> {
        let brk = input.u64()?;
        let next_mmap = input.u64()?;
        let current = input.u64()?;
        let next_tid = input.u64()?;
        let vtime_ns = input.u64()?;
        let rng = input.u64()?;
        let share_count =
            usize::try_from(input.u32()?).map_err(|_| Error::new("snapshot framebuffer share count exceeds the address space"))?;
        if share_count > MAX_FRAMEBUFFER_SHARES {
            return bail(format!(
                "snapshot framebuffer share count {share_count} exceeds the {MAX_FRAMEBUFFER_SHARES}-mapping limit"
            ));
        }
        let mut framebuffer_shares = Vec::new();
        for _ in 0..share_count {
            let base = input.u64()?;
            let length =
                usize::try_from(input.u32()?).map_err(|_| Error::new("snapshot framebuffer share length exceeds the address space"))?;
            if length == 0 {
                return bail("snapshot framebuffer share length zero is not a mapping");
            }
            if base.checked_add(length as u64).is_none() {
                return bail("snapshot framebuffer share range wraps around");
            }
            framebuffer_shares.push(FramebufferShare {
                base,
                length,
                writable: input.boolean()?,
            });
        }
        let ashmem_share_count =
            usize::try_from(input.u32()?).map_err(|_| Error::new("snapshot ashmem share count exceeds the address space"))?;
        if ashmem_share_count > MAX_ASHMEM_SHARES {
            return bail(format!(
                "snapshot ashmem share count {ashmem_share_count} exceeds the {MAX_ASHMEM_SHARES}-mapping limit"
            ));
        }
        let mut ashmem_shares = Vec::new();
        for _ in 0..ashmem_share_count {
            let base = input.u64()?;
            let length = usize::try_from(input.u32()?).map_err(|_| Error::new("snapshot ashmem share length exceeds the address space"))?;
            let region = usize::try_from(input.u32()?).map_err(|_| Error::new("snapshot ashmem share region exceeds the address space"))?;
            if length == 0 {
                return bail("snapshot ashmem share length zero is not a mapping");
            }
            if base.checked_add(length as u64).is_none() {
                return bail("snapshot ashmem share range wraps around");
            }
            if region >= crate::emu::device::MAX_ASHMEM_REGIONS {
                return bail(format!("snapshot ashmem share region {region} is outside the bounded region table"));
            }
            if ashmem_shares.iter().any(|share: &AshmemShare| share.region == region) {
                return bail(format!("snapshot repeats a shared mapping for ashmem region {region}"));
            }
            ashmem_shares.push(AshmemShare { base, length, region });
        }
        let count = usize::try_from(input.u32()?).map_err(|_| Error::new("snapshot thread count exceeds the address space"))?;
        if count > crate::emu::snapshot::MAX_SNAPSHOT_THREADS {
            return bail(format!(
                "snapshot thread count {count} exceeds the {}-thread limit",
                crate::emu::snapshot::MAX_SNAPSHOT_THREADS
            ));
        }
        let mut threads = BTreeMap::new();
        for _ in 0..count {
            let tid = input.u64()?;
            if tid == 0 {
                return bail("snapshot thread id zero is not a Linux task");
            }
            if threads.contains_key(&tid) {
                return bail(format!("snapshot repeats thread id {tid}"));
            }
            let regs = Registers::decode(input)?;
            let status = match input.u8()? {
                0 => ThreadStatus::Runnable,
                1 => ThreadStatus::WaitingFutex {
                    address: input.u64()?,
                    bitset: input.u32()?,
                },
                value => return bail(format!("snapshot thread status {value} is unknown")),
            };
            let clear_child_tid = input.u64()?;
            let encoded_comm = input.bytes()?;
            if encoded_comm.len() != 16 {
                return bail(format!(
                    "snapshot thread comm length {} is not the 16-byte Linux comm",
                    encoded_comm.len()
                ));
            }
            let mut comm = [0u8; 16];
            comm.copy_from_slice(&encoded_comm);
            let dumpable = input.boolean()?;
            let no_new_privs = input.boolean()?;
            let alt_base = input.u64()?;
            let alt_size = input.u64()?;
            let alt_flags = input.u64()?;
            threads.insert(
                tid,
                Thread {
                    regs,
                    status,
                    clear_child_tid,
                    comm,
                    dumpable,
                    no_new_privs,
                    alt_stack: AltStack {
                        base: alt_base,
                        size: alt_size,
                        flags: alt_flags,
                    },
                },
            );
        }
        let state = Self {
            brk,
            next_mmap,
            threads,
            current,
            next_tid,
            vtime_ns,
            rng,
            framebuffer_shares,
            ashmem_shares,
        };
        state.validate_decoded_threads()?;
        Ok(state)
    }

    /// Fails closed when a decoded thread table is incoherent: an empty table has no current thread, a nonempty
    /// table must name a live current thread, and the next task id must not collide with an existing one.
    fn validate_decoded_threads(&self) -> Result<()> {
        if self.threads.is_empty() {
            if self.current != 0 {
                return bail(format!("snapshot names current thread {} with no threads", self.current));
            }
            return Ok(());
        }
        if !self.threads.contains_key(&self.current) {
            return bail(format!("snapshot current thread {} is not in the thread table", self.current));
        }
        if self.next_tid == 0 {
            return bail("snapshot next task id zero is not a Linux task");
        }
        if self.threads.contains_key(&self.next_tid) {
            return bail(format!("snapshot next task id {} collides with a live thread", self.next_tid));
        }
        Ok(())
    }

    fn next_runnable(&self, after: u64) -> Option<u64> {
        let mut wrapped = None;
        for (tid, thread) in &self.threads {
            if thread.status == ThreadStatus::Runnable {
                if *tid > after {
                    return Some(*tid);
                }
                if wrapped.is_none() {
                    wrapped = Some(*tid);
                }
            }
        }
        wrapped
    }

    fn save_current(&mut self, machine: &Machine) {
        if let Some(thread) = self.threads.get_mut(&self.current) {
            thread.regs = machine.regs.clone();
        }
    }

    fn switch_to(&mut self, machine: &mut Machine, tid: u64) {
        self.save_current(machine);
        self.current = tid;
        if let Some(thread) = self.threads.get(&tid) {
            machine.regs = thread.regs.clone();
            machine.regs.exclusive = None;
        }
    }

    /// Round-robin preemption at the end of a time slice. The reservation is dropped by `switch_to`.
    pub(crate) fn rotate(&mut self, machine: &mut Machine) -> bool {
        match self.next_runnable(self.current) {
            Some(next) if next != self.current => {
                self.switch_to(machine, next);
                true
            }
            _ => false,
        }
    }

    fn park_current(&mut self, machine: &mut Machine, status: ThreadStatus) -> Result<()> {
        if let Some(thread) = self.threads.get_mut(&self.current) {
            thread.regs = machine.regs.clone();
            thread.status = status;
        }
        let Some(next) = self.next_runnable(self.current) else {
            return bail("all guest threads are blocked on a futex (deadlock)");
        };
        self.current = next;
        if let Some(thread) = self.threads.get(&next) {
            machine.regs = thread.regs.clone();
            machine.regs.exclusive = None;
        }
        Ok(())
    }

    fn wake_futex(&mut self, address: u64, count: u32, bitset: u32) -> u32 {
        if bitset == 0 {
            return 0;
        }
        let mut woken = 0;
        for thread in self.threads.values_mut() {
            if woken >= count {
                break;
            }
            if let ThreadStatus::WaitingFutex {
                address: wait,
                bitset: mask,
            } = thread.status
            {
                if wait == address && mask & bitset != 0 {
                    thread.status = ThreadStatus::Runnable;
                    woken += 1;
                }
            }
        }
        woken
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exit {
    pub code: i32,
    pub steps: u64,
}

/// Runs until the guest exits. Threads are scheduled cooperatively in fixed 512-instruction slices so even a guest
/// without syscalls cannot starve its siblings. The step budget is global, not per thread.
pub fn run<H: Host>(machine: &mut Machine, host: &mut H, state: &mut LinuxState, max_steps: u64) -> Result<Exit> {
    if max_steps == 0 {
        return bail("guest step budget must be greater than zero");
    }
    state.ensure_threads(machine);
    let mut total = 0u64;
    loop {
        let remaining = max_steps - total;
        let slice = remaining.min(TIME_SLICE);
        let (steps, stop) = machine.run(slice)?;
        total += steps;
        if stop == Stop::StepLimit {
            if total >= max_steps {
                return bail(format!("guest exceeded its {max_steps}-step budget"));
            }
            state.rotate(machine);
            continue;
        }
        if let Some(code) = handle_syscall(machine, host, state)? {
            return Ok(Exit { code, steps: total });
        }
    }
}

/// Services the SVC the machine just stopped on. Returns `Some(exit_code)` for the final process exit. A syscall
/// that blocks or terminates a thread resumes a different thread's register set in `machine` before returning.
pub fn handle_syscall<H: Host>(machine: &mut Machine, host: &mut H, state: &mut LinuxState) -> Result<Option<i32>> {
    state.ensure_threads(machine);
    let number = machine.regs.x(8);
    let arg = |index: u8| machine.regs.x(index);
    match number {
        NR_EXIT | NR_EXIT_GROUP => {
            let code = arg(0) as i32;
            sync_framebuffer_shares(machine, state)?;
            sync_ashmem_shares(machine, state)?;
            if number == NR_EXIT_GROUP || state.threads.len() <= 1 {
                return Ok(Some(code));
            }
            let current = state.current;
            let clear_child_tid = state.threads.get(&current).map(|thread| thread.clear_child_tid).unwrap_or(0);
            state.threads.remove(&current);
            if clear_child_tid != 0 {
                let _ = machine.mem.write_u32(clear_child_tid, 0);
                state.wake_futex(clear_child_tid, u32::MAX, u32::MAX);
            }
            if state.threads.is_empty() {
                return Ok(Some(code));
            }
            let Some(next) = state.next_runnable(current) else {
                return bail("all remaining guest threads are blocked after a thread exit");
            };
            state.current = next;
            if let Some(thread) = state.threads.get(&next) {
                machine.regs = thread.regs.clone();
                machine.regs.exclusive = None;
            }
            return Ok(None);
        }
        NR_GETTID => machine.regs.set_x(0, state.current),
        NR_SET_TID_ADDRESS => {
            let address = arg(0);
            if let Some(thread) = state.threads.get_mut(&state.current) {
                thread.clear_child_tid = address;
            }
            machine.regs.set_x(0, state.current);
        }
        NR_SET_ROBUST_LIST => machine.regs.set_x(0, 0),
        NR_RSEQ => machine.regs.set_x(0, (-ENOSYS) as u64),
        NR_SCHED_YIELD => {
            machine.regs.set_x(0, 0);
            state.rotate(machine);
            return Ok(None);
        }
        NR_CLONE => {
            let flags = arg(0);
            let stack = arg(1);
            let parent_tid = arg(2);
            let tls = arg(3);
            let child_tid = arg(4);
            let result = if flags & CLONE_VM == 0 {
                -ENOSYS // only threads share the single address space; fork is not supported
            } else if stack == 0 || stack & 0xF != 0 {
                -EINVAL
            } else {
                let tid = state.next_tid;
                let mut child = machine.regs.clone();
                child.set_x(0, 0);
                child.sp = stack;
                if flags & CLONE_SETTLS != 0 {
                    child.tpidr = tls;
                }
                child.exclusive = None;
                let mut failure = None;
                let mut clear_child_tid = 0;
                if flags & CLONE_CHILD_SETTID != 0 && child_tid != 0 {
                    if machine.mem.write_u32(child_tid, tid as u32).is_err() {
                        failure = Some(-EFAULT);
                    } else {
                        clear_child_tid = child_tid;
                    }
                }
                if failure.is_none() && flags & CLONE_CHILD_CLEARTID != 0 {
                    clear_child_tid = child_tid;
                }
                if failure.is_none()
                    && flags & CLONE_PARENT_SETTID != 0
                    && parent_tid != 0
                    && machine.mem.write_u32(parent_tid, tid as u32).is_err()
                {
                    failure = Some(-EFAULT);
                }
                match failure {
                    Some(error) => error,
                    None => {
                        state.next_tid += 1;
                        state.threads.insert(
                            tid,
                            Thread {
                                regs: child,
                                status: ThreadStatus::Runnable,
                                clear_child_tid,
                                comm: [0; 16],
                                dumpable: true,
                                no_new_privs: false,
                                alt_stack: AltStack::default(),
                            },
                        );
                        tid as i64
                    }
                }
            };
            machine.regs.set_x(0, result as u64);
        }
        NR_FUTEX => {
            let address = arg(0);
            let op = arg(1);
            let value = arg(2);
            let val3 = arg(5);
            let command = op & 0x7F;
            if address & 3 != 0 {
                machine.regs.set_x(0, (-EINVAL) as u64);
            } else if command == 0 || command == 9 {
                let bitset = if command == 9 { val3 as u32 } else { u32::MAX };
                if command == 9 && bitset == 0 {
                    machine.regs.set_x(0, (-EINVAL) as u64);
                } else {
                    let result = match machine.mem.read_u32(address) {
                        Err(_) => -EFAULT,
                        Ok(observed) if observed != value as u32 => -EAGAIN,
                        Ok(_) => {
                            machine.regs.set_x(0, 0); // resumed threads return 0 from futex
                            state.park_current(machine, ThreadStatus::WaitingFutex { address, bitset })?;
                            return Ok(None);
                        }
                    };
                    machine.regs.set_x(0, result as u64);
                }
            } else if command == 1 || command == 10 {
                let bitset = if command == 10 { val3 as u32 } else { u32::MAX };
                if command == 10 && bitset == 0 {
                    machine.regs.set_x(0, (-EINVAL) as u64);
                } else {
                    let count = value.min(u32::MAX as u64) as u32;
                    let woken = state.wake_futex(address, count, bitset);
                    machine.regs.set_x(0, woken as u64);
                }
            } else {
                machine.regs.set_x(0, (-ENOSYS) as u64);
            }
        }
        NR_MPROTECT => {
            let result = match machine.mem.protect(arg(0), arg(1), (arg(2) & 7) as u8) {
                Ok(()) => 0,
                Err(_) => -ENOMEM,
            };
            machine.regs.set_x(0, result as u64);
        }
        NR_MADVISE => machine.regs.set_x(0, 0),
        NR_CLOCK_GETTIME => {
            let pointer = arg(1);
            let seconds = state.vtime_ns / 1_000_000_000;
            let nanoseconds = state.vtime_ns % 1_000_000_000;
            state.vtime_ns += 1_000_000;
            let result = match machine
                .mem
                .write_u64(pointer, seconds)
                .and_then(|_| machine.mem.write_u64(pointer.wrapping_add(8), nanoseconds))
            {
                Ok(()) => 0,
                Err(_) => -EFAULT,
            };
            machine.regs.set_x(0, result as u64);
        }
        NR_CLOCK_GETRES => {
            let pointer = arg(1);
            let result = match machine
                .mem
                .write_u64(pointer, 0)
                .and_then(|_| machine.mem.write_u64(pointer.wrapping_add(8), 1))
            {
                Ok(()) => 0,
                Err(_) => -EFAULT,
            };
            machine.regs.set_x(0, result as u64);
        }
        NR_NANOSLEEP | NR_CLOCK_NANOSLEEP => {
            let remaining = if number == NR_NANOSLEEP { arg(1) } else { arg(3) };
            if remaining != 0 {
                let _ = machine.mem.write_u64(remaining, 0);
                let _ = machine.mem.write_u64(remaining.wrapping_add(8), 0);
            }
            machine.regs.set_x(0, 0);
        }
        NR_RT_SIGACTION => {
            let old = arg(2);
            let result = if old != 0 {
                let zeros = [0u8; 32];
                match machine.mem.write(old, &zeros) {
                    Ok(()) => 0,
                    Err(_) => -EFAULT,
                }
            } else {
                0
            };
            machine.regs.set_x(0, result as u64);
        }
        NR_RT_SIGPROCMASK => {
            let old = arg(2);
            let result = if old != 0 {
                match machine.mem.write(old, &[0u8; 8]) {
                    Ok(()) => 0,
                    Err(_) => -EFAULT,
                }
            } else {
                0
            };
            machine.regs.set_x(0, result as u64);
        }
        NR_PRLIMIT64 => {
            let old = arg(3);
            let result = if old != 0 {
                let (current, maximum) = if arg(1) == 3 {
                    (8 * 1024 * 1024u64, 8 * 1024 * 1024u64)
                } else {
                    (1024, 4096)
                };
                match machine
                    .mem
                    .write_u64(old, current)
                    .and_then(|_| machine.mem.write_u64(old.wrapping_add(8), maximum))
                {
                    Ok(()) => 0,
                    Err(_) => -EFAULT,
                }
            } else {
                0
            };
            machine.regs.set_x(0, result as u64);
        }
        NR_GETRANDOM => {
            let pointer = arg(0);
            let length = arg(1);
            let result = if length > 1024 * 1024 {
                -EINVAL
            } else {
                let mut bytes = vec![0u8; length as usize];
                for byte in &mut bytes {
                    state.rng ^= state.rng << 13;
                    state.rng ^= state.rng >> 7;
                    state.rng ^= state.rng << 17;
                    *byte = state.rng as u8;
                }
                match machine.mem.write(pointer, &bytes) {
                    Ok(()) => length as i64,
                    Err(_) => -EFAULT,
                }
            };
            machine.regs.set_x(0, result as u64);
        }
        NR_GETPID => machine.regs.set_x(0, 1), // the guest is its own init in this single-process machine
        NR_WRITE => {
            let (fd, address, count) = (arg(0), arg(1), arg(2).min(MAX_IO));
            let mut buffer = vec![0u8; count as usize];
            let result = match machine.mem.read(address, &mut buffer) {
                Ok(()) => device_write(machine, host, state, fd, &buffer),
                Err(_) => -EFAULT,
            };
            machine.regs.set_x(0, result as u64);
        }
        NR_READ => {
            let (fd, address, count) = (arg(0), arg(1), arg(2).min(MAX_IO));
            let mut buffer = vec![0u8; count as usize];
            let result = device_read(machine, host, state, fd, &mut buffer);
            if result >= 0 {
                match machine.mem.write(address, &buffer[..result as usize]) {
                    Ok(()) => machine.regs.set_x(0, result as u64),
                    Err(_) => machine.regs.set_x(0, (-EFAULT) as u64),
                }
            } else {
                machine.regs.set_x(0, result as u64);
            }
        }
        NR_WRITEV => {
            let result = writev(machine, host, state, arg(0), arg(1), arg(2));
            machine.regs.set_x(0, result as u64);
        }
        NR_READV => {
            let result = readv(machine, host, state, arg(0), arg(1), arg(2));
            machine.regs.set_x(0, result as u64);
        }
        NR_LSEEK => {
            let result = lseek(machine, host, arg(0), arg(1), arg(2));
            machine.regs.set_x(0, result);
        }
        NR_PREAD64 => {
            let (fd, address, count, offset) = (arg(0), arg(1), arg(2).min(MAX_IO), arg(3));
            if host.device_entry(fd).is_some_and(|entry| entry.kind() == DeviceKind::Memfd) {
                // A memfd carries FMODE_PREAD in the kernel, so pread reads at the offset without moving the lease.
                let region = host.device_entry(fd).and_then(|entry| entry.region()).unwrap_or(0) as u64;
                let mut buffer = vec![0u8; count as usize];
                let result = machine.devices.memfd_read(region, offset, &mut buffer) as i64;
                if result > 0 {
                    match machine.mem.write(address, &buffer[..result as usize]) {
                        Ok(()) => machine.regs.set_x(0, result as u64),
                        Err(_) => machine.regs.set_x(0, (-EFAULT) as u64),
                    }
                } else {
                    machine.regs.set_x(0, result as u64);
                }
            } else if host.device_entry(fd).is_some() {
                // A device descriptor has no file position, so pread fails with ESPIPE instead of falling
                // back to the host.
                machine.regs.set_x(0, (-ESPIPE) as u64);
            } else {
                let mut buffer = vec![0u8; count as usize];
                let result = host.read_at(fd, offset, &mut buffer);
                if result >= 0 {
                    match machine.mem.write(address, &buffer[..result as usize]) {
                        Ok(()) => machine.regs.set_x(0, result as u64),
                        Err(_) => machine.regs.set_x(0, (-EFAULT) as u64),
                    }
                } else {
                    machine.regs.set_x(0, result as u64);
                }
            }
        }
        NR_OPENAT => {
            let mut result = match machine.mem.read_c_string(arg(1), 4096) {
                Ok(path) => host.openat(arg(0) as i64, &path, arg(2)),
                Err(_) => -EFAULT,
            };
            if result >= 0 {
                if let Some(entry) = host.device_entry(result as u64) {
                    if entry.kind() == DeviceKind::Ashmem {
                        if let Some(region) = entry.region() {
                            if machine.devices.ensure_ashmem_region(region).is_err() {
                                let _ = host.close(result as u64);
                                result = -ENOMEM;
                            }
                        }
                    }
                }
            }
            machine.regs.set_x(0, result as u64);
        }
        NR_EVENTFD2 => {
            let result = host.create_eventfd(arg(0), arg(1));
            machine.regs.set_x(0, result as u64);
        }
        NR_EPOLL_CREATE1 => {
            let result = if epoll_create_flags(arg(0)).is_err() {
                -EINVAL
            } else {
                let fd = host.create_epfd();
                if fd >= 0 {
                    let region = host.device_entry(fd as u64).and_then(|entry| entry.region()).unwrap_or(0) as u64;
                    if machine.devices.ensure_epoll(region).is_err() {
                        host.close(fd as u64); // the instance was never created, so the lease goes back
                        -ENOSPC
                    } else {
                        fd
                    }
                } else {
                    fd
                }
            };
            machine.regs.set_x(0, result as u64);
        }
        NR_EPOLL_CTL => {
            let result = epoll_ctl(machine, host, arg(0), arg(1), arg(2), arg(3))?;
            machine.regs.set_x(0, result as u64);
        }
        NR_EPOLL_PWAIT => {
            let result = epoll_pwait(
                machine,
                host,
                &EpollWait {
                    epfd: arg(0),
                    events: arg(1),
                    maxevents: arg(2),
                    timeout: arg(3),
                    sigmask: arg(4),
                    sigsetsize: arg(5),
                },
            )?;
            machine.regs.set_x(0, result as u64);
        }
        NR_INOTIFY_INIT1 => {
            let result = host.create_inotify(arg(0));
            machine.regs.set_x(0, result as u64);
        }
        NR_INOTIFY_ADD_WATCH => {
            let result = add_watch_request(machine, host, arg(0), arg(1), arg(2) as u32);
            machine.regs.set_x(0, result as u64);
        }
        NR_INOTIFY_RM_WATCH => {
            let result = if host.fd_kind(arg(0)) == FdKind::Missing {
                -EBADF
            } else {
                host.inotify_rm_watch(arg(0), arg(1))
            };
            machine.regs.set_x(0, result as u64);
        }
        NR_MEMFD_CREATE => {
            let result = memfd_create(machine, host, arg(0), arg(1) as u32);
            machine.regs.set_x(0, result as u64);
        }
        NR_IOCTL => {
            let result = ioctl(machine, host, state, arg(0), arg(1), arg(2));
            machine.regs.set_x(0, result as u64);
        }
        NR_CLOSE => {
            let result = host.close(arg(0));
            machine.regs.set_x(0, result as u64);
        }
        NR_FSTAT => {
            let result = write_stat(machine, host, arg(0), arg(1));
            machine.regs.set_x(0, result);
        }
        NR_BRK => {
            let requested = arg(0);
            if requested != 0 {
                if requested > state.brk {
                    // Growth maps fresh read/write pages so the new heap is actually usable.
                    machine.mem.map(state.brk, requested - state.brk, READ | WRITE)?;
                }
                state.brk = requested;
            }
            machine.regs.set_x(0, state.brk);
        }
        NR_MMAP => {
            let result = mmap(machine, host, state, [arg(0), arg(1), arg(2), arg(3), arg(4), arg(5)]);
            machine.regs.set_x(0, result);
        }
        NR_MUNMAP => {
            // The bounded E6 surface releases a live share only for an exact base+length unmap; a partial unmap or
            // MAP_FIXED overlap can leave a share whose window is gone, so it is treated as a documented limit.
            let address = arg(0);
            let length_argument = arg(1);
            let length = usize::try_from(length_argument).unwrap_or(0);
            if length != 0 && state.has_framebuffer_share(address, length) {
                sync_framebuffer_shares(machine, state)?;
                state.release_framebuffer_share(address, length);
            }
            if length != 0 && state.has_ashmem_share(address, length) {
                sync_ashmem_shares(machine, state)?;
                state.release_ashmem_share(address, length);
            }
            machine.mem.unmap(address, length_argument)?;
            machine.regs.set_x(0, 0);
        }
        NR_PRCTL => {
            let result = prctl(machine, state, arg(0), [arg(1), arg(2), arg(3), arg(4)]);
            machine.regs.set_x(0, result as u64);
        }
        NR_SIGALTSTACK => {
            let result = sigaltstack(machine, state, arg(0), arg(1));
            machine.regs.set_x(0, result as u64);
        }
        NR_UNAME => {
            let result = uname(machine, arg(0))?;
            machine.regs.set_x(0, result as u64);
        }
        NR_GETRUSAGE => {
            let result = getrusage(machine, state, arg(0), arg(1))?;
            machine.regs.set_x(0, result as u64);
        }
        _ => machine.regs.set_x(0, (-ENOSYS) as u64),
    }
    Ok(None)
}

/// Repositions a descriptor. Device leases seek in signed byte offsets: a console has no seek position (ESPIPE) and
/// a framebuffer seeks over its mapped length with a target past the end clamped to that length, a documented device
/// simplification since a lease has no file size to grow into. Host-backed regular files seek through the host's own
/// position and may move past the end (POSIX), while stdio streams have no position (ESPIPE). Valid `whence` values
/// are 0 (SEEK_SET, from byte zero), 1 (SEEK_CUR, from the current position), and 2 (SEEK_END, from the length);
/// anything else is EINVAL, as is a negative target. The stored offset only moves on success.
fn lseek<H: Host>(machine: &mut Machine, host: &mut H, fd: u64, offset: u64, whence: u64) -> u64 {
    let Some(entry) = host.device_entry(fd) else {
        return match host.fd_kind(fd) {
            FdKind::Missing => (-EBADF) as u64,
            _ => host.seek(fd, offset as i64, whence) as u64,
        };
    };
    match entry.kind() {
        // The kernel attaches noop_llseek to an eventfd, so a seek reports the unchanged position instead of ESPIPE.
        DeviceKind::EventFd => 0,
        // An epoll instance has no llseek at all, so the kernel answers ESPIPE for a seek on it.
        DeviceKind::Epoll => (-ESPIPE) as u64,
        // An inotify instance carries events, and the kernel attaches noop_llseek to it.
        DeviceKind::Inotify => 0,
        // A memfd is a shmem file, so the kernel's generic llseek lets it move anywhere from the start of the file.
        DeviceKind::Memfd => {
            let requested = offset as i64; // off_t is signed in the syscall ABI; u64 bits are two's-complement
            let base: i128 = match whence {
                0 => 0,
                1 => i64::try_from(entry.offset()).unwrap_or(0).into(),
                2 => i64::try_from(machine.devices.memfd(entry.region().unwrap_or(0) as u64).size())
                    .unwrap_or(0)
                    .into(),
                _ => return (-EINVAL) as u64,
            };
            let target = base + i128::from(requested);
            if target < 0 {
                return (-EINVAL) as u64;
            }
            let Ok(result) = u64::try_from(target) else {
                return (-EINVAL) as u64;
            };
            host.set_device_offset(fd, result);
            result
        }
        DeviceKind::Console | DeviceKind::Properties | DeviceKind::Input | DeviceKind::Binder | DeviceKind::PropertyService => {
            (-ESPIPE) as u64
        }
        DeviceKind::Ashmem => {
            let length = match i64::try_from(machine.devices.ashmem_region(entry.region().unwrap_or(0)).size()) {
                Ok(length) => length,
                Err(_) => return (-EINVAL) as u64,
            };
            if length == 0 {
                return (-EINVAL) as u64; // ashmem_llseek rejects a zero-size region
            }
            let requested = offset as i64; // off_t is signed in the syscall ABI; u64 bits are two's-complement
            let base: i128 = match whence {
                0 => 0,
                1 => i64::try_from(entry.offset()).unwrap_or(length).into(),
                2 => length.into(),
                _ => return (-EINVAL) as u64,
            };
            let target = base + i128::from(requested);
            if target < 0 || target > i128::from(length) {
                return (-EINVAL) as u64;
            }
            let Ok(result) = u64::try_from(target) else {
                return (-EINVAL) as u64;
            };
            host.set_device_offset(fd, result);
            result
        }
        DeviceKind::Framebuffer => {
            let length = match i64::try_from(machine.devices.framebuffer.bytes().len()) {
                Ok(length) => length,
                Err(_) => return (-EINVAL) as u64,
            };
            let requested = offset as i64; // off_t is signed in the syscall ABI; u64 bits are two's-complement
            let base: i128 = match whence {
                0 => 0,                                                      // SEEK_SET
                1 => i64::try_from(entry.offset()).unwrap_or(length).into(), // SEEK_CUR
                2 => length.into(),                                          // SEEK_END
                _ => return (-EINVAL) as u64,
            };
            let target = base + i128::from(requested);
            if target < 0 {
                return (-EINVAL) as u64;
            }
            let target = target.min(i128::from(length));
            let Ok(result) = u64::try_from(target) else {
                return (-EINVAL) as u64;
            };
            host.set_device_offset(fd, result);
            result
        }
    }
}

/// Writes through a device descriptor when the fd holds a device lease, otherwise through the host. A console
/// write past the UART byte limit returns ENOSPC; a framebuffer transfer reports a bounded error too.
fn device_write<H: Host>(machine: &mut Machine, host: &mut H, state: &LinuxState, fd: u64, bytes: &[u8]) -> i64 {
    let Some(entry) = host.device_entry(fd) else {
        return host.write(fd, bytes);
    };
    if entry.kind() == DeviceKind::Inotify {
        return -EINVAL; // the kernel gives an inotify file no write operation at all
    }
    if !entry.allows_write() {
        return -EBADF; // a descriptor opened without write access cannot transfer bytes
    }
    if entry.kind() == DeviceKind::EventFd {
        return host.eventfd_write(fd, bytes);
    }
    if entry.kind() == DeviceKind::Epoll {
        return -EINVAL; // an epoll instance carries event records, not stream data
    }
    if entry.kind() == DeviceKind::Memfd {
        // A memfd write reports the kernel's own errno for a request past the bound instead of a generic failure.
        let region = entry.region().unwrap_or(0) as u64;
        return match machine.devices.memfd_write(region, entry.offset(), bytes) {
            Ok(count) => {
                let offset = match entry.offset().checked_add(count as u64) {
                    Some(offset) => offset,
                    None => return -EINVAL,
                };
                host.set_device_offset(fd, offset);
                count as i64
            }
            Err(errno) => errno,
        };
    }
    if entry.kind() == DeviceKind::Framebuffer && sync_framebuffer_shares(machine, state).is_err() {
        return -EFAULT;
    }
    match machine.devices.write(&entry, bytes) {
        Ok(transfer) => {
            if entry.kind() == DeviceKind::Framebuffer && push_framebuffer_shares(machine, state).is_err() {
                return -EFAULT;
            }
            host.set_device_offset(fd, transfer.offset());
            transfer.count() as i64
        }
        Err(_) => -ENOSPC,
    }
}

/// Reads through a device descriptor when the fd holds a device lease, otherwise through the host. Console reads drain
/// scripted input; framebuffer reads clip to the remaining bytes and advance the descriptor offset.
fn device_read<H: Host>(machine: &mut Machine, host: &mut H, state: &LinuxState, fd: u64, buffer: &mut [u8]) -> i64 {
    let Some(entry) = host.device_entry(fd) else {
        return host.read(fd, buffer);
    };
    if entry.kind() == DeviceKind::Inotify {
        return host.inotify_read(fd, buffer);
    }
    if !entry.allows_read() {
        return -EBADF; // a descriptor opened without read access cannot receive bytes
    }
    if entry.kind() == DeviceKind::EventFd {
        return host.eventfd_read(fd, buffer);
    }
    if entry.kind() == DeviceKind::Epoll {
        return -EINVAL; // an epoll instance carries event records, not stream data
    }
    if entry.kind() == DeviceKind::Framebuffer && sync_framebuffer_shares(machine, state).is_err() {
        return -EFAULT;
    }
    if entry.kind() == DeviceKind::Ashmem && sync_ashmem_shares(machine, state).is_err() {
        return -EFAULT;
    }
    match machine.devices.read(&entry, buffer) {
        Ok(transfer) => {
            host.set_device_offset(fd, transfer.offset());
            transfer.count() as i64
        }
        Err(_) => -EIO,
    }
}

fn writev<H: Host>(machine: &mut Machine, host: &mut H, state: &LinuxState, fd: u64, iov: u64, count: u64) -> i64 {
    if count > 1024 {
        return -EINVAL;
    }
    let mut total = 0i64;
    for index in 0..count {
        let entry = iov + index * 16;
        let (Ok(address), Ok(length)) = (machine.mem.read_u64(entry), machine.mem.read_u64(entry + 8)) else {
            return if total > 0 { total } else { -EFAULT };
        };
        if length > MAX_IO || total + length as i64 > MAX_IO as i64 {
            return -EINVAL;
        }
        let mut buffer = vec![0u8; length as usize];
        if machine.mem.read(address, &mut buffer).is_err() {
            return if total > 0 { total } else { -EFAULT };
        }
        let result = device_write(machine, host, state, fd, &buffer);
        if result < 0 {
            return if total > 0 { total } else { result };
        }
        total += result;
        if result as u64 != length {
            break;
        }
    }
    total
}

fn readv<H: Host>(machine: &mut Machine, host: &mut H, state: &LinuxState, fd: u64, iov: u64, count: u64) -> i64 {
    if count > 1024 {
        return -EINVAL;
    }
    let mut total = 0i64;
    for index in 0..count {
        let entry = iov + index * 16;
        let (Ok(address), Ok(length)) = (machine.mem.read_u64(entry), machine.mem.read_u64(entry + 8)) else {
            return if total > 0 { total } else { -EFAULT };
        };
        if length > MAX_IO || total + length as i64 > MAX_IO as i64 {
            return -EINVAL;
        }
        let mut buffer = vec![0u8; length as usize];
        let result = device_read(machine, host, state, fd, &mut buffer);
        if result < 0 {
            return if total > 0 { total } else { result };
        }
        if machine.mem.write(address, &buffer[..result as usize]).is_err() {
            return if total > 0 { total } else { -EFAULT };
        }
        total += result;
        if result as u64 != length {
            break;
        }
    }
    total
}

fn write_stat<H: Host>(machine: &mut Machine, host: &mut H, fd: u64, address: u64) -> u64 {
    // asm-generic 64-bit struct stat: st_mode at 16 (u32), st_size at 48 (u64); the rest stays zero.
    let (mode, size) = match host.device_entry(fd) {
        // Every virtual device is a character device; the console has no size, the framebuffer reports its byte length.
        Some(entry) => {
            let size = match entry.kind() {
                DeviceKind::Console | DeviceKind::Properties | DeviceKind::Input | DeviceKind::Binder | DeviceKind::PropertyService => 0,
                DeviceKind::Framebuffer => machine.devices.framebuffer.bytes().len() as u64,
                DeviceKind::Ashmem => machine.devices.ashmem_region(entry.region().unwrap_or(0)).size(),
                // The kernel builds an eventfd on an anonymous inode, so it reports a regular file with an empty size.
                DeviceKind::EventFd | DeviceKind::Epoll | DeviceKind::Inotify => 0,
                DeviceKind::Memfd => machine.devices.memfd(entry.region().unwrap_or(0) as u64).size(),
            };
            let mode = if matches!(
                entry.kind(),
                DeviceKind::EventFd | DeviceKind::Epoll | DeviceKind::Inotify | DeviceKind::Memfd
            ) {
                0o100600u32
            } else {
                0o020620u32
            };
            (mode, size)
        }
        None => match host.fd_kind(fd) {
            FdKind::Missing => return (-EBADF) as u64,
            FdKind::Character => (0o020620u32, 0u64),
            FdKind::Regular(size) => (0o100644u32, size),
        },
    };
    let mut stat = [0u8; 128];
    stat[16..20].copy_from_slice(&mode.to_le_bytes());
    stat[48..56].copy_from_slice(&size.to_le_bytes());
    match machine.mem.write(address, &stat) {
        Ok(()) => 0,
        Err(_) => (-EFAULT) as u64,
    }
}

const MAP_SHARED: u64 = 1;
const MAP_PRIVATE: u64 = 2;
const MAP_FIXED: u64 = 0x10;
/// The bounded E6 framebuffer surface models one live shared window; overlapping concurrent windows are out of scope.
const MAX_FRAMEBUFFER_SHARES: usize = 1;
/// The bounded E6 ashmem surface permits one live shared window per region, up to the region limit.
const MAX_ASHMEM_SHARES: usize = crate::emu::device::MAX_ASHMEM_REGIONS;

const IOC_SIZE_MASK: u64 = 0x3fff_0000;
const IOC_READ: u64 = 2;
const EVDEV_IOCTL_TYPE: u64 = 0x45;
const EVDEV_BIT_TYPE_MASK: u64 = 0x1f;
const EVDEV_BIT_BASE_NR: u64 = 0x20;

/// Handles only the bounded virtual-device ioctl surface. Framebuffer descriptors expose screeninfo queries and a
/// strict `FBIOPUT_VSCREENINFO` that accepts only the current geometry plus an always-`EINVAL` `FBIOPAN_DISPLAY`,
/// input descriptors expose evdev identity/name/capability queries, ashmem descriptors expose name/size/protection
/// metadata, and devices without an ioctl surface report `ENOTTY` rather than leaking host ioctl behavior; an
/// unknown descriptor reports `EBADF`.
fn ioctl<H: Host>(machine: &mut Machine, host: &mut H, state: &LinuxState, fd: u64, request: u64, argument: u64) -> i64 {
    let Some(entry) = host.device_entry(fd) else {
        return match host.fd_kind(fd) {
            FdKind::Missing => -EBADF,
            _ => -ENOTTY,
        };
    };
    match entry.kind() {
        DeviceKind::Framebuffer => {
            if sync_framebuffer_shares(machine, state).is_err() {
                return -EFAULT;
            }
            framebuffer_ioctl(machine, request, argument)
        }
        DeviceKind::Input => input_ioctl(machine, request, argument),
        DeviceKind::Ashmem => ashmem_ioctl(machine, state, entry, request, argument),
        DeviceKind::Binder => binder_ioctl(machine, request, argument),
        DeviceKind::PropertyService => property_service_ioctl(machine, request, argument),
        DeviceKind::Console | DeviceKind::Properties | DeviceKind::EventFd | DeviceKind::Epoll | DeviceKind::Inotify => -ENOTTY,
        DeviceKind::Memfd => -ENOTTY, // a shmem file has no ioctl the kernel answers here
    }
}

fn framebuffer_ioctl(machine: &mut Machine, request: u64, argument: u64) -> i64 {
    if request == FBIOGET_VSCREENINFO {
        return write_screeninfo(machine, &machine.devices.framebuffer.var_screeninfo_bytes(), argument);
    }
    if request == FBIOGET_FSCREENINFO {
        return write_screeninfo(machine, &machine.devices.framebuffer.fix_screeninfo_bytes(), argument);
    }
    if request == FBIOPUT_VSCREENINFO {
        return framebuffer_set_var(machine, argument);
    }
    if request == FBIOPAN_DISPLAY {
        return framebuffer_pan_display(machine, argument);
    }
    -ENOTTY
}

fn write_screeninfo(machine: &mut Machine, bytes: &[u8], argument: u64) -> i64 {
    match machine.mem.write(argument, bytes) {
        Ok(()) => 0,
        Err(_) => -EFAULT,
    }
}

/// FBIOPUT_VSCREENINFO accepts only the geometry the virtual surface already reports. A driver without fb_check_var
/// would accept and normalize any var; this surface has no alternate mode and rejects instead of silently
/// reinterpreting, so a different var is EINVAL. `activate` participates in the exact comparison: only a byte-for-byte
/// match, including that field, is the kernel's no-op path. An accepted request copies the identical var back,
/// exactly like the kernel's copy_to_user, so a read-only buffer faults.
fn framebuffer_set_var(machine: &mut Machine, argument: u64) -> i64 {
    let current = machine.devices.framebuffer.var_screeninfo_bytes();
    let mut requested = [0u8; FB_VAR_SCREENINFO_SIZE];
    if machine.mem.read(argument, &mut requested).is_err() {
        return -EFAULT;
    }
    if requested != current {
        return -EINVAL;
    }
    match machine.mem.write(argument, &current) {
        Ok(()) => 0,
        Err(_) => -EFAULT,
    }
}

/// FBIOPAN_DISPLAY always fails with EINVAL: the kernel's fb_pan_display returns EINVAL when the driver has no pan
/// operation, and this virtual surface exposes no pan or wrap steps. The EFAULT check runs first because the kernel
/// copies the var from the guest before pan validation.
fn framebuffer_pan_display(machine: &mut Machine, argument: u64) -> i64 {
    let mut requested = [0u8; FB_VAR_SCREENINFO_SIZE];
    if machine.mem.read(argument, &mut requested).is_err() {
        return -EFAULT;
    }
    -EINVAL
}

/// One binder call argument: 48 bytes of pid, handle, code, reserved, transaction id, payload pointer, payload
/// length, and a reserved tail. Every byte of the declared ABI is read so a truncated struct faults with EFAULT.
struct BinderCall {
    pid: u32,
    handle: u32,
    code: u32,
    id: u64,
    payload_ptr: u64,
    payload_len: u64,
}

fn read_binder_call(machine: &Machine, argument: u64) -> std::result::Result<BinderCall, i64> {
    let pid = machine.mem.read_u32(argument).map_err(|_| -EFAULT)?;
    let handle = machine.mem.read_u32(argument + 4).map_err(|_| -EFAULT)?;
    let code = machine.mem.read_u32(argument + 8).map_err(|_| -EFAULT)?;
    let _reserved = machine.mem.read_u32(argument + 12).map_err(|_| -EFAULT)?;
    let id = machine.mem.read_u64(argument + 16).map_err(|_| -EFAULT)?;
    let payload_ptr = machine.mem.read_u64(argument + 24).map_err(|_| -EFAULT)?;
    let payload_len = machine.mem.read_u64(argument + 32).map_err(|_| -EFAULT)?;
    let _tail = machine.mem.read_u64(argument + 40).map_err(|_| -EFAULT)?;
    Ok(BinderCall {
        pid,
        handle,
        code,
        id,
        payload_ptr,
        payload_len,
    })
}

/// One binder drain argument: 16 bytes of pid, record cap, and output pointer. The whole struct is read before the
/// cap is inspected, so an unreadable output pointer field faults even when no record is requested.
fn read_binder_drain(machine: &Machine, argument: u64) -> std::result::Result<(u32, u32, u64), i64> {
    let pid = machine.mem.read_u32(argument).map_err(|_| -EFAULT)?;
    let max = machine.mem.read_u32(argument + 4).map_err(|_| -EFAULT)?;
    let out = machine.mem.read_u64(argument + 8).map_err(|_| -EFAULT)?;
    Ok((pid, max, out))
}

fn read_binder_payload(machine: &Machine, pointer: u64, length: u64, limit: usize) -> std::result::Result<Vec<u8>, i64> {
    if length > limit as u64 {
        return Err(-EINVAL);
    }
    let length = usize::try_from(length).map_err(|_| -EINVAL)?;
    let mut payload = vec![0u8; length];
    if length != 0 {
        machine.mem.read(pointer, &mut payload).map_err(|_| -EFAULT)?;
    }
    Ok(payload)
}

fn binder_write_transaction(
    machine: &mut Machine,
    transaction: &crate::binder::BinderTransaction,
    out: u64,
) -> std::result::Result<(), i64> {
    machine.mem.write_u64(out, transaction.id).map_err(|_| -EFAULT)?;
    machine.mem.write_u32(out + 8, transaction.from).map_err(|_| -EFAULT)?;
    machine.mem.write_u32(out + 12, transaction.to).map_err(|_| -EFAULT)?;
    machine.mem.write_u32(out + 16, transaction.handle).map_err(|_| -EFAULT)?;
    machine.mem.write_u32(out + 20, transaction.code).map_err(|_| -EFAULT)?;
    machine
        .mem
        .write_u32(out + 24, transaction.payload.len() as u32)
        .map_err(|_| -EFAULT)?;
    if !transaction.payload.is_empty() {
        machine.mem.write(out + 28, &transaction.payload).map_err(|_| -EFAULT)?;
    }
    Ok(())
}

fn binder_write_reply(machine: &mut Machine, reply: &crate::binder::BinderReply, out: u64) -> std::result::Result<(), i64> {
    machine.mem.write_u64(out, reply.id).map_err(|_| -EFAULT)?;
    machine.mem.write_u32(out + 8, reply.from).map_err(|_| -EFAULT)?;
    machine.mem.write_u32(out + 12, reply.to).map_err(|_| -EFAULT)?;
    machine.mem.write_u32(out + 16, reply.code).map_err(|_| -EFAULT)?;
    machine.mem.write_u32(out + 20, reply.payload.len() as u32).map_err(|_| -EFAULT)?;
    if !reply.payload.is_empty() {
        machine.mem.write(out + 24, &reply.payload).map_err(|_| -EFAULT)?;
    }
    Ok(())
}

fn binder_write_death(machine: &mut Machine, notification: &crate::binder::DeathNotification, out: u64) -> std::result::Result<(), i64> {
    machine.mem.write_u32(out, notification.to).map_err(|_| -EFAULT)?;
    machine.mem.write_u32(out + 4, notification.handle).map_err(|_| -EFAULT)?;
    machine
        .mem
        .write_u32(out + 8, notification.service.len() as u32)
        .map_err(|_| -EFAULT)?;
    if !notification.service.is_empty() {
        machine.mem.write(out + 12, notification.service.as_bytes()).map_err(|_| -EFAULT)?;
    }
    Ok(())
}

/// The bounded AArch64 `sigaltstack` surface. The 24-byte `stack_t` is read and written field by field so a bad
/// pointer is `EFAULT` rather than a zero-filled guess, the flag word is validated against the two flags Linux
/// accepts, and the recorded range is reported back verbatim to the next caller. This surface delivers no signals,
/// so no handler ever runs on the recorded stack; the request exists only so a guest can observe its own setting.
fn sigaltstack(machine: &mut Machine, state: &mut LinuxState, new: u64, old: u64) -> i64 {
    let mut alt_stack = state.threads.get(&state.current).map(|thread| thread.alt_stack).unwrap_or_default();
    if old != 0
        && (machine.mem.write_u64(old, alt_stack.base).is_err()
            || machine.mem.write_u32(old + 8, alt_stack.flags as u32).is_err()
            || machine.mem.write_u64(old + 16, alt_stack.size).is_err())
    {
        return -EFAULT;
    }
    if new != 0 {
        let Ok(base) = machine.mem.read_u64(new) else {
            return -EFAULT;
        };
        let Ok(flags) = machine.mem.read_u32(new + 8) else {
            return -EFAULT;
        };
        let Ok(size) = machine.mem.read_u64(new + 16) else {
            return -EFAULT;
        };
        let flags = u64::from(flags);
        if flags & !(SS_ONSTACK | SS_DISABLE) != 0 {
            return -EINVAL;
        }
        if flags & SS_DISABLE != 0 {
            // Linux disables the stack without inspecting the pointer or size in the same request.
            alt_stack = AltStack {
                base: 0,
                size: 0,
                flags: SS_DISABLE,
            };
        } else {
            if flags & SS_ONSTACK != 0 {
                return -EINVAL;
            }
            if size < MINSIGSTKSZ {
                return -ENOMEM;
            }
            alt_stack = AltStack { base, size, flags: 0 };
        }
    }
    if let Some(thread) = state.threads.get_mut(&state.current) {
        thread.alt_stack = alt_stack;
    }
    0
}

/// Fills one `uname` field with a NUL-padded value, refusing a value that would not fit so the constant set can never
/// silently truncate into a guest-visible lie.
fn write_utsname_field(field: &mut [u8], value: &str) -> Result<()> {
    let bytes = value.as_bytes();
    if bytes.len() > field.len() - 1 {
        return bail(format!(
            "utsname field is {} bytes, exceeding the {}-byte field",
            bytes.len(),
            field.len() - 1
        ));
    }
    field[..bytes.len()].copy_from_slice(bytes);
    field[bytes.len()] = 0;
    Ok(())
}

/// The bounded `getrusage` surface. The user time is the guest's own virtual time counter, so it measures the work
/// the interpreter performed for this guest; the system time and the page, signal, and context-switch counters are
/// zero because the interpreter has no host scheduler to attribute them to. `RUSAGE_CHILDREN` answers the same zeros,
/// since a bounded child that has not reported its usage has none to report.
fn getrusage(machine: &mut Machine, state: &LinuxState, who: u64, output: u64) -> Result<i64> {
    if who != RUSAGE_SELF && who != RUSAGE_CHILDREN {
        return Ok(-EINVAL);
    }
    let user_ns = if who == RUSAGE_SELF { state.vtime_ns } else { 0 };
    let mut buffer = [0u8; RUSAGE_TOTAL_BYTES];
    for (index, nanos) in [user_ns, 0].iter().enumerate() {
        let start = index * RUSAGE_TIMEVAL_BYTES;
        buffer[start..start + 8].copy_from_slice(&(nanos / 1_000_000_000).to_le_bytes());
        buffer[start + 8..start + 16].copy_from_slice(&(nanos % 1_000_000_000 / 1_000).to_le_bytes());
    }
    if machine.mem.write(output, &buffer).is_err() {
        return Ok(-EFAULT);
    }
    Ok(0)
}

/// The bounded `uname` surface. All six fields are produced deterministically, so a guest sees the same answer twice
/// and never a host machine name from the device running the interpreter. An unwritable buffer is `EFAULT`, and a
/// constant that would not fit its field is an error sentence rather than a silent truncation.
fn uname(machine: &mut Machine, argument: u64) -> Result<i64> {
    let fields = [
        UTSNAME_SYSTEM,
        UTSNAME_NODE,
        UTSNAME_RELEASE,
        UTSNAME_VERSION,
        UTSNAME_MACHINE,
        UTSNAME_DOMAIN,
    ];
    let mut buffer = [0u8; UTSNAME_TOTAL_BYTES];
    for (index, value) in fields.iter().enumerate() {
        let start = index * UTSNAME_FIELD_BYTES;
        let end = start + UTSNAME_FIELD_BYTES;
        write_utsname_field(&mut buffer[start..end], value)?;
    }
    if machine.mem.write(argument, &buffer).is_err() {
        return Ok(-EFAULT);
    }
    Ok(0)
}

/// The bounded AArch64 `prctl` surface. bionic needs three options in this build, and each is backed by state that a
/// snapshot round-trips: the 16-byte `comm`, the dumpable flag, and the one-way no-new-privileges flag. Options with no
/// interpreter-backed semantics (map names, seccomp, capability sets, timerslack, pdeath signals, subreaper) are
/// rejected instead of answered, because a fake success would let a guest believe a control it does not have.
fn prctl(machine: &mut Machine, state: &mut LinuxState, option: u64, values: [u64; 4]) -> i64 {
    let (a2, a3, a4, a5) = (values[0], values[1], values[2], values[3]);
    match option {
        PR_GET_DUMPABLE => {
            if a2 != 0 || a3 != 0 || a4 != 0 || a5 != 0 {
                return -EINVAL;
            }
            i64::from(state.threads.get(&state.current).is_some_and(|thread| thread.dumpable))
        }
        PR_SET_DUMPABLE => {
            if a2 > 1 {
                return -EINVAL;
            }
            if let Some(thread) = state.threads.get_mut(&state.current) {
                thread.dumpable = a2 == 1;
            }
            0
        }
        PR_GET_NO_NEW_PRIVS => {
            if a2 != 0 || a3 != 0 || a4 != 0 || a5 != 0 {
                return -EINVAL;
            }
            i64::from(state.threads.get(&state.current).is_some_and(|thread| thread.no_new_privs))
        }
        PR_SET_NO_NEW_PRIVS => {
            if a2 != 1 || a3 != 0 || a4 != 0 || a5 != 0 {
                return -EINVAL;
            }
            if let Some(thread) = state.threads.get_mut(&state.current) {
                thread.no_new_privs = true;
            }
            0
        }
        PR_SET_NAME => {
            let mut comm = [0u8; 16];
            if machine.mem.read(a2, &mut comm).is_err() {
                return -EFAULT;
            }
            if comm.iter().all(|byte| *byte != 0) {
                return -EINVAL;
            }
            if let Some(thread) = state.threads.get_mut(&state.current) {
                thread.comm = comm;
            }
            0
        }
        PR_GET_NAME => {
            if a2 == 0 || a3 != 0 || a4 != 0 || a5 != 0 {
                return -EINVAL;
            }
            let mut comm = [0u8; 16];
            if let Some(thread) = state.threads.get(&state.current) {
                comm = thread.comm;
            }
            match machine.mem.write(a2, &comm) {
                Ok(()) => 0,
                Err(_) => -EFAULT,
            }
        }
        PR_PAC_RESET_KEYS => {
            if a2 > PR_PAC_KEY_MASK {
                return -EINVAL;
            }
            0
        }
        PR_SET_TAGGED_ADDR_CTRL => {
            if a2 != 0 {
                return -EINVAL;
            }
            0
        }
        PR_GET_TAGGED_ADDR_CTRL => {
            if a2 != 0 || a3 != 0 || a4 != 0 || a5 != 0 {
                return -EINVAL;
            }
            0
        }
        _ => -EINVAL,
    }
}

/// Bounded guest binder adapter over [`crate::binder::BinderBroker`]. The adapter has its own small ioctl ABI rather
/// than claiming the complete kernel binder protocol: registration, lookup, transactions/replies, death links, and
/// one-record drain operations.
///
/// The adapter has **no fd-to-pid table**: the caller pid is read out of the 48-byte argument struct like every other
/// field, so a single descriptor can act as any pid and read or close another pid's queues. The kernel binder driver
/// keeps that mapping, so a per-descriptor owner table is the documented gap this surface must close before it may
/// claim process isolation.
/// Validates the flag word of `epoll_create1`. The kernel accepts only `EPOLL_CLOEXEC`.
pub fn epoll_create_flags(flags: u64) -> Result<()> {
    if flags & !crate::emu::device::EPOLL_CLOEXEC != 0 {
        return bail(format!("epoll create flags {flags:#x} are outside the EPOLL create flag set"));
    }
    Ok(())
}

/// Reads one 16-byte `struct epoll_event`, returning the u32 mask and the u64 data token. The whole record must be
/// readable so a truncated struct is `EFAULT` rather than a zero-filled guess.
fn read_epoll_event(machine: &mut Machine, argument: u64) -> Result<(u32, u64)> {
    let events = machine
        .mem
        .read_u32(argument)
        .map_err(|_| Error::new("epoll event mask is unreadable"))?;
    let data = machine
        .mem
        .read_u64(argument + crate::emu::device::EPOLL_EVENT_DATA_OFFSET as u64)
        .map_err(|_| Error::new("epoll event data is unreadable"))?;
    Ok((events, data))
}

/// The `epoll_ctl` validation and mutation table, following the kernel's `do_epoll_ctl_file` ordering: the event
/// record is read first for any op but `DEL`, then the descriptors, then the epoll-specific refusals, and only then
/// the opcode itself. Every request the bounded surface cannot honour is refused with the errno a guest can act on
/// instead of a faked success.
fn epoll_ctl<H: Host>(machine: &mut Machine, host: &mut H, epfd: u64, op: u64, fd: u64, event: u64) -> Result<i64> {
    // The kernel reads the record for every op other than DEL before it looks at the descriptors.
    let (events, data) = if op != crate::emu::device::EPOLL_CTL_DEL {
        match read_epoll_event(machine, event) {
            Ok((events, data)) => (events & !crate::emu::device::EPOLLWAKEUP, data),
            Err(_) => return Ok(-EFAULT),
        }
    } else {
        (0, 0)
    };
    let Some(ep_entry) = host.device_entry(epfd) else {
        return Ok(-EBADF);
    };
    if host.device_entry(fd).is_none() && host.fd_kind(fd) == FdKind::Missing {
        return Ok(-EBADF);
    }
    if ep_entry.kind() != DeviceKind::Epoll {
        return Ok(-EINVAL); // the descriptor must itself be an epoll instance
    }
    if epfd == fd {
        return Ok(-EINVAL); // the kernel refuses an epoll fd registered inside itself
    }
    if events & crate::emu::device::EPOLLEXCLUSIVE != 0 {
        // An exclusive wakeup queue is the one behaviour this surface does not implement.
        return Ok(-EINVAL);
    }
    if host.device_entry(fd).is_some_and(|entry| entry.kind() == DeviceKind::Epoll) {
        // Nested epoll dispatch is out of scope, so a nested registration is refused loudly.
        return Ok(-EINVAL);
    }
    if op != crate::emu::device::EPOLL_CTL_ADD && op != crate::emu::device::EPOLL_CTL_DEL && op != crate::emu::device::EPOLL_CTL_MOD {
        return Ok(-EINVAL);
    }
    let region = ep_entry
        .region()
        .ok_or_else(|| Error::new("an epoll descriptor must carry an instance region"))?;
    let state = machine.devices.epoll_mut(region as u64);
    match op {
        crate::emu::device::EPOLL_CTL_ADD => {
            if state.interest(fd).is_some() {
                return Ok(-EEXIST);
            }
            match state.add(fd, events, data) {
                Ok(()) => Ok(0),
                Err(_) => Ok(-ENOSPC),
            }
        }
        crate::emu::device::EPOLL_CTL_DEL => {
            if state.remove(fd) {
                Ok(0)
            } else {
                Ok(-ENOENT)
            }
        }
        _ => match state.interest_mut(fd) {
            Some(interest) => {
                interest.arm(events, data); // a MOD request re-arms a disarmed one-shot interest
                Ok(0)
            }
            None => Ok(-ENOENT),
        },
    }
}

/// Returns `true` when the whole `[address, address + length)` range is writable, which is the `access_ok`
/// pre-flight `epoll_pwait` performs before it copies a single record.
fn guest_range_writable(machine: &Machine, address: u64, length: u64) -> bool {
    let mut cursor = address;
    let end = address.wrapping_add(length);
    while cursor < end {
        let page = crate::emu::memory::PAGE_SIZE;
        let mut page_end = (cursor & !(page - 1)) + page;
        if page_end > end {
            page_end = end;
        }
        if !machine.mem.is_mapped(cursor, WRITE) {
            return false;
        }
        if page_end <= cursor {
            return false;
        }
        cursor = page_end;
    }
    true
}

/// The `epoll_pwait` wait itself. The surface answers an immediate poll: a blocking or timed wait cannot park a
/// guest thread, so only `timeout == 0` is honoured and any other timeout is `EOPNOTSUPP`. A signal mask is
/// validated the way the kernel does and then refused, because no signal is ever delivered.
/// One `epoll_pwait` request, so the syscall handler keeps a signature the linter allows.
struct EpollWait {
    epfd: u64,
    events: u64,
    maxevents: u64,
    timeout: u64,
    sigmask: u64,
    sigsetsize: u64,
}

fn epoll_pwait<H: Host>(machine: &mut Machine, host: &mut H, wait: &EpollWait) -> Result<i64> {
    if wait.sigmask != 0 {
        if wait.sigsetsize != crate::emu::device::SIGSET_BYTES as u64 {
            return Ok(-EINVAL);
        }
        if !guest_range_writable(machine, wait.sigmask, wait.sigsetsize) {
            return Ok(-EFAULT);
        }
        return Ok(-EOPNOTSUPP); // no signal delivery, so no mask can be applied during a wait
    }
    let Some(ep_entry) = host.device_entry(wait.epfd) else {
        return Ok(-EBADF);
    };
    if ep_entry.kind() != DeviceKind::Epoll {
        return Ok(-EINVAL);
    }
    let region = ep_entry
        .region()
        .ok_or_else(|| Error::new("an epoll descriptor must carry an instance region"))?;
    // The kernel reads maxevents as an int, so a value above i32::MAX arrives negative and is refused.
    let maxevents = match i32::try_from(wait.maxevents) {
        Ok(value) if value > 0 => value as usize,
        _ => return Ok(-EINVAL),
    };
    if maxevents > crate::emu::device::MAX_EPOLL_INTERESTS {
        return Ok(-EINVAL); // the bounded interest list caps what one call can report
    }
    let length = (maxevents * crate::emu::device::EPOLL_EVENT_BYTES) as u64;
    if !guest_range_writable(machine, wait.events, length) {
        return Ok(-EFAULT);
    }
    // A negative or positive timeout would park a guest thread the scheduler cannot wake.
    if i32::try_from(wait.timeout).map(|value| value != 0).unwrap_or(true) {
        return Ok(-EOPNOTSUPP);
    }
    let mut reported = 0usize;
    let mut records = Vec::new();
    for interest in machine.devices.epoll(region as u64).interests().to_vec() {
        if reported >= maxevents {
            break;
        }
        if interest.oneshot_spent() {
            continue; // an EPOLLONESHOT interest stays disarmed until it is modified again
        }
        let ready = match host.device_entry(interest.fd()) {
            Some(entry) => match entry.kind() {
                DeviceKind::EventFd | DeviceKind::Inotify => host.poll_ready(interest.fd()).unwrap_or(0),
                _ => machine.devices.ready_mask(&entry),
            },
            None => host.poll_ready(interest.fd()).unwrap_or(0),
        };
        let mask = ready & (interest.events() | crate::emu::device::EPOLLERR | crate::emu::device::EPOLLHUP);
        if mask == 0 {
            continue;
        }
        records.push((interest.fd(), mask, interest.data()));
        reported += 1;
    }
    for (fd, _, _) in &records {
        machine.devices.epoll_mut(region as u64).spend_oneshot(*fd);
    }
    for (index, (_, mask, data)) in records.iter().enumerate() {
        let record = wait.events + (index * crate::emu::device::EPOLL_EVENT_BYTES) as u64;
        if machine.mem.write_u32(record, *mask).is_err()
            || machine
                .mem
                .write_u64(record + crate::emu::device::EPOLL_EVENT_DATA_OFFSET as u64, *data)
                .is_err()
        {
            return Ok(-EFAULT);
        }
    }
    Ok(reported as i64)
}

/// Creates one memfd descriptor, following `SYSCALL_DEFINE2(memfd_create)`: the flag word is validated first, the
/// name is read and length-checked against the kernel's `MFD_NAME_MAX_LEN`, and the file is an anonymous inode this
/// surface bounds like every other device.
fn memfd_create<H: Host>(machine: &mut Machine, host: &mut H, address: u64, flags: u32) -> i64 {
    match crate::emu::device::memfd_request(flags) {
        crate::emu::device::MemfdRequest::Accepted => {}
        crate::emu::device::MemfdRequest::UnknownFlags | crate::emu::device::MemfdRequest::ExecConflict => return -EINVAL,
        crate::emu::device::MemfdRequest::HugetlbUnsupported => return -EOPNOTSUPP,
    }
    let name = match machine.mem.read_c_string(address, crate::emu::device::MFD_NAME_MAX_LEN + 1) {
        Ok(name) => name,
        Err(_) => return -EFAULT,
    };
    if name.len() > crate::emu::device::MFD_NAME_MAX_LEN {
        return -EINVAL;
    }
    let fd = match host.create_memfd() {
        Ok(fd) => fd,
        Err(errno) => return errno,
    };
    let region = host.device_entry(fd as u64).and_then(|entry| entry.region()).unwrap_or(0) as u64;
    if machine.devices.ensure_memfd(region, name, flags).is_err() {
        let _ = host.close(fd as u64); // the instance was never created, so the lease goes back
        return -ENOSPC;
    }
    fd
}

/// Adds one watch, following the kernel's ordering: the mask bits are refused before the descriptor is inspected,
/// a dead descriptor is `EBADF`, `IN_MASK_ADD` with `IN_MASK_CREATE` is `EINVAL`, and only then is the path read.
fn add_watch_request<H: Host>(machine: &mut Machine, host: &mut H, fd: u64, address: u64, mask: u32) -> i64 {
    if let Err(errno) = crate::emu::device::inotify_mask_error(mask) {
        return errno;
    }
    if host.fd_kind(fd) == FdKind::Missing {
        return -EBADF;
    }
    if mask & crate::emu::device::IN_MASK_ADD != 0 && mask & crate::emu::device::IN_MASK_CREATE != 0 {
        return -EINVAL;
    }
    match machine.mem.read_c_string(address, 4096) {
        Ok(path) => host.inotify_add_watch(fd, &path, mask),
        Err(_) => -EFAULT,
    }
}

fn binder_ioctl(machine: &mut Machine, request: u64, argument: u64) -> i64 {
    match request {
        BINDER_REGISTER => {
            let Ok(call) = read_binder_call(machine, argument) else {
                return -EFAULT;
            };
            let name = match read_binder_payload(machine, call.payload_ptr, call.payload_len, crate::binder::MAX_BINDER_NAME_BYTES) {
                Ok(name) => name,
                Err(errno) => return errno,
            };
            let Ok(name) = String::from_utf8(name) else {
                return -EINVAL;
            };
            match machine.devices.binder.register(call.pid, &name) {
                Ok(handle) => handle as i64,
                Err(_) => -EINVAL,
            }
        }
        BINDER_LOOKUP => {
            let Ok(call) = read_binder_call(machine, argument) else {
                return -EFAULT;
            };
            let name = match read_binder_payload(machine, call.payload_ptr, call.payload_len, crate::binder::MAX_BINDER_NAME_BYTES) {
                Ok(name) => name,
                Err(errno) => return errno,
            };
            let Ok(name) = String::from_utf8(name) else {
                return -EINVAL;
            };
            match machine.devices.binder.lookup(call.pid, &name) {
                Ok(Some(handle)) => handle as i64,
                Ok(None) => -ENOENT,
                Err(_) => -EINVAL,
            }
        }
        BINDER_LINK_TO_DEATH => {
            let Ok(call) = read_binder_call(machine, argument) else {
                return -EFAULT;
            };
            match machine.devices.binder.link_to_death(call.pid, call.handle) {
                Ok(()) => 0,
                Err(_) => -EINVAL,
            }
        }
        BINDER_TRANSACT => {
            let Ok(call) = read_binder_call(machine, argument) else {
                return -EFAULT;
            };
            let payload = match read_binder_payload(machine, call.payload_ptr, call.payload_len, crate::binder::MAX_BINDER_PAYLOAD_BYTES) {
                Ok(payload) => payload,
                Err(errno) => return errno,
            };
            match machine.devices.binder.transact(call.pid, call.handle, call.code, &payload) {
                Ok(id) => id as i64,
                Err(_) => -EINVAL,
            }
        }
        BINDER_REPLY => {
            let Ok(call) = read_binder_call(machine, argument) else {
                return -EFAULT;
            };
            let payload = match read_binder_payload(machine, call.payload_ptr, call.payload_len, crate::binder::MAX_BINDER_PAYLOAD_BYTES) {
                Ok(payload) => payload,
                Err(errno) => return errno,
            };
            match machine.devices.binder.reply(call.pid, call.id, &payload) {
                Ok(()) => 0,
                Err(_) => -EINVAL,
            }
        }
        BINDER_CLOSE => {
            let Ok(call) = read_binder_call(machine, argument) else {
                return -EFAULT;
            };
            match machine.devices.binder.close_process(call.pid) {
                Ok(_) => 0,
                Err(_) => -EINVAL,
            }
        }
        BINDER_DRAIN_INCOMING => binder_drain_incoming(machine, argument),
        BINDER_DRAIN_REPLIES => binder_drain_replies(machine, argument),
        BINDER_DRAIN_DEATHS => binder_drain_deaths(machine, argument),
        _ => -ENOTTY,
    }
}

/// One property-service call record: 32 bytes of name pointer, name length, value pointer, and value length. Every
/// byte is read so a truncated struct faults with EFAULT, mirroring the binder call record.
struct PropertyCall {
    name_ptr: u64,
    name_len: u64,
    value_ptr: u64,
    value_len: u64,
}

fn read_property_call(machine: &Machine, argument: u64) -> std::result::Result<PropertyCall, i64> {
    let name_ptr = machine.mem.read_u64(argument).map_err(|_| -EFAULT)?;
    let name_len = machine.mem.read_u64(argument + 8).map_err(|_| -EFAULT)?;
    let value_ptr = machine.mem.read_u64(argument + 16).map_err(|_| -EFAULT)?;
    let value_len = machine.mem.read_u64(argument + 24).map_err(|_| -EFAULT)?;
    Ok(PropertyCall {
        name_ptr,
        name_len,
        value_ptr,
        value_len,
    })
}

/// The bounded guest property-service ioctl. `PROP_SET` validates the property with AOSP's `PropertySet` rules and
/// rejects the operations this surface does not implement; an accepted set is queued on the device for the supervisor
/// to apply to the caller's store after the service exits, while `ctl.start` is queued as a control message the
/// supervisor turns into a service start instead of storing it. `PROP_GET` validates the name with the same rules,
/// then copies the NUL-terminated value from the guest's own store clone into its buffer and returns the value
/// length. Returns are bounded errno outcomes: `PROP_SET` returns `0` on success, `-EINVAL` for an illegal name or
/// value, `-EACCES` for a read-only property that is already set, `-EOPNOTSUPP` for any other `ctl.*`,
/// `sys.powerctl`, `selinux.restorecon_recursive`, `persist.*`, or `next_boot.*` property, `-EFAULT` for an
/// unreadable record, and `-ENOMEM` when the pending queue is full; `PROP_GET` returns the value length on success,
/// `-EINVAL` for an illegal name, `-ENOENT` for a property the store does not hold, `-ENOSPC` when the value plus
/// NUL does not fit `value_len`, and `-EFAULT` for an unreadable record or unwritable buffer. Any other request is
/// `-ENOTTY`. The AOSP property service is an AF_UNIX socket with its own wire protocol; this node is a bounded
/// ioctl adapter, not that transport.
fn property_service_ioctl(machine: &mut Machine, request: u64, argument: u64) -> i64 {
    if request == PROP_GET {
        return property_service_get(machine, argument);
    }
    if request != PROP_SET {
        return -ENOTTY;
    }
    let Ok(call) = read_property_call(machine, argument) else {
        return -EFAULT;
    };
    let name = match read_binder_payload(machine, call.name_ptr, call.name_len, PROPERTY_NAME_MAX) {
        Ok(name) => name,
        Err(errno) => return errno,
    };
    let value = match read_binder_payload(machine, call.value_ptr, call.value_len, PROPERTY_VALUE_MAX) {
        Ok(value) => value,
        Err(errno) => return errno,
    };
    let Ok(name) = String::from_utf8(name) else {
        return -EINVAL;
    };
    let Ok(value) = String::from_utf8(value) else {
        return -EINVAL;
    };
    if PropertyStore::check(&name, &value).is_err() {
        return -EINVAL;
    }
    // The operations AOSP routes through control messages, reboot, restorecon, or persistent storage are outside this
    // bounded surface; refuse them explicitly instead of storing them as ordinary properties. `ctl.start` is the one
    // control message forwarded to the supervisor, which starts the named service and never stores the property.
    let special = name != "ctl.start"
        && (name.starts_with("ctl.")
            || name == "sys.powerctl"
            || name == "selinux.restorecon_recursive"
            || name.starts_with("persist.")
            || name.starts_with("next_boot."));
    if special {
        return -EOPNOTSUPP;
    }
    // A `ro.*` write-once decision is made at request time against the guest's own store clone and the sets this
    // service has already queued, so the supervisor's later drain cannot fail late.
    if name.starts_with("ro.") {
        let queued = machine.devices.properties.get(&name).is_some()
            || machine.devices.pending_property_sets.iter().any(|(pending, _)| pending == &name);
        if queued {
            return -EACCES;
        }
    }
    if machine.devices.pending_property_sets.len() >= MAX_PROPERTY_SETS {
        return -ENOMEM;
    }
    machine.devices.pending_property_sets.push_back((name, value));
    0
}

/// Copies one named property out of the guest's own store clone as a NUL-terminated string. The name is validated
/// before the lookup and the capacity is checked after it, so a missing property is `-ENOENT` even with an
/// unwritable buffer, and a short buffer is `-ENOSPC` before any byte is written.
fn property_service_get(machine: &mut Machine, argument: u64) -> i64 {
    let Ok(call) = read_property_call(machine, argument) else {
        return -EFAULT;
    };
    let bytes = match read_binder_payload(machine, call.name_ptr, call.name_len, PROPERTY_NAME_MAX) {
        Ok(bytes) => bytes,
        Err(errno) => return errno,
    };
    let Ok(name) = String::from_utf8(bytes) else {
        return -EINVAL;
    };
    if PropertyStore::check_name(&name).is_err() {
        return -EINVAL;
    }
    let Some(value) = machine.devices.properties.get(&name) else {
        return -ENOENT;
    };
    let value = value.as_bytes().to_vec();
    if call.value_len < (value.len() + 1) as u64 {
        return -ENOSPC;
    }
    let Some(terminator) = call.value_ptr.checked_add(value.len() as u64) else {
        return -EFAULT;
    };
    if machine.mem.write(call.value_ptr, &value).is_err() {
        return -EFAULT;
    }
    if machine.mem.write(terminator, &[0]).is_err() {
        return -EFAULT;
    }
    value.len() as i64
}

fn binder_drain_incoming(machine: &mut Machine, argument: u64) -> i64 {
    let Ok((pid, max, out)) = read_binder_drain(machine, argument) else {
        return -EFAULT;
    };
    if max == 0 {
        return 0;
    }
    let Some(transaction) = machine.devices.binder.first_incoming(pid).cloned() else {
        return 0;
    };
    if let Err(errno) = binder_write_transaction(machine, &transaction, out) {
        return errno;
    }
    machine.devices.binder.accept_incoming(pid, transaction.id);
    1
}

fn binder_drain_replies(machine: &mut Machine, argument: u64) -> i64 {
    let Ok((pid, max, out)) = read_binder_drain(machine, argument) else {
        return -EFAULT;
    };
    if max == 0 {
        return 0;
    }
    let Some(reply) = machine.devices.binder.first_reply(pid).cloned() else {
        return 0;
    };
    if let Err(errno) = binder_write_reply(machine, &reply, out) {
        return errno;
    }
    machine.devices.binder.consume_reply(pid, reply.id);
    1
}

fn binder_drain_deaths(machine: &mut Machine, argument: u64) -> i64 {
    let Ok((pid, max, out)) = read_binder_drain(machine, argument) else {
        return -EFAULT;
    };
    if max == 0 {
        return 0;
    }
    let Some(notification) = machine.devices.binder.first_death(pid).cloned() else {
        return 0;
    };
    if let Err(errno) = binder_write_death(machine, &notification, out) {
        return errno;
    }
    machine.devices.binder.consume_death(pid, notification.handle);
    1
}

/// Handles the bounded ashmem metadata surface. Pin/unpin and the data path are deferred, so those requests and any
/// unknown command fail closed with `ENOTTY`. `SET_SIZE`/`SET_PROT_MASK` take their values directly; name requests
/// copy through guest memory with the usual `EFAULT` behavior.
fn ashmem_ioctl(machine: &mut Machine, state: &LinuxState, entry: DeviceEntry, request: u64, argument: u64) -> i64 {
    let region = entry.region().unwrap_or(0);
    match request {
        ASHMEM_SET_NAME => ashmem_set_name(machine, argument, region),
        ASHMEM_GET_NAME => {
            let bytes = machine.devices.ashmem_region(region).name_bytes();
            match machine.mem.write(argument, &bytes) {
                Ok(()) => 0,
                Err(_) => -EFAULT,
            }
        }
        ASHMEM_SET_SIZE => {
            if state.has_ashmem_share_for(region) {
                return -EINVAL; // the kernel rejects a size change once the region is mapped
            }
            match machine.devices.ashmem_region_mut(region).set_size(argument) {
                Ok(()) => 0,
                Err(_) => -EINVAL,
            }
        }
        ASHMEM_GET_SIZE => machine.devices.ashmem_region(region).size() as i64,
        ASHMEM_SET_PROT_MASK => match machine.devices.ashmem_region_mut(region).set_prot_mask(argument) {
            Ok(()) => 0,
            Err(_) => -EINVAL,
        },
        ASHMEM_GET_PROT_MASK => machine.devices.ashmem_region(region).prot_mask() as i64,
        _ => -ENOTTY,
    }
}

/// Copies a bounded ashmem name from the guest. A missing NUL within `ASHMEM_NAME_LEN` is truncated to 255 bytes,
/// matching the kernel's `strscpy` destination bound; an unmapped byte faults instead of being replaced.
fn ashmem_set_name(machine: &mut Machine, argument: u64, region: usize) -> i64 {
    let mut name = Vec::new();
    for offset in 0..ASHMEM_NAME_LEN {
        let Some(address) = argument.checked_add(offset as u64) else {
            return -EFAULT;
        };
        let byte = match machine.mem.read_u8(address) {
            Ok(byte) => byte,
            Err(_) => return -EFAULT,
        };
        if byte == 0 {
            break;
        }
        name.push(byte);
    }
    if name.len() == ASHMEM_NAME_LEN {
        name.truncate(ASHMEM_NAME_LEN - 1);
    }
    match machine.devices.ashmem_region_mut(region).set_name(&name) {
        Ok(()) => 0,
        Err(_) => -EINVAL,
    }
}

fn input_ioctl(machine: &mut Machine, request: u64, argument: u64) -> i64 {
    if request == EVIOCGVERSION {
        return write_fixed_evdev(machine, argument, &EV_VERSION.to_le_bytes());
    }
    if request == EVIOCGID {
        return write_fixed_evdev(machine, argument, &InputDevice::id_bytes());
    }
    let size = ((request >> 16) & 0x3fff) as usize;
    if (request & !IOC_SIZE_MASK) == EVIOCGNAME {
        let name = INPUT_DEVICE_NAME.as_bytes();
        let len = size.min(name.len() + 1);
        let mut bytes = vec![0u8; len];
        let copied = len.min(name.len());
        bytes[..copied].copy_from_slice(&name[..copied]);
        return write_variable_evdev(machine, argument, &bytes);
    }
    if (request & !IOC_SIZE_MASK) == EVIOCGPROP {
        let bits = InputDevice::property_bits();
        let len = size.min(bits.len());
        return write_variable_evdev(machine, argument, &bits[..len]);
    }
    let direction = (request >> 30) & 3;
    let request_type = (request >> 8) & 0xff;
    let request_number = request & 0xff;
    if direction == IOC_READ && request_type == EVDEV_IOCTL_TYPE && (request_number & !EVDEV_BIT_TYPE_MASK) == EVDEV_BIT_BASE_NR {
        let event_type = (request_number & EVDEV_BIT_TYPE_MASK) as u16;
        let Some(bits) = InputDevice::capability_bits(event_type) else {
            return -EINVAL;
        };
        let len = size.min(bits.len());
        return write_variable_evdev(machine, argument, &bits[..len]);
    }
    -EINVAL
}

/// Fixed-size evdev queries answer with status zero after writing their full structure.
fn write_fixed_evdev(machine: &mut Machine, argument: u64, bytes: &[u8]) -> i64 {
    match machine.mem.write(argument, bytes) {
        Ok(()) => 0,
        Err(_) => -EFAULT,
    }
}

/// Variable-length evdev queries report the number of bytes copied and touch no memory for a zero-byte request.
fn write_variable_evdev(machine: &mut Machine, argument: u64, bytes: &[u8]) -> i64 {
    if bytes.is_empty() {
        return 0;
    }
    match machine.mem.write(argument, bytes) {
        Ok(()) => bytes.len() as i64,
        Err(_) => -EFAULT,
    }
}

fn mmap<H: Host>(machine: &mut Machine, host: &mut H, state: &mut LinuxState, arguments: [u64; 6]) -> u64 {
    let [address, length, prot, flags, fd, offset] = arguments;
    // A flag this surface does not implement is refused, and the mapping type must be exactly one of the two Linux
    // kinds; Android's extra flags are accepted above but MAP_STACK-like hints do not change the mapping itself.
    if flags & !MMAP_SUPPORTED != 0 {
        return (-EOPNOTSUPP) as u64;
    }
    let mapping_type = flags & (MMAP_SHARED | MMAP_PRIVATE);
    if mapping_type != MMAP_SHARED && mapping_type != MMAP_PRIVATE {
        return (-EINVAL) as u64;
    }
    let no_replace = flags & MMAP_FIXED_NOREPLACE != 0;
    let device_kind = host.device_entry(fd).map(|entry| entry.kind());
    if let Some(kind) = device_kind {
        let region = if kind == DeviceKind::Ashmem {
            host.device_entry(fd).and_then(|entry| entry.region()).unwrap_or(0)
        } else {
            0
        };
        return device_mmap(machine, state, kind, region, arguments);
    }
    if length == 0 || (fd != u64::MAX && offset & 4095 != 0) {
        return (-EINVAL) as u64;
    }
    let Some(rounded) = length.checked_add(4095).map(|value| value & !4095) else {
        return (-EINVAL) as u64;
    };
    let permissions = (prot & 7) as u8; // PROT_READ/WRITE/EXEC share the memory module's bit values
    let fixed = flags & MMAP_FIXED != 0;
    // MAP_FIXED_NOREPLACE keeps an existing range and reports EEXIST instead of replacing it, like the kernel.
    if no_replace && address & 4095 == 0 && !machine.mem.is_range_free(address, rounded) {
        return (-EEXIST) as u64;
    }
    if fixed && address & 4095 != 0 {
        return (-EINVAL) as u64;
    }
    // A free non-fixed hint is honored, which ET_EXEC loaders require; MAP_FIXED always uses the exact address.
    let base = if fixed || (address != 0 && address & 4095 == 0 && machine.mem.is_range_free(address, rounded)) {
        address
    } else {
        state.next_mmap
    };
    let advance = !fixed && base == state.next_mmap;
    if advance && state.next_mmap.checked_add(rounded).is_none() {
        return (-ENOMEM) as u64;
    }
    if !fixed && !machine.mem.is_range_free(base, rounded) {
        return (-ENOMEM) as u64;
    }
    if fixed && machine.mem.unmap(base, rounded).is_err() {
        return (-EINVAL) as u64;
    }
    if machine.mem.map(base, rounded, permissions).is_err() {
        return (-ENOMEM) as u64;
    }
    if fd != u64::MAX {
        if let Err(error) = read_file_mapping(machine, host, base, rounded, fd, offset) {
            let _ = machine.mem.unmap(base, rounded);
            return error as u64;
        }
    }
    if advance {
        state.next_mmap += rounded;
    }
    base
}

/// Copies writable shared framebuffer mappings into the device. Call this before the device may be observed
/// (framebuffer read/ioctl/exit) so guest stores are live.
fn sync_framebuffer_shares(machine: &mut Machine, state: &LinuxState) -> Result<()> {
    let device_length = machine.devices.framebuffer.bytes().len();
    for share in &state.framebuffer_shares {
        if !share.writable {
            continue;
        }
        if share.length > device_length {
            let share_length = share.length;
            return bail(format!(
                "shared framebuffer mapping is {share_length} bytes, longer than the {device_length}-byte device"
            ));
        }
        let mut buffer = vec![0; share.length];
        machine.mem.read(share.base, &mut buffer)?;
        machine.devices.framebuffer.write(0, &buffer)?;
    }
    Ok(())
}

/// Copies the live ashmem shared window into the bounded region before an ashmem read, so guest stores through the
/// mapping are visible to the descriptor path and to snapshots.
fn sync_ashmem_shares(machine: &mut Machine, state: &LinuxState) -> Result<()> {
    for share in &state.ashmem_shares {
        let region_length = machine.devices.ashmem_region(share.region).data().len();
        if share.length > region_length {
            let share_length = share.length;
            return bail(format!(
                "shared ashmem mapping is {share_length} bytes, longer than the {region_length}-byte region"
            ));
        }
        let mut buffer = vec![0; share.length];
        machine.mem.read(share.base, &mut buffer)?;
        machine.devices.ashmem_region_mut(share.region).write_region(0, &buffer)?;
    }
    Ok(())
}

/// Copies the device framebuffer into every shared mapping, so a later guest load observes framebuffer writes made
/// through a descriptor or host path.
fn push_framebuffer_shares(machine: &mut Machine, state: &LinuxState) -> Result<()> {
    let device_length = machine.devices.framebuffer.bytes().len();
    for share in &state.framebuffer_shares {
        if share.length > device_length {
            let share_length = share.length;
            return bail(format!(
                "shared framebuffer mapping is {share_length} bytes, longer than the {device_length}-byte device"
            ));
        }
        let bytes = machine.devices.framebuffer.bytes()[..share.length].to_vec();
        machine.mem.initialize(share.base, &bytes)?;
    }
    Ok(())
}

/// Maps a bounded shared ashmem window. The region must be sized, the requested length must fit in the region, and
/// the requested protections must be a subset of the region mask. Guest stores are copied back into the region on
/// ashmem read, exact munmap, and process exit.
fn ashmem_mmap(machine: &mut Machine, state: &mut LinuxState, region: usize, arguments: [u64; 6]) -> u64 {
    let [address, length, prot, flags, _fd, offset] = arguments;
    if flags & MAP_SHARED == 0 {
        return (-EINVAL) as u64; // bounded E6 surface does not emulate anonymous MAP_PRIVATE ashmem
    }
    if length == 0 || offset != 0 {
        return (-EINVAL) as u64;
    }
    if prot & READ as u64 == 0 {
        return (-EACCES) as u64; // the live window needs read access to copy stores back
    }
    if prot & !(READ | WRITE | EXEC) as u64 != 0 {
        return (-EACCES) as u64;
    }
    let region_size = machine.devices.ashmem_region(region).size();
    if region_size == 0 {
        return (-EINVAL) as u64; // the kernel rejects a mapping before ASHMEM_SET_SIZE
    }
    if length > region_size {
        return (-EINVAL) as u64;
    }
    let prot_mask = machine.devices.ashmem_region(region).prot_mask();
    if prot & !prot_mask != 0 {
        return (-EACCES) as u64; // requested protections exceed the region mask
    }
    let region_data = machine.devices.ashmem_region(region).data().to_vec();
    let copy_length = usize::try_from(length).unwrap_or(0);
    let Some(rounded) = length.checked_add(4095).map(|value| value & !4095) else {
        return (-EINVAL) as u64;
    };
    let fixed = flags & MAP_FIXED != 0;
    if fixed && address & 4095 != 0 {
        return (-EINVAL) as u64;
    }
    let base = if fixed || (address != 0 && address & 4095 == 0 && machine.mem.is_range_free(address, rounded)) {
        address
    } else {
        state.next_mmap
    };
    let advance = !fixed && base == state.next_mmap;
    if advance && state.next_mmap.checked_add(rounded).is_none() {
        return (-ENOMEM) as u64;
    }
    if !fixed && !machine.mem.is_range_free(base, rounded) {
        return (-ENOMEM) as u64;
    }
    if fixed && machine.mem.unmap(base, rounded).is_err() {
        return (-EINVAL) as u64;
    }
    if machine.mem.map(base, rounded, (prot & (READ | WRITE | EXEC) as u64) as u8).is_err() {
        return (-ENOMEM) as u64;
    }
    if region_data.len() < copy_length || machine.mem.initialize(base, &region_data[..copy_length]).is_err() {
        let _ = machine.mem.unmap(base, rounded);
        return (-EINVAL) as u64;
    }
    if state.register_ashmem_share(base, copy_length, region).is_err() {
        let _ = machine.mem.unmap(base, rounded);
        return (-ENOMEM) as u64;
    }
    if advance {
        state.next_mmap += rounded;
    }
    base
}

/// Maps a bounded device surface. The framebuffer supports a read-only `MAP_PRIVATE` snapshot and a `MAP_SHARED`
/// live window copied both ways across framebuffer read/ioctl/exit. Ashmem supports a bounded `MAP_SHARED` live
/// window whose guest stores reach the region on ashmem read, exact munmap, and exit. Other devices remain outside
/// the mapping surface.
fn device_mmap(machine: &mut Machine, state: &mut LinuxState, kind: DeviceKind, ashmem_region: usize, arguments: [u64; 6]) -> u64 {
    let [address, length, prot, flags, _fd, offset] = arguments;
    if kind == DeviceKind::Ashmem {
        return ashmem_mmap(machine, state, ashmem_region, arguments);
    }
    if kind != DeviceKind::Framebuffer {
        return (-ENXIO) as u64;
    }
    if length == 0 || offset != 0 {
        return (-EINVAL) as u64;
    }
    let shared = flags & MAP_SHARED != 0;
    let private = flags & MAP_PRIVATE != 0;
    if shared == private {
        return (-EINVAL) as u64;
    }
    let (permissions, writable) = if shared {
        let readable = prot & READ as u64 != 0;
        let writes = prot & WRITE as u64 != 0;
        if !readable || prot & !(READ | WRITE) as u64 != 0 {
            return (-EACCES) as u64;
        }
        (READ | if writes { WRITE } else { 0 }, writes)
    } else {
        if prot != READ as u64 {
            return (-EACCES) as u64;
        }
        (READ, false)
    };
    let framebuffer = machine.devices.framebuffer.bytes().to_vec();
    if length > framebuffer.len() as u64 {
        return (-EINVAL) as u64;
    }
    let Some(rounded) = length.checked_add(4095).map(|value| value & !4095) else {
        return (-EINVAL) as u64;
    };
    let fixed = flags & MAP_FIXED != 0;
    if fixed && address & 4095 != 0 {
        return (-EINVAL) as u64;
    }
    let base = if fixed || (address != 0 && address & 4095 == 0 && machine.mem.is_range_free(address, rounded)) {
        address
    } else {
        state.next_mmap
    };
    let advance = !fixed && base == state.next_mmap;
    if advance && state.next_mmap.checked_add(rounded).is_none() {
        return (-ENOMEM) as u64;
    }
    if !fixed && !machine.mem.is_range_free(base, rounded) {
        return (-ENOMEM) as u64;
    }
    if fixed && machine.mem.unmap(base, rounded).is_err() {
        return (-EINVAL) as u64;
    }
    if machine.mem.map(base, rounded, permissions).is_err() {
        return (-ENOMEM) as u64;
    }
    let copy_length = rounded.min(framebuffer.len() as u64) as usize;
    if machine.mem.initialize(base, &framebuffer[..copy_length]).is_err() {
        let _ = machine.mem.unmap(base, rounded);
        return (-EFAULT) as u64;
    }
    if shared && state.register_framebuffer_share(base, length as usize, writable).is_err() {
        let _ = machine.mem.unmap(base, rounded);
        return (-ENOMEM) as u64;
    }
    if advance {
        state.next_mmap += rounded;
    }
    base
}

/// Copies file contents into a fresh mapping in bounded chunks; short reads leave the remaining pages zeroed for BSS.
fn read_file_mapping<H: Host>(
    machine: &mut Machine,
    host: &mut H,
    base: u64,
    length: u64,
    fd: u64,
    offset: u64,
) -> std::result::Result<(), i64> {
    let mut done = 0u64;
    while done < length {
        let chunk = (length - done).min(64 * 1024) as usize;
        let mut buffer = vec![0u8; chunk];
        let file_offset = offset.checked_add(done).ok_or(-EINVAL)?;
        let count = host.read_at(fd, file_offset, &mut buffer);
        if count < 0 {
            return Err(count);
        }
        let count = count as usize;
        if count > chunk {
            return Err(-EIO);
        }
        if count == 0 {
            break;
        }
        machine.mem.initialize(base + done, &buffer[..count]).map_err(|_| -EFAULT)?;
        done += count as u64;
        if count < chunk {
            break;
        }
    }
    Ok(())
}

/// The real host: stdio plus files on the actual filesystem, opened relative to the process working directory.
/// Descriptors come from one [`FdAllocator`], so a device lease and an open file can never share a number.
pub struct StdHost {
    files: HashMap<u64, std::fs::File>,
    devices: HashMap<u64, DeviceEntry>,
    eventfds: BTreeMap<u64, crate::emu::device::EventFdState>,
    inotifys: BTreeMap<u64, crate::emu::device::InotifyState>,
    identities: HashMap<u64, crate::emu::device::FileIdentity>,
    writables: HashSet<u64>,
    fds: FdAllocator,
    next_ashmem_region: usize,
    next_epoll_region: usize,
    next_memfd_region: usize,
}

impl StdHost {
    pub fn new() -> Self {
        Self {
            files: HashMap::new(),
            devices: HashMap::new(),
            eventfds: BTreeMap::new(),
            inotifys: BTreeMap::new(),
            identities: HashMap::new(),
            writables: HashSet::new(),
            fds: FdAllocator::new(),
            next_ashmem_region: 0,
            next_epoll_region: 0,
            next_memfd_region: 0,
        }
    }
}

impl Default for StdHost {
    fn default() -> Self {
        Self::new()
    }
}

fn io_result(result: std::io::Result<usize>) -> i64 {
    match result {
        Ok(count) => count as i64,
        Err(error) => -(error.raw_os_error().unwrap_or(5) as i64),
    }
}

fn io_errno(error: &std::io::Error) -> i64 {
    -(error.raw_os_error().unwrap_or(5) as i64)
}

/// Allocates one `eventfd2` descriptor on a host. The request is validated once, the descriptor is bound to a
/// read/write lease, and the counter starts at the requested initial value; an unknown flag word is `-EINVAL` and a
/// blocking request is `-EOPNOTSUPP`, exactly as the kernel answers and refuses them respectively.
fn open_eventfd(
    devices: &mut HashMap<u64, DeviceEntry>,
    eventfds: &mut BTreeMap<u64, crate::emu::device::EventFdState>,
    fds: &mut FdAllocator,
    initial: u64,
    flags: u64,
) -> i64 {
    let parsed = match crate::emu::device::eventfd_request(flags) {
        crate::emu::device::EventFdRequest::Accepted(parsed) => parsed,
        crate::emu::device::EventFdRequest::UnknownFlags => return -EINVAL,
        crate::emu::device::EventFdRequest::BlockingUnsupported => return -EOPNOTSUPP,
    };
    let fd = match fds.allocate() {
        Ok(fd) => fd,
        Err(_) => return -ENOMEM,
    };
    devices.insert(fd, DeviceEntry::new(DeviceKind::EventFd, DeviceAccess::ReadWrite));
    eventfds.insert(fd, crate::emu::device::EventFdState::new(initial, parsed));
    fd as i64
}

/// Allocates one `epoll_create1` descriptor on a host. The interest list lives in the device bus, so the host only
/// binds a read/write lease to a fresh instance region; the syscall layer creates the instance itself.
fn open_epfd(devices: &mut HashMap<u64, DeviceEntry>, fds: &mut FdAllocator, next_region: &mut usize) -> i64 {
    if *next_region >= crate::emu::device::MAX_EPOLL_INSTANCES {
        return -ENOSPC;
    }
    let fd = match fds.allocate() {
        Ok(fd) => fd,
        Err(_) => return -ENOMEM,
    };
    let region = *next_region as u64;
    *next_region += 1;
    devices.insert(
        fd,
        DeviceEntry::with_region(DeviceKind::Epoll, DeviceAccess::ReadWrite, region as usize),
    );
    fd as i64
}

/// Allocates one `inotify_init1` descriptor on a host. The watch table and the event queue live beside the
/// descriptor lease, so an unknown flag word is `-EINVAL` and a blocking request is `-EOPNOTSUPP`, exactly as the
/// kernel answers and refuses them respectively.
fn open_inotify(
    devices: &mut HashMap<u64, DeviceEntry>,
    inotifys: &mut BTreeMap<u64, crate::emu::device::InotifyState>,
    fds: &mut FdAllocator,
    flags: u64,
) -> i64 {
    match crate::emu::device::inotify_request(flags) {
        crate::emu::device::InotifyRequest::Accepted => {}
        crate::emu::device::InotifyRequest::UnknownFlags => return -EINVAL,
        crate::emu::device::InotifyRequest::BlockingUnsupported => return -EOPNOTSUPP,
    }
    let fd = match fds.allocate() {
        Ok(fd) => fd,
        Err(_) => return -ENOMEM,
    };
    devices.insert(fd, DeviceEntry::new(DeviceKind::Inotify, DeviceAccess::ReadOnly));
    inotifys.insert(fd, crate::emu::device::InotifyState::new());
    fd as i64
}

/// Allocates one `memfd_create` descriptor on a host. The bytes live in the device bus, so the host only binds a
/// read/write lease to a fresh instance region and reports `ENOSPC` or `ENOMEM` from its own bounds.
fn open_memfd(devices: &mut HashMap<u64, DeviceEntry>, fds: &mut FdAllocator, next_region: &mut usize) -> std::result::Result<i64, i64> {
    if *next_region >= crate::emu::device::MAX_MEMFDS {
        return Err(-ENOSPC);
    }
    let fd = match fds.allocate() {
        Ok(fd) => fd,
        Err(_) => return Err(-ENOMEM),
    };
    let region = *next_region as u64;
    *next_region += 1;
    devices.insert(
        fd,
        DeviceEntry::with_region(DeviceKind::Memfd, DeviceAccess::ReadWrite, region as usize),
    );
    Ok(fd as i64)
}

/// Delivers one event to every inotify instance on this host. An instance with no matching watch simply drops it,
/// which is the ordinary case, exactly as the kernel only queues events for watches that asked for them.
fn notify_inotifys(
    inotifys: &mut BTreeMap<u64, crate::emu::device::InotifyState>,
    identity: crate::emu::device::FileIdentity,
    mask: u32,
    name: &str,
) {
    for state in inotifys.values_mut() {
        state.notify(identity, mask, name);
    }
}

/// Reports the close event a watched descriptor earned. A descriptor opened for writing reports `IN_CLOSE_WRITE`
/// and every other one reports `IN_CLOSE_NOWRITE`, exactly as the kernel's `fsnotify_close` decides from the open
/// mode rather than from whether any byte was written.
fn report_close(
    inotifys: &mut BTreeMap<u64, crate::emu::device::InotifyState>,
    identities: &mut HashMap<u64, crate::emu::device::FileIdentity>,
    writables: &mut HashSet<u64>,
    fd: u64,
) {
    if let Some(identity) = identities.remove(&fd) {
        let mask = if writables.remove(&fd) {
            crate::emu::device::IN_CLOSE_WRITE
        } else {
            crate::emu::device::IN_CLOSE_NOWRITE
        };
        notify_inotifys(inotifys, identity, mask, "");
    }
}

/// The identity a host file answers for an inotify watch, following the kernel's `inotify_find_inode`: the path is
/// resolved the way the request asks, the caller must be able to read it, and `IN_ONLYDIR` refuses a non-directory.
fn host_path_identity(path: &str, mask: u32) -> std::result::Result<crate::emu::device::FileIdentity, i64> {
    use std::os::unix::fs::MetadataExt;
    if let Some(kind) = DeviceKind::for_path(path) {
        return Ok(kind.identity());
    }
    if path.is_empty() {
        return Err(-ENOENT);
    }
    let metadata = if mask & crate::emu::device::IN_DONT_FOLLOW != 0 {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return Err(-ELOOP);
                }
                metadata
            }
            Err(error) => return Err(io_errno(&error)),
        }
    } else {
        match std::fs::File::open(path) {
            Ok(file) => match file.metadata() {
                Ok(metadata) => metadata,
                Err(error) => return Err(io_errno(&error)),
            },
            Err(error) => return Err(io_errno(&error)),
        }
    };
    if mask & crate::emu::device::IN_ONLYDIR != 0 && !metadata.is_dir() {
        return Err(-ENOTDIR);
    }
    Ok(crate::emu::device::FileIdentity {
        dev: metadata.dev(),
        ino: metadata.ino(),
    })
}

/// The identity the directory holding a guest path answers for a create event, or `None` when the path has no
/// directory component for this surface to report on.
fn host_parent_identity(path: &str) -> Option<crate::emu::device::FileIdentity> {
    let parent = match path.rfind('/') {
        Some(0) => "/",
        Some(index) => &path[..index],
        None => return None,
    };
    host_path_identity(parent, 0).ok()
}

/// The last component of a guest path, which is the name a create event carries.
fn path_basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// The identity an in-memory file answers for an inotify watch. This host has no inode numbers, so the path itself
/// names the file; a directory request cannot be satisfied because no directory exists here.
fn memory_path_identity(
    files: &BTreeMap<String, Vec<u8>>,
    path: &str,
    mask: u32,
) -> std::result::Result<crate::emu::device::FileIdentity, i64> {
    if let Some(kind) = DeviceKind::for_path(path) {
        return Ok(kind.identity());
    }
    if path.is_empty() || !files.contains_key(path) {
        return Err(-ENOENT);
    }
    if mask & crate::emu::device::IN_ONLYDIR != 0 {
        return Err(-ENOTDIR);
    }
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in path.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    Ok(crate::emu::device::FileIdentity { dev: 0, ino: hash.max(1) })
}

/// Adds one watch on a guest path, following `SYSCALL_DEFINE3(inotify_add_watch)`: the descriptor must be an
/// inotify instance, the path is resolved the way this host can resolve it, and the watch table answers `EEXIST` or
/// `ENOSPC` from its own bounds.
fn add_inotify_watch(
    devices: &HashMap<u64, DeviceEntry>,
    inotifys: &mut BTreeMap<u64, crate::emu::device::InotifyState>,
    fd: u64,
    mask: u32,
    identity: std::result::Result<crate::emu::device::FileIdentity, i64>,
) -> i64 {
    if !matches!(devices.get(&fd), Some(entry) if entry.kind() == DeviceKind::Inotify) {
        return -EINVAL;
    }
    let identity = match identity {
        Ok(identity) => identity,
        Err(errno) => return errno,
    };
    let Some(state) = inotifys.get_mut(&fd) else {
        return -EINVAL;
    };
    match state.add_watch(identity, mask) {
        Ok(wd) => wd as i64,
        Err(errno) => errno,
    }
}

/// Removes one watch and reports the kernel's `EINVAL` for a descriptor that is not an inotify instance or a watch
/// descriptor this instance never handed out.
fn remove_inotify_watch(
    devices: &HashMap<u64, DeviceEntry>,
    inotifys: &mut BTreeMap<u64, crate::emu::device::InotifyState>,
    fd: u64,
    wd: u64,
) -> i64 {
    if !matches!(devices.get(&fd), Some(entry) if entry.kind() == DeviceKind::Inotify) {
        return -EINVAL;
    }
    let Some(state) = inotifys.get_mut(&fd) else {
        return -EINVAL;
    };
    if wd > i32::MAX as u64 || !state.remove_watch(wd as u32) {
        return -EINVAL;
    }
    0
}

impl Host for StdHost {
    fn write(&mut self, fd: u64, bytes: &[u8]) -> i64 {
        use std::io::Write;
        let result = match fd {
            1 => {
                let mut output = std::io::stdout().lock();
                io_result(output.write_all(bytes).and_then(|_| output.flush()).map(|_| bytes.len()))
            }
            2 => io_result(std::io::stderr().lock().write_all(bytes).map(|_| bytes.len())),
            _ => match self.files.get_mut(&fd) {
                Some(file) => io_result(file.write_all(bytes).map(|_| bytes.len())),
                None => -EBADF,
            },
        };
        if result > 0 {
            if let Some(identity) = self.identities.get(&fd).copied() {
                notify_inotifys(&mut self.inotifys, identity, crate::emu::device::IN_MODIFY, "");
            }
        }
        result
    }

    fn read(&mut self, fd: u64, buffer: &mut [u8]) -> i64 {
        use std::io::Read;
        let result = match fd {
            0 => io_result(std::io::stdin().lock().read(buffer)),
            _ => match self.files.get_mut(&fd) {
                Some(file) => io_result(file.read(buffer)),
                None => -EBADF,
            },
        };
        if result > 0 {
            if let Some(identity) = self.identities.get(&fd).copied() {
                notify_inotifys(&mut self.inotifys, identity, crate::emu::device::IN_ACCESS, "");
            }
        }
        result
    }

    fn read_at(&mut self, fd: u64, offset: u64, buffer: &mut [u8]) -> i64 {
        use std::os::unix::fs::FileExt;
        let result = match self.files.get(&fd) {
            Some(file) => io_result(file.read_at(buffer, offset)),
            None => -EBADF,
        };
        if result > 0 {
            if let Some(identity) = self.identities.get(&fd).copied() {
                notify_inotifys(&mut self.inotifys, identity, crate::emu::device::IN_ACCESS, "");
            }
        }
        result
    }

    fn openat(&mut self, dirfd: i64, path: &str, flags: u64) -> i64 {
        if let Some(kind) = DeviceKind::for_path(path) {
            // Virtual paths never touch the filesystem, so O_CREAT and O_TRUNC have no host effect here.
            if dirfd != AT_FDCWD {
                return -EBADF;
            }
            // Host-seeded property and input streams are read-only no matter which open mode the guest requests.
            let access = if matches!(kind, DeviceKind::Properties | DeviceKind::Input) {
                DeviceAccess::ReadOnly
            } else {
                DeviceAccess::from_flags(flags)
            };
            let fd = match self.fds.allocate() {
                Ok(fd) => fd,
                Err(_) => return -ENOMEM,
            };
            let entry = if kind == DeviceKind::Ashmem {
                if self.next_ashmem_region >= crate::emu::device::MAX_ASHMEM_REGIONS {
                    self.fds.release(fd);
                    return -ENOMEM;
                }
                let region = self.next_ashmem_region;
                self.next_ashmem_region += 1;
                DeviceEntry::with_region(kind, access, region)
            } else {
                DeviceEntry::new(kind, access)
            };
            self.devices.insert(fd, entry);
            let identity = kind.identity();
            self.identities.insert(fd, identity);
            notify_inotifys(&mut self.inotifys, identity, crate::emu::device::IN_OPEN, "");
            return fd as i64;
        }
        if dirfd != AT_FDCWD {
            return -EBADF;
        }
        let created = flags & 0x40 != 0 && std::fs::metadata(path).is_err();
        let mut options = std::fs::OpenOptions::new();
        match flags & 3 {
            0 => options.read(true),
            1 => options.write(true),
            _ => options.read(true).write(true),
        };
        options
            .create(flags & 0x40 != 0)
            .truncate(flags & 0x200 != 0)
            .append(flags & 0x400 != 0);
        match options.open(path) {
            Ok(file) => {
                let fd = match self.fds.allocate() {
                    Ok(fd) => fd,
                    Err(_) => return -ENOMEM,
                };
                use std::os::unix::fs::MetadataExt;
                let identity = file.metadata().ok().map(|metadata| crate::emu::device::FileIdentity {
                    dev: metadata.dev(),
                    ino: metadata.ino(),
                });
                if flags & 3 != 0 {
                    self.writables.insert(fd);
                }
                self.files.insert(fd, file);
                if let Some(identity) = identity {
                    self.identities.insert(fd, identity);
                    if created {
                        if let Some(parent) = host_parent_identity(path) {
                            notify_inotifys(&mut self.inotifys, parent, crate::emu::device::IN_CREATE, path_basename(path));
                        }
                    }
                    notify_inotifys(&mut self.inotifys, identity, crate::emu::device::IN_OPEN, "");
                }
                fd as i64
            }
            Err(error) => -(error.raw_os_error().unwrap_or(5) as i64),
        }
    }

    fn close(&mut self, fd: u64) -> i64 {
        if fd <= 2 {
            return 0;
        }
        if self.devices.remove(&fd).is_some() {
            self.eventfds.remove(&fd); // closing an eventfd descriptor drops its counter with the lease
            self.inotifys.remove(&fd); // an inotify descriptor drops its watches and queue with the lease
            self.fds.release(fd); // closing a device lease drops it and frees the number
            report_close(&mut self.inotifys, &mut self.identities, &mut self.writables, fd);
            return 0;
        }
        match self.files.remove(&fd) {
            Some(_) => {
                self.fds.release(fd);
                report_close(&mut self.inotifys, &mut self.identities, &mut self.writables, fd);
                0
            }
            None => -EBADF,
        }
    }

    fn fd_kind(&mut self, fd: u64) -> FdKind {
        if fd <= 2 {
            return FdKind::Character;
        }
        if self.devices.contains_key(&fd) {
            return FdKind::Character;
        }
        match self.files.get(&fd).and_then(|file| file.metadata().ok()) {
            Some(metadata) => FdKind::Regular(metadata.len()),
            None => FdKind::Missing,
        }
    }

    fn device_entry(&mut self, fd: u64) -> Option<DeviceEntry> {
        self.devices.get(&fd).copied()
    }

    fn set_device_offset(&mut self, fd: u64, offset: u64) {
        if let Some(entry) = self.devices.get_mut(&fd) {
            entry.set_offset(offset);
        }
    }

    fn seek(&mut self, fd: u64, offset: i64, whence: u64) -> i64 {
        use std::io::{Seek, SeekFrom};
        if fd <= 2 {
            return -ESPIPE; // stdio is a stream, not a regular file
        }
        let Some(file) = self.files.get_mut(&fd) else {
            return -EBADF;
        };
        let base: i128 = match whence {
            // SEEK_SET
            0 => 0,
            // SEEK_CUR
            1 => match file.stream_position() {
                Ok(position) => i128::from(position),
                Err(error) => return io_errno(&error),
            },
            // SEEK_END
            2 => match file.metadata() {
                Ok(metadata) => i128::from(metadata.len()),
                Err(error) => return io_errno(&error),
            },
            _ => return -EINVAL,
        };
        let target = base + i128::from(offset);
        if target < 0 || target > i128::from(i64::MAX) {
            return -EINVAL; // Linux off_t is signed; out-of-range targets fail untouched
        }
        match file.seek(SeekFrom::Start(target as u64)) {
            Ok(position) => i64::try_from(position).unwrap_or(-EINVAL),
            Err(error) => io_errno(&error),
        }
    }

    fn create_eventfd(&mut self, initial: u64, flags: u64) -> i64 {
        open_eventfd(&mut self.devices, &mut self.eventfds, &mut self.fds, initial, flags)
    }

    fn eventfd_read(&mut self, fd: u64, buffer: &mut [u8]) -> i64 {
        match self.eventfds.get_mut(&fd) {
            Some(state) => state.read(buffer),
            None => -EBADF,
        }
    }

    fn eventfd_write(&mut self, fd: u64, bytes: &[u8]) -> i64 {
        match self.eventfds.get_mut(&fd) {
            Some(state) => state.write(bytes),
            None => -EBADF,
        }
    }
    fn create_epfd(&mut self) -> i64 {
        open_epfd(&mut self.devices, &mut self.fds, &mut self.next_epoll_region)
    }

    fn create_inotify(&mut self, flags: u64) -> i64 {
        open_inotify(&mut self.devices, &mut self.inotifys, &mut self.fds, flags)
    }

    fn inotify_add_watch(&mut self, fd: u64, path: &str, mask: u32) -> i64 {
        // The kernel verifies the instance before it resolves the path, so a wrong descriptor never reports a
        // path errno.
        if !matches!(self.devices.get(&fd), Some(entry) if entry.kind() == DeviceKind::Inotify) {
            return -EINVAL;
        }
        let identity = host_path_identity(path, mask);
        add_inotify_watch(&self.devices, &mut self.inotifys, fd, mask, identity)
    }

    fn inotify_rm_watch(&mut self, fd: u64, wd: u64) -> i64 {
        remove_inotify_watch(&self.devices, &mut self.inotifys, fd, wd)
    }

    fn inotify_read(&mut self, fd: u64, buffer: &mut [u8]) -> i64 {
        match self.inotifys.get_mut(&fd) {
            Some(state) => state.read(buffer),
            None => -EBADF,
        }
    }

    fn create_memfd(&mut self) -> std::result::Result<i64, i64> {
        open_memfd(&mut self.devices, &mut self.fds, &mut self.next_memfd_region)
    }

    fn poll_ready(&mut self, fd: u64) -> std::result::Result<u32, i64> {
        // An eventfd counter answers both sides of the readiness question exactly like the kernel's eventfd_poll.
        if let Some(state) = self.eventfds.get(&fd) {
            let mut mask = 0;
            if state.counter() > 0 {
                mask |= crate::emu::device::EPOLLIN | crate::emu::device::EPOLLRDNORM;
            }
            if state.counter() == u64::MAX {
                mask |= crate::emu::device::EPOLLERR;
            }
            if state.counter() < u64::MAX {
                mask |= crate::emu::device::EPOLLOUT | crate::emu::device::EPOLLWRNORM;
            }
            return Ok(mask);
        }
        // An inotify instance answers from its own queue, exactly like the kernel's inotify_poll.
        if let Some(state) = self.inotifys.get(&fd) {
            return Ok(if state.has_pending() {
                crate::emu::device::EPOLLIN | crate::emu::device::EPOLLRDNORM
            } else {
                0
            });
        }
        Err(-EOPNOTSUPP)
    }
}

/// An in-memory host for tests and embedding: files are byte vectors, writes are captured, stdin is scripted.
#[derive(Default)]
pub struct MemoryHost {
    eventfds: BTreeMap<u64, crate::emu::device::EventFdState>,
    inotifys: BTreeMap<u64, crate::emu::device::InotifyState>,
    identities: HashMap<u64, crate::emu::device::FileIdentity>,
    writables: HashSet<u64>,
    pub files: BTreeMap<String, Vec<u8>>,
    pub stdin: Vec<u8>,
    pub writes: Vec<(u64, Vec<u8>)>,
    stdin_position: usize,
    open: HashMap<u64, (String, usize)>,
    devices: HashMap<u64, DeviceEntry>,
    fds: FdAllocator,
    next_ashmem_region: usize,
    next_epoll_region: usize,
    next_memfd_region: usize,
}

impl MemoryHost {
    pub fn new() -> Self {
        Self {
            fds: FdAllocator::new(),
            ..Self::default()
        }
    }

    /// Every byte the guest wrote to fd 1, in order.
    pub fn stdout(&self) -> Vec<u8> {
        self.writes
            .iter()
            .filter(|(fd, _)| *fd == 1)
            .flat_map(|(_, bytes)| bytes.clone())
            .collect()
    }
}

impl Host for MemoryHost {
    fn write(&mut self, fd: u64, bytes: &[u8]) -> i64 {
        if fd > 2 && !self.open.contains_key(&fd) {
            return -EBADF;
        }
        self.writes.push((fd, bytes.to_vec()));
        if let Some(identity) = self.identities.get(&fd).copied() {
            notify_inotifys(&mut self.inotifys, identity, crate::emu::device::IN_MODIFY, "");
        }
        bytes.len() as i64
    }

    fn read(&mut self, fd: u64, buffer: &mut [u8]) -> i64 {
        if fd == 0 {
            let count = buffer.len().min(self.stdin.len().saturating_sub(self.stdin_position));
            buffer[..count].copy_from_slice(&self.stdin[self.stdin_position..self.stdin_position + count]);
            self.stdin_position += count;
            return count as i64;
        }
        let Some((path, position)) = self.open.get_mut(&fd) else {
            return -EBADF;
        };
        let Some(contents) = self.files.get(path) else {
            return -EBADF;
        };
        if *position >= contents.len() {
            return 0; // a position at or past the end reads zero bytes
        }
        let count = buffer.len().min(contents.len() - *position);
        buffer[..count].copy_from_slice(&contents[*position..*position + count]);
        *position += count;
        if count > 0 {
            if let Some(identity) = self.identities.get(&fd).copied() {
                notify_inotifys(&mut self.inotifys, identity, crate::emu::device::IN_ACCESS, "");
            }
        }
        count as i64
    }

    fn read_at(&mut self, fd: u64, offset: u64, buffer: &mut [u8]) -> i64 {
        let Some((path, _)) = self.open.get(&fd) else {
            return -EBADF;
        };
        let Some(contents) = self.files.get(path) else {
            return -EBADF;
        };
        let Ok(start) = usize::try_from(offset) else {
            return 0;
        };
        if start >= contents.len() {
            return 0;
        }
        let count = buffer.len().min(contents.len() - start);
        buffer[..count].copy_from_slice(&contents[start..start + count]);
        if count > 0 {
            if let Some(identity) = self.identities.get(&fd).copied() {
                notify_inotifys(&mut self.inotifys, identity, crate::emu::device::IN_ACCESS, "");
            }
        }
        count as i64
    }

    fn openat(&mut self, dirfd: i64, path: &str, flags: u64) -> i64 {
        if let Some(kind) = DeviceKind::for_path(path) {
            // Virtual paths never touch the in-memory filesystem, so O_CREAT and O_TRUNC have no effect here.
            if dirfd != AT_FDCWD {
                return -EBADF;
            }
            // Host-seeded property and input streams are read-only no matter which open mode the guest requests.
            let access = if matches!(kind, DeviceKind::Properties | DeviceKind::Input) {
                DeviceAccess::ReadOnly
            } else {
                DeviceAccess::from_flags(flags)
            };
            let fd = match self.fds.allocate() {
                Ok(fd) => fd,
                Err(_) => return -ENOMEM,
            };
            let entry = if kind == DeviceKind::Ashmem {
                if self.next_ashmem_region >= crate::emu::device::MAX_ASHMEM_REGIONS {
                    self.fds.release(fd);
                    return -ENOMEM;
                }
                let region = self.next_ashmem_region;
                self.next_ashmem_region += 1;
                DeviceEntry::with_region(kind, access, region)
            } else {
                DeviceEntry::new(kind, access)
            };
            self.devices.insert(fd, entry);
            let identity = kind.identity();
            self.identities.insert(fd, identity);
            notify_inotifys(&mut self.inotifys, identity, crate::emu::device::IN_OPEN, "");
            return fd as i64;
        }
        if dirfd != AT_FDCWD {
            return -EBADF;
        }
        if !self.files.contains_key(path) {
            return -ENOENT;
        }
        let fd = match self.fds.allocate() {
            Ok(fd) => fd,
            Err(_) => return -ENOMEM,
        };
        if flags & 3 != 0 {
            self.writables.insert(fd);
        }
        self.open.insert(fd, (path.to_string(), 0));
        let identity = memory_path_identity(&self.files, path, 0).ok();
        if let Some(identity) = identity {
            self.identities.insert(fd, identity);
            notify_inotifys(&mut self.inotifys, identity, crate::emu::device::IN_OPEN, "");
        }
        fd as i64
    }

    fn close(&mut self, fd: u64) -> i64 {
        if fd <= 2 {
            return 0;
        }
        if self.devices.remove(&fd).is_some() {
            self.eventfds.remove(&fd); // closing an eventfd descriptor drops its counter with the lease
            self.inotifys.remove(&fd); // an inotify descriptor drops its watches and queue with the lease
            self.fds.release(fd); // closing a device lease drops it and frees the number
            report_close(&mut self.inotifys, &mut self.identities, &mut self.writables, fd);
            return 0;
        }
        match self.open.remove(&fd) {
            Some(_) => {
                self.fds.release(fd);
                report_close(&mut self.inotifys, &mut self.identities, &mut self.writables, fd);
                0
            }
            None => -EBADF,
        }
    }

    fn fd_kind(&mut self, fd: u64) -> FdKind {
        if fd <= 2 {
            return FdKind::Character;
        }
        if self.devices.contains_key(&fd) {
            return FdKind::Character;
        }
        match self.open.get(&fd) {
            Some((path, _)) => match self.files.get(path) {
                Some(contents) => FdKind::Regular(contents.len() as u64),
                None => FdKind::Missing,
            },
            None => FdKind::Missing,
        }
    }

    fn device_entry(&mut self, fd: u64) -> Option<DeviceEntry> {
        self.devices.get(&fd).copied()
    }

    fn set_device_offset(&mut self, fd: u64, offset: u64) {
        if let Some(entry) = self.devices.get_mut(&fd) {
            entry.set_offset(offset);
        }
    }

    fn seek(&mut self, fd: u64, offset: i64, whence: u64) -> i64 {
        if fd <= 2 {
            return -ESPIPE; // scripted stdin and captured stdout/stderr have no file position
        }
        let Some((path, slot)) = self.open.get_mut(&fd) else {
            return -EBADF;
        };
        let Some(contents) = self.files.get(path) else {
            return -EBADF;
        };
        let base: i128 = match whence {
            // SEEK_SET
            0 => 0,
            // SEEK_CUR
            1 => *slot as i128,
            // SEEK_END
            2 => contents.len() as i128,
            _ => return -EINVAL,
        };
        let target = base + i128::from(offset);
        if target < 0 {
            return -EINVAL;
        }
        let Ok(cursor) = usize::try_from(target) else {
            return -EINVAL;
        };
        let Ok(position) = i64::try_from(target) else {
            return -EINVAL;
        };
        *slot = cursor;
        position
    }

    fn create_eventfd(&mut self, initial: u64, flags: u64) -> i64 {
        open_eventfd(&mut self.devices, &mut self.eventfds, &mut self.fds, initial, flags)
    }

    fn eventfd_read(&mut self, fd: u64, buffer: &mut [u8]) -> i64 {
        match self.eventfds.get_mut(&fd) {
            Some(state) => state.read(buffer),
            None => -EBADF,
        }
    }

    fn eventfd_write(&mut self, fd: u64, bytes: &[u8]) -> i64 {
        match self.eventfds.get_mut(&fd) {
            Some(state) => state.write(bytes),
            None => -EBADF,
        }
    }
    fn create_epfd(&mut self) -> i64 {
        open_epfd(&mut self.devices, &mut self.fds, &mut self.next_epoll_region)
    }

    fn create_inotify(&mut self, flags: u64) -> i64 {
        open_inotify(&mut self.devices, &mut self.inotifys, &mut self.fds, flags)
    }

    fn inotify_add_watch(&mut self, fd: u64, path: &str, mask: u32) -> i64 {
        // The kernel verifies the instance before it resolves the path, so a wrong descriptor never reports a
        // path errno.
        if !matches!(self.devices.get(&fd), Some(entry) if entry.kind() == DeviceKind::Inotify) {
            return -EINVAL;
        }
        let identity = memory_path_identity(&self.files, path, mask);
        add_inotify_watch(&self.devices, &mut self.inotifys, fd, mask, identity)
    }

    fn inotify_rm_watch(&mut self, fd: u64, wd: u64) -> i64 {
        remove_inotify_watch(&self.devices, &mut self.inotifys, fd, wd)
    }

    fn inotify_read(&mut self, fd: u64, buffer: &mut [u8]) -> i64 {
        match self.inotifys.get_mut(&fd) {
            Some(state) => state.read(buffer),
            None => -EBADF,
        }
    }

    fn create_memfd(&mut self) -> std::result::Result<i64, i64> {
        open_memfd(&mut self.devices, &mut self.fds, &mut self.next_memfd_region)
    }

    fn poll_ready(&mut self, fd: u64) -> std::result::Result<u32, i64> {
        // An inotify instance answers from its own queue, exactly like the kernel's inotify_poll.
        if let Some(state) = self.inotifys.get(&fd) {
            return Ok(if state.has_pending() {
                crate::emu::device::EPOLLIN | crate::emu::device::EPOLLRDNORM
            } else {
                0
            });
        }
        if let Some(state) = self.eventfds.get(&fd) {
            let mut mask = 0;
            if state.counter() > 0 {
                mask |= crate::emu::device::EPOLLIN | crate::emu::device::EPOLLRDNORM;
            }
            if state.counter() == u64::MAX {
                mask |= crate::emu::device::EPOLLERR;
            }
            if state.counter() < u64::MAX {
                mask |= crate::emu::device::EPOLLOUT | crate::emu::device::EPOLLWRNORM;
            }
            return Ok(mask);
        }
        if fd == 0 {
            return Ok(if self.stdin_position < self.stdin.len() {
                crate::emu::device::EPOLLIN | crate::emu::device::EPOLLRDNORM
            } else {
                0
            });
        }
        if fd <= 2 {
            return Ok(crate::emu::device::EPOLLOUT | crate::emu::device::EPOLLWRNORM);
        }
        let Some((path, slot)) = self.open.get(&fd) else {
            return Err(-EOPNOTSUPP);
        };
        let Some(contents) = self.files.get(path) else {
            return Err(-EOPNOTSUPP);
        };
        let mut mask = crate::emu::device::EPOLLOUT | crate::emu::device::EPOLLWRNORM;
        if *slot < contents.len() {
            mask |= crate::emu::device::EPOLLIN | crate::emu::device::EPOLLRDNORM;
        }
        Ok(mask)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_syscalls_return_enosys_and_getpid_is_one() {
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0x5000);
        machine.regs.set_x(8, 9999);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!((-ENOSYS) as u64, machine.regs.x(0));
        machine.regs.set_x(8, NR_GETPID);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(1, machine.regs.x(0));
    }

    #[test]
    fn syscall_numbers_match_the_aarch64_asm_generic_table() {
        // Every number is read from include/uapi/asm-generic/unistd.h, because a guest issues these values directly.
        assert_eq!(19, NR_EVENTFD2);
        assert_eq!(20, NR_EPOLL_CREATE1);
        assert_eq!(21, NR_EPOLL_CTL);
        assert_eq!(22, NR_EPOLL_PWAIT);
        assert_eq!(26, NR_INOTIFY_INIT1);
        assert_eq!(27, NR_INOTIFY_ADD_WATCH);
        assert_eq!(28, NR_INOTIFY_RM_WATCH);
        assert_eq!(279, NR_MEMFD_CREATE);
        assert_eq!(29, NR_IOCTL);
        assert_eq!(56, NR_OPENAT);
        assert_eq!(57, NR_CLOSE);
        assert_eq!(62, NR_LSEEK);
        assert_eq!(63, NR_READ);
        assert_eq!(64, NR_WRITE);
        assert_eq!(65, NR_READV);
        assert_eq!(66, NR_WRITEV);
        assert_eq!(67, NR_PREAD64);
        assert_eq!(80, NR_FSTAT);
        assert_eq!(93, NR_EXIT);
        assert_eq!(94, NR_EXIT_GROUP);
        assert_eq!(96, NR_SET_TID_ADDRESS);
        assert_eq!(98, NR_FUTEX);
        assert_eq!(99, NR_SET_ROBUST_LIST);
        assert_eq!(101, NR_NANOSLEEP);
        assert_eq!(113, NR_CLOCK_GETTIME);
        assert_eq!(114, NR_CLOCK_GETRES);
        assert_eq!(115, NR_CLOCK_NANOSLEEP);
        assert_eq!(124, NR_SCHED_YIELD);
        assert_eq!(132, NR_SIGALTSTACK);
        assert_eq!(134, NR_RT_SIGACTION);
        assert_eq!(135, NR_RT_SIGPROCMASK);
        assert_eq!(160, NR_UNAME);
        assert_eq!(165, NR_GETRUSAGE);
        assert_eq!(167, NR_PRCTL);
        assert_eq!(172, NR_GETPID);
        assert_eq!(178, NR_GETTID);
        assert_eq!(214, NR_BRK);
        assert_eq!(215, NR_MUNMAP);
        assert_eq!(220, NR_CLONE);
        assert_eq!(222, NR_MMAP);
        assert_eq!(226, NR_MPROTECT);
        assert_eq!(233, NR_MADVISE);
        assert_eq!(261, NR_PRLIMIT64);
        assert_eq!(278, NR_GETRANDOM);
        assert_eq!(293, NR_RSEQ);
    }

    #[test]
    fn property_service_get_copies_a_named_value_and_reports_bounded_errors() {
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        machine.mem.map(0x3000, 0x1000, READ | WRITE).unwrap();
        machine.devices.properties.set("sys.boot_completed", "1").unwrap();
        machine.devices.properties.set("ro.demo", "abc").unwrap();
        // The call record sits at 0x3000, the name at 0x3040, and the value buffer at 0x3080.
        let setup = |machine: &mut Machine, name: &[u8], value_ptr: u64, value_len: u64| {
            machine.mem.write_u64(0x3000, 0x3040).unwrap();
            machine.mem.write_u64(0x3008, name.len() as u64).unwrap();
            machine.mem.write_u64(0x3010, value_ptr).unwrap();
            machine.mem.write_u64(0x3018, value_len).unwrap();
            machine.mem.write(0x3040, name).unwrap();
        };
        let value_bytes = |machine: &Machine, count: usize| -> Vec<u8> {
            let mut bytes = vec![0u8; count];
            machine.mem.read(0x3080, &mut bytes).unwrap();
            bytes
        };

        machine.mem.initialize(0x3080, &[0xAA; 8]).unwrap();
        setup(&mut machine, b"sys.boot_completed", 0x3080, 8);
        assert_eq!(1, property_service_ioctl(&mut machine, PROP_GET, 0x3000));
        assert_eq!(
            vec![b'1', 0, 0xAA],
            value_bytes(&machine, 3),
            "the value plus NUL only touches its own bytes"
        );

        machine.mem.initialize(0x3080, &[0xAA; 8]).unwrap();
        setup(&mut machine, b"ro.demo", 0x3080, 4);
        assert_eq!(3, property_service_ioctl(&mut machine, PROP_GET, 0x3000));
        assert_eq!(
            b"abc\0".to_vec(),
            value_bytes(&machine, 4),
            "a buffer of value length plus NUL fits exactly"
        );

        machine.mem.initialize(0x3080, &[0xAA; 8]).unwrap();
        setup(&mut machine, b"ro.demo", 0x3080, 3);
        assert_eq!(
            -ENOSPC,
            property_service_ioctl(&mut machine, PROP_GET, 0x3000),
            "no room for the NUL"
        );
        assert_eq!(
            vec![0xAA; 8],
            value_bytes(&machine, 8),
            "a short buffer is rejected before any byte is written"
        );

        setup(&mut machine, b"demo.missing", 0xDEAD_0000, 0);
        assert_eq!(
            -ENOENT,
            property_service_ioctl(&mut machine, PROP_GET, 0x3000),
            "a missing property is ENOENT before the buffer is checked"
        );
        setup(&mut machine, b"bad!name", 0x3080, 8);
        assert_eq!(-EINVAL, property_service_ioctl(&mut machine, PROP_GET, 0x3000));
        setup(&mut machine, &[b'a'; PROPERTY_NAME_MAX + 1], 0x3080, 8);
        assert_eq!(-EINVAL, property_service_ioctl(&mut machine, PROP_GET, 0x3000));
        setup(&mut machine, &[0xFF], 0x3080, 8);
        assert_eq!(-EINVAL, property_service_ioctl(&mut machine, PROP_GET, 0x3000));
        assert_eq!(-EFAULT, property_service_ioctl(&mut machine, PROP_GET, 0xDEAD_0000));

        setup(&mut machine, b"ro.demo", 0xDEAD_0000, 8);
        assert_eq!(-EFAULT, property_service_ioctl(&mut machine, PROP_GET, 0x3000));
        assert_eq!(-ENOTTY, property_service_ioctl(&mut machine, PROP_GET + 1, 0x3000));
    }

    #[test]
    fn brk_growth_maps_writable_heap() {
        let mut memory = crate::emu::memory::Memory::new();
        memory.map(0x4000, 4096, READ | WRITE).unwrap();
        let mut machine = Machine::new(memory, 0, 0);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0x5000);
        machine.regs.set_x(8, NR_BRK);
        machine.regs.set_x(0, 0x7000);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(0x7000, machine.regs.x(0));
        machine.mem.write_u64(0x6000, 0xABCD).unwrap();
        assert_eq!(0xABCD, machine.mem.read_u64(0x6000).unwrap());
    }

    #[test]
    fn anonymous_mmap_and_munmap_round_trip() {
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0x5000);
        machine.regs.set_x(8, NR_MMAP);
        machine.regs.set_x(1, 8192);
        machine.regs.set_x(2, 3); // PROT_READ | PROT_WRITE
        machine.regs.set_x(3, 2); // MAP_PRIVATE
        machine.regs.set_x(4, u64::MAX); // fd = -1
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        let base = machine.regs.x(0);
        assert_eq!(MMAP_BASE, base);
        machine.mem.write_u64(base + 4096, 7).unwrap();
        machine.regs.set_x(8, NR_MUNMAP);
        machine.regs.set_x(0, base);
        machine.regs.set_x(1, 8192);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert!(machine.mem.read_u64(base).is_err());
    }

    #[test]
    fn mmap_validates_the_android_flag_set() {
        // MAP_SYNC and its MAP_SHARED_VALIDATE/0x800000 flag group are refused by the surface, so the test names it.
        const MMAP_SYNC: u64 = 0x800000;
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0x5000);
        let mut map = |machine: &mut Machine, state: &mut LinuxState, length: u64, flags: u64, address: u64| -> u64 {
            machine.regs.set_x(8, NR_MMAP);
            machine.regs.set_x(0, address);
            machine.regs.set_x(1, length);
            machine.regs.set_x(2, 3); // PROT_READ | PROT_WRITE
            machine.regs.set_x(3, flags);
            machine.regs.set_x(4, u64::MAX); // fd = -1
            handle_syscall(machine, &mut host, state).unwrap();
            machine.regs.x(0)
        };

        // Android's extra mapping flags map the same way the classic ones do.
        for flags in [
            MMAP_PRIVATE | MMAP_ANONYMOUS,
            MMAP_SHARED | MMAP_ANONYMOUS,
            MMAP_STACK | MMAP_PRIVATE | MMAP_ANONYMOUS,
            MMAP_NORESERVE | MMAP_PRIVATE | MMAP_ANONYMOUS,
            MMAP_POPULATE | MMAP_PRIVATE | MMAP_ANONYMOUS,
        ] {
            let base = map(&mut machine, &mut state, 4096, flags, 0);
            assert_ne!((-EOPNOTSUPP) as u64, base, "flags {flags:#x} must map");
            assert_ne!((-EINVAL) as u64, base, "flags {flags:#x} must map");
        }

        // A missing or doubled mapping type is EINVAL, and an unimplemented flag is EOPNOTSUPP.
        assert_eq!((-EINVAL) as u64, map(&mut machine, &mut state, 4096, MMAP_ANONYMOUS, 0));
        assert_eq!((-EINVAL) as u64, map(&mut machine, &mut state, 4096, MMAP_SHARED | MMAP_PRIVATE, 0));
        assert_eq!(
            (-EOPNOTSUPP) as u64,
            map(&mut machine, &mut state, 4096, MMAP_PRIVATE | 0x40000, 0),
            "MAP_GROWSDOWN is not implemented"
        );
        assert_eq!(
            (-EOPNOTSUPP) as u64,
            map(&mut machine, &mut state, 4096, MMAP_PRIVATE | MMAP_SYNC, 0),
            "MAP_SYNC and MAP_SHARED_VALIDATE are not implemented"
        );

        // MAP_FIXED_NOREPLACE maps a free range but refuses a live one with EEXIST instead of replacing it.
        let first = map(&mut machine, &mut state, 8192, MMAP_PRIVATE | MMAP_ANONYMOUS, 0);
        let result = map(
            &mut machine,
            &mut state,
            4096,
            MMAP_FIXED_NOREPLACE | MMAP_PRIVATE | MMAP_ANONYMOUS,
            first,
        );
        assert_eq!((-EEXIST) as u64, result);
        assert_eq!(
            first + 0x3000,
            map(
                &mut machine,
                &mut state,
                4096,
                MMAP_FIXED_NOREPLACE | MMAP_PRIVATE | MMAP_ANONYMOUS,
                first + 0x3000,
            )
        );
    }

    #[test]
    fn file_backed_mmap_pread_and_fixed_replacement_preserve_file_and_position_semantics() {
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut host = MemoryHost::new();
        host.files
            .insert("lib.so".to_string(), (0..8192).map(|index| (index % 251) as u8).collect());
        let fd = host.openat(AT_FDCWD, "lib.so", 0) as u64;
        let mut state = LinuxState::new(0x5000);
        machine.regs.set_x(8, NR_MMAP);
        machine.regs.set_x(0, 0);
        machine.regs.set_x(1, 8192);
        machine.regs.set_x(2, READ as u64);
        machine.regs.set_x(3, 2); // MAP_PRIVATE
        machine.regs.set_x(4, fd);
        machine.regs.set_x(5, 4096);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        let base = machine.regs.x(0);
        assert_eq!(MMAP_BASE, base);
        assert_eq!(MMAP_BASE + 8192, state.next_mmap);
        for index in [0u64, 1, 255, 256, 4095] {
            assert_eq!(((4096 + index) % 251) as u8, machine.mem.read_u8(base + index).unwrap());
        }

        machine.mem.map(0x9000, 4096, READ | WRITE).unwrap();
        machine.regs.set_x(8, NR_PREAD64);
        machine.regs.set_x(0, fd);
        machine.regs.set_x(1, 0x9000);
        machine.regs.set_x(2, 4);
        machine.regs.set_x(3, 4096);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(4, machine.regs.x(0));
        let expected: Vec<u8> = (4096..4100).map(|index| (index % 251) as u8).collect();
        let mut actual = [0; 4];
        machine.mem.read(0x9000, &mut actual).unwrap();
        assert_eq!(expected, actual.to_vec());
        let mut beginning = [0; 4];
        assert_eq!(4, host.read(fd, &mut beginning));
        assert_eq!([0, 1, 2, 3], beginning, "mmap/pread must not move the descriptor position");

        machine.regs.set_x(8, NR_MMAP);
        machine.regs.set_x(0, base);
        machine.regs.set_x(1, 4096);
        machine.regs.set_x(2, READ as u64);
        machine.regs.set_x(3, 0x12); // MAP_PRIVATE | MAP_FIXED
        machine.regs.set_x(4, fd);
        machine.regs.set_x(5, 0);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(base, machine.regs.x(0));
        assert_eq!(0, machine.mem.read_u8(base).unwrap());
        assert_eq!(1, machine.mem.read_u8(base + 1).unwrap());
        assert!(machine.mem.write_u8(base, 9).is_err());
        assert_eq!(MMAP_BASE + 8192, state.next_mmap, "MAP_FIXED must not advance the bump allocator");
    }

    #[test]
    fn writev_uses_each_iovec_in_order() {
        let mut memory = crate::emu::memory::Memory::new();
        memory.map(0x2000, 8192, READ | WRITE).unwrap();
        memory.initialize(0x2000, b"hello ").unwrap();
        memory.initialize(0x2010, b"vectors").unwrap();
        memory.write_u64(0x3000, 0x2000).unwrap();
        memory.write_u64(0x3008, 6).unwrap();
        memory.write_u64(0x3010, 0x2010).unwrap();
        memory.write_u64(0x3018, 7).unwrap();
        let mut machine = Machine::new(memory, 0, 0);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0);
        machine.regs.set_x(8, NR_WRITEV);
        machine.regs.set_x(0, 1);
        machine.regs.set_x(1, 0x3000);
        machine.regs.set_x(2, 2);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(13, machine.regs.x(0));
        assert_eq!(b"hello vectors", host.stdout().as_slice());
    }

    #[test]
    fn fstat_reports_character_devices_and_regular_files() {
        let mut memory = crate::emu::memory::Memory::new();
        memory.map(0x2000, 4096, READ | WRITE).unwrap();
        let mut machine = Machine::new(memory, 0, 0);
        let mut host = MemoryHost::new();
        host.files.insert("a.txt".to_string(), vec![1, 2, 3, 4, 5]);
        let fd = host.openat(AT_FDCWD, "a.txt", 0) as u64;
        let mut state = LinuxState::new(0);
        machine.regs.set_x(8, NR_FSTAT);
        machine.regs.set_x(0, fd);
        machine.regs.set_x(1, 0x2000);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(0, machine.regs.x(0));
        assert_eq!(0o100644, machine.mem.read_u32(0x2000 + 16).unwrap());
        assert_eq!(5, machine.mem.read_u64(0x2000 + 48).unwrap());
        machine.regs.set_x(0, 1); // stdout is a character device
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(0o020620, machine.mem.read_u32(0x2000 + 16).unwrap());
    }

    #[test]
    fn clone_spawns_a_thread_that_shares_memory_and_a_futex_wakes_its_parent() {
        let mut memory = crate::emu::memory::Memory::new();
        memory.map(0x3000, 8192, READ | WRITE).unwrap();
        memory.write_u32(0x3000, 7).unwrap();
        let mut machine = Machine::new(memory, 0x1000, 0x8000);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0);
        machine.regs.set_x(8, NR_CLONE);
        machine
            .regs
            .set_x(0, CLONE_VM | CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID);
        machine.regs.set_x(1, 0x5000);
        machine.regs.set_x(2, 0x3008);
        machine.regs.set_x(3, 0x3400);
        machine.regs.set_x(4, 0x300C);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(2, machine.regs.x(0));
        assert_eq!(2, machine.mem.read_u32(0x3008).unwrap());
        assert_eq!(2, state.threads.len());
        let child = state.threads.get(&2).unwrap();
        assert_eq!(0x5000, child.regs.sp);
        assert_eq!(0x3400, child.regs.tpidr);
        assert_eq!(0, child.regs.x(0));

        machine.regs.set_x(8, NR_FUTEX);
        machine.regs.set_x(0, 0x3000);
        machine.regs.set_x(1, 0);
        machine.regs.set_x(2, 7);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(2, state.current);
        assert_eq!(
            ThreadStatus::WaitingFutex {
                address: 0x3000,
                bitset: u32::MAX
            },
            state.threads.get(&1).unwrap().status
        );

        machine.regs.set_x(8, NR_FUTEX);
        machine.regs.set_x(0, 0x3000);
        machine.regs.set_x(1, 1);
        machine.regs.set_x(2, 1);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(1, machine.regs.x(0));
        assert_eq!(ThreadStatus::Runnable, state.threads.get(&1).unwrap().status);

        machine.regs.set_x(8, NR_EXIT);
        machine.regs.set_x(0, 0);
        assert!(handle_syscall(&mut machine, &mut host, &mut state).unwrap().is_none());
        assert_eq!(1, state.current);
        assert!(!state.threads.contains_key(&2));
        assert_eq!(0, machine.mem.read_u32(0x300C).unwrap());
        assert_eq!(0, machine.regs.x(0));
    }

    #[test]
    fn clone_without_shared_memory_and_mismatched_futex_waits_fail_cleanly() {
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0x1000, 0x8000);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0);
        machine.regs.set_x(8, NR_CLONE);
        machine.regs.set_x(0, 0);
        machine.regs.set_x(1, 0x5000);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!((-ENOSYS) as u64, machine.regs.x(0));
        assert_eq!(1, state.threads.len());

        let mut memory = crate::emu::memory::Memory::new();
        memory.map(0x3000, 4096, READ | WRITE).unwrap();
        memory.write_u32(0x3000, 9).unwrap();
        let mut machine = Machine::new(memory, 0x1000, 0x8000);
        machine.regs.set_x(8, NR_FUTEX);
        machine.regs.set_x(0, 0x3000);
        machine.regs.set_x(1, 0);
        machine.regs.set_x(2, 7);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!((-EAGAIN) as u64, machine.regs.x(0));
        assert_eq!(ThreadStatus::Runnable, state.threads.get(&1).unwrap().status);
    }

    #[test]
    fn std_host_seek_moves_the_file_cursor() {
        let directory = std::env::temp_dir().join(format!("aemu-host-seek-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("data.bin");
        std::fs::write(&path, b"data").unwrap();

        let mut memory = crate::emu::memory::Memory::new();
        memory.map(0x1000, 0x4000, READ | WRITE).unwrap();
        let mut machine = Machine::new(memory, 0x8000, 0);
        let mut host = StdHost::new();
        let mut state = LinuxState::new(0);

        let path_text = path.to_str().unwrap();
        machine.mem.initialize(0x3000, path_text.as_bytes()).unwrap();
        machine.mem.write_u8(0x3000 + path_text.len() as u64, 0).unwrap();
        machine.regs.set_x(8, NR_OPENAT);
        machine.regs.set_x(0, AT_FDCWD as u64);
        machine.regs.set_x(1, 0x3000);
        machine.regs.set_x(2, 0);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        let fd = machine.regs.x(0);
        assert!(fd >= 3, "a real host file receives the first free descriptor");

        machine.regs.set_x(8, NR_LSEEK);
        machine.regs.set_x(0, fd);
        machine.regs.set_x(1, 1);
        machine.regs.set_x(2, 0);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(1, machine.regs.x(0));

        machine.regs.set_x(8, NR_LSEEK);
        machine.regs.set_x(0, fd);
        machine.regs.set_x(1, 1);
        machine.regs.set_x(2, 1);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(2, machine.regs.x(0), "SEEK_CUR advances from the file position");

        machine.regs.set_x(8, NR_LSEEK);
        machine.regs.set_x(0, fd);
        machine.regs.set_x(1, (-3i64) as u64);
        machine.regs.set_x(2, 2);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(1, machine.regs.x(0), "SEEK_END walks back into the file");

        machine.regs.set_x(8, NR_LSEEK);
        machine.regs.set_x(0, fd);
        machine.regs.set_x(1, 5);
        machine.regs.set_x(2, 2);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(9, machine.regs.x(0), "a real file may seek past the end");

        machine.regs.set_x(8, NR_READ);
        machine.regs.set_x(0, fd);
        machine.regs.set_x(1, 0x2000);
        machine.regs.set_x(2, 2);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(0, machine.regs.x(0), "a read past the end returns zero bytes");

        machine.regs.set_x(8, NR_CLOSE);
        machine.regs.set_x(0, fd);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(0, machine.regs.x(0));

        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn prctl_round_trips_the_thread_name_and_flags_it_owns() {
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0x5000);
        machine.mem.map(0x3000, 0x1000, READ | WRITE).unwrap();
        let name = |machine: &mut Machine| {
            let mut buffer = [0u8; 16];
            machine.mem.read(0x3000, &mut buffer).unwrap();
            buffer
        };

        // A 16-byte name needs a NUL inside those 16 bytes or Linux refuses it.
        machine.mem.initialize(0x3000, b"render_thread\0").unwrap();
        machine.regs.set_x(8, NR_PRCTL);
        machine.regs.set_x(0, PR_SET_NAME);
        machine.regs.set_x(1, 0x3000);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(0, machine.regs.x(0));
        machine.mem.initialize(0x3000, &[0xFF; 16]).unwrap();
        machine.regs.set_x(0, PR_GET_NAME);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(0, machine.regs.x(0));
        assert_eq!(b"render_thread\0", &name(&mut machine)[..14]);

        machine.mem.initialize(0x3000, &[b'x'; 16]).unwrap();
        machine.regs.set_x(0, PR_SET_NAME);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!((-EINVAL) as u64, machine.regs.x(0), "an unterminated 16-byte name is not a comm");

        machine.mem.initialize(0x3000, b"surfaceflinger\0\0").unwrap();
        machine.regs.set_x(0, PR_SET_NAME);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(0, machine.regs.x(0));
        machine.mem.initialize(0x3000, &[0xFF; 16]).unwrap();
        machine.regs.set_x(0, PR_GET_NAME);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(0, machine.regs.x(0));
        assert_eq!(b"surfaceflinger\0\0", &name(&mut machine)[..16]);
    }

    #[test]
    fn prctl_validates_pointers_flags_and_options() {
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0x5000);
        // A helper that issues one prctl with all five argument registers stated, so a leftover register from an
        // earlier request can never turn into an accidental -EINVAL.
        let call = |machine: &mut Machine, host: &mut MemoryHost, state: &mut LinuxState, option: u64, arguments: [u64; 5]| -> u64 {
            machine.regs.set_x(8, NR_PRCTL);
            machine.regs.set_x(0, option);
            for (index, value) in arguments.into_iter().enumerate() {
                machine.regs.set_x(index as u8 + 1, value);
            }
            handle_syscall(machine, host, state).unwrap();
            machine.regs.x(0)
        };

        // Linux starts every task dumpable, and a value outside {0, 1} is refused.
        assert_eq!(1, call(&mut machine, &mut host, &mut state, PR_GET_DUMPABLE, [0; 5]));
        assert_eq!(0, call(&mut machine, &mut host, &mut state, PR_SET_DUMPABLE, [0, 0, 0, 0, 0]));
        assert_eq!(0, call(&mut machine, &mut host, &mut state, PR_GET_DUMPABLE, [0; 5]));
        assert_eq!(0, call(&mut machine, &mut host, &mut state, PR_SET_DUMPABLE, [1, 0, 0, 0, 0]));
        assert_eq!(1, call(&mut machine, &mut host, &mut state, PR_GET_DUMPABLE, [0; 5]));
        assert_eq!(
            (-EINVAL) as u64,
            call(&mut machine, &mut host, &mut state, PR_SET_DUMPABLE, [2, 0, 0, 0, 0])
        );
        // The getters refuse a non-zero spare register, exactly like the kernel.
        assert_eq!(
            (-EINVAL) as u64,
            call(&mut machine, &mut host, &mut state, PR_GET_DUMPABLE, [1, 0, 0, 0, 0])
        );

        // An unreadable name pointer is EFAULT, not EINVAL.
        assert_eq!(
            (-EFAULT) as u64,
            call(&mut machine, &mut host, &mut state, PR_SET_NAME, [0xdead_0000, 0, 0, 0, 0])
        );

        // no_new_privs is one-way and takes exactly (1, 0, 0, 0).
        assert_eq!(0, call(&mut machine, &mut host, &mut state, PR_GET_NO_NEW_PRIVS, [0; 5]));
        assert_eq!(0, call(&mut machine, &mut host, &mut state, PR_SET_NO_NEW_PRIVS, [1, 0, 0, 0, 0]));
        assert_eq!(1, call(&mut machine, &mut host, &mut state, PR_GET_NO_NEW_PRIVS, [0; 5]));
        assert_eq!(
            (-EINVAL) as u64,
            call(&mut machine, &mut host, &mut state, PR_SET_NO_NEW_PRIVS, [1, 5, 0, 0, 0]),
            "only the five-argument request is accepted"
        );

        // AArch64 pointer-authentication and tagged-address controls the interpreter can answer.
        assert_eq!(0, call(&mut machine, &mut host, &mut state, PR_PAC_RESET_KEYS, [0xF, 0, 0, 0, 0]));
        assert_eq!(
            (-EINVAL) as u64,
            call(&mut machine, &mut host, &mut state, PR_PAC_RESET_KEYS, [0x10, 0, 0, 0, 0])
        );
        assert_eq!(
            0,
            call(&mut machine, &mut host, &mut state, PR_SET_TAGGED_ADDR_CTRL, [0, 0, 0, 0, 0])
        );
        assert_eq!(
            (-EINVAL) as u64,
            call(&mut machine, &mut host, &mut state, PR_SET_TAGGED_ADDR_CTRL, [1, 0, 0, 0, 0])
        );
        assert_eq!(0, call(&mut machine, &mut host, &mut state, PR_GET_TAGGED_ADDR_CTRL, [0; 5]));

        // Every unlisted option, including the ones this surface deliberately rejects, is EINVAL.
        for option in [1u64, 22, 29, 36, 0x59616d61, 0x53564d41] {
            assert_eq!(
                (-EINVAL) as u64,
                call(&mut machine, &mut host, &mut state, option, [0, 0, 0, 0, 0]),
                "option {option} has no bounded answer"
            );
        }
    }

    #[test]
    fn prctl_state_survives_a_snapshot_round_trip() {
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0x5000);
        machine.mem.map(0x3000, 0x1000, READ | WRITE).unwrap();
        let call = |machine: &mut Machine, host: &mut MemoryHost, state: &mut LinuxState, option: u64, arguments: [u64; 5]| -> u64 {
            machine.regs.set_x(8, NR_PRCTL);
            machine.regs.set_x(0, option);
            for (index, value) in arguments.into_iter().enumerate() {
                machine.regs.set_x(index as u8 + 1, value);
            }
            handle_syscall(machine, host, state).unwrap();
            machine.regs.x(0)
        };

        machine.mem.initialize(0x3000, b"audit\0").unwrap();
        assert_eq!(0, call(&mut machine, &mut host, &mut state, PR_SET_NAME, [0x3000, 0, 0, 0, 0]));
        assert_eq!(0, call(&mut machine, &mut host, &mut state, PR_SET_NO_NEW_PRIVS, [1, 0, 0, 0, 0]));

        let mut out = Writer::new();
        state.encode(&mut out).unwrap();
        let mut reader = Reader::new(out.as_bytes());
        let mut restored = LinuxState::decode(&mut reader).unwrap();
        reader.finish().unwrap();

        assert_eq!(1, call(&mut machine, &mut host, &mut restored, PR_GET_NO_NEW_PRIVS, [0; 5]));
        machine.mem.initialize(0x3000, &[0xFF; 16]).unwrap();
        assert_eq!(0, call(&mut machine, &mut host, &mut restored, PR_GET_NAME, [0x3000, 0, 0, 0, 0]));
        let mut comm = [0u8; 16];
        machine.mem.read(0x3000, &mut comm).unwrap();
        assert_eq!(b"audit\0\0\0\0\0\0\0\0\0\0\0", &comm[..16]);
    }

    #[test]
    fn sigaltstack_records_and_reports_the_requested_signal_stack() {
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0x5000);
        machine.mem.map(0x3000, 0x1000, READ | WRITE).unwrap();
        machine.mem.map(0x6000, 0x2000, READ | WRITE).unwrap();
        let call = |machine: &mut Machine, host: &mut MemoryHost, state: &mut LinuxState, new: u64, old: u64| -> u64 {
            machine.regs.set_x(8, NR_SIGALTSTACK);
            machine.regs.set_x(0, new);
            machine.regs.set_x(1, old);
            handle_syscall(machine, host, state).unwrap();
            machine.regs.x(0)
        };
        let write_stack = |machine: &mut Machine, address: u64, base: u64, flags: u32, size: u64| {
            machine.mem.write_u64(address, base).unwrap();
            machine.mem.write_u32(address + 8, flags).unwrap();
            machine.mem.write_u32(address + 12, 0).unwrap();
            machine.mem.write_u64(address + 16, size).unwrap();
        };

        // An untouched thread reports the zeroed stack, and the query needs no argument validation.
        assert_eq!(0, call(&mut machine, &mut host, &mut state, 0, 0x3000));
        assert_eq!(0, machine.mem.read_u64(0x3000).unwrap());
        assert_eq!(0, machine.mem.read_u64(0x3000 + 16).unwrap());

        // A request needs the AArch64 minimum size; below it the kernel answers ENOMEM.
        write_stack(&mut machine, 0x3000, 0x6000, 0, MINSIGSTKSZ - 1);
        assert_eq!((-ENOMEM) as u64, call(&mut machine, &mut host, &mut state, 0x3000, 0));
        write_stack(&mut machine, 0x3000, 0x6000, SS_ONSTACK as u32, MINSIGSTKSZ);
        assert_eq!((-EINVAL) as u64, call(&mut machine, &mut host, &mut state, 0x3000, 0));
        write_stack(&mut machine, 0x3000, 0x6000, 4, MINSIGSTKSZ);
        assert_eq!((-EINVAL) as u64, call(&mut machine, &mut host, &mut state, 0x3000, 0));

        // A valid request is accepted, and the next query reports it back verbatim.
        write_stack(&mut machine, 0x3000, 0x6000, 0, MINSIGSTKSZ);
        assert_eq!(0, call(&mut machine, &mut host, &mut state, 0x3000, 0));
        machine.mem.initialize(0x6000, &[0xFF; 24]).unwrap();
        assert_eq!(0, call(&mut machine, &mut host, &mut state, 0, 0x6000));
        assert_eq!(0x6000, machine.mem.read_u64(0x6000).unwrap());
        assert_eq!(0, machine.mem.read_u32(0x6000 + 8).unwrap());
        assert_eq!(MINSIGSTKSZ, machine.mem.read_u64(0x6000 + 16).unwrap());

        // A disabled request must be an all-zero struct, and it clears the recorded range.
        write_stack(&mut machine, 0x3000, 0x6000, SS_DISABLE as u32, 0);
        assert_eq!(0, call(&mut machine, &mut host, &mut state, 0x3000, 0));
        assert_eq!(0, call(&mut machine, &mut host, &mut state, 0, 0x6000));
        assert_eq!(SS_DISABLE as u32, machine.mem.read_u32(0x6000 + 8).unwrap());
        assert_eq!(0, machine.mem.read_u64(0x6000 + 16).unwrap());
        write_stack(&mut machine, 0x3000, 0x6000, SS_DISABLE as u32, 8);
        assert_eq!(0, call(&mut machine, &mut host, &mut state, 0x3000, 0));
        assert_eq!(0, call(&mut machine, &mut host, &mut state, 0, 0x6000));
        assert_eq!(0, machine.mem.read_u64(0x6000 + 16).unwrap());

        // A truncated struct is EFAULT, and the old value is still written first when it is readable.
        assert_eq!((-EFAULT) as u64, call(&mut machine, &mut host, &mut state, 0xdead_0000, 0x6000));
        assert_eq!(0, call(&mut machine, &mut host, &mut state, 0x3000, 0x7000));
    }

    #[test]
    fn sigaltstack_state_survives_a_snapshot_round_trip() {
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0x5000);
        machine.mem.map(0x3000, 0x1000, READ | WRITE).unwrap();
        machine.mem.map(0x6000, 0x2000, READ | WRITE).unwrap();
        machine.mem.write_u64(0x3000, 0x6000).unwrap();
        machine.mem.write_u32(0x3000 + 8, 0).unwrap();
        machine.mem.write_u64(0x3000 + 16, MINSIGSTKSZ).unwrap();
        machine.regs.set_x(8, NR_SIGALTSTACK);
        machine.regs.set_x(0, 0x3000);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(0, machine.regs.x(0));

        let mut out = Writer::new();
        state.encode(&mut out).unwrap();
        let mut reader = Reader::new(out.as_bytes());
        let mut restored = LinuxState::decode(&mut reader).unwrap();
        reader.finish().unwrap();
        machine.mem.initialize(0x6000, &[0xFF; 24]).unwrap();
        machine.regs.set_x(8, NR_SIGALTSTACK);
        machine.regs.set_x(0, 0);
        machine.regs.set_x(1, 0x6000);
        handle_syscall(&mut machine, &mut host, &mut restored).unwrap();
        assert_eq!(0x6000, machine.mem.read_u64(0x6000).unwrap());
        assert_eq!(MINSIGSTKSZ, machine.mem.read_u64(0x6000 + 16).unwrap());
    }

    #[test]
    fn uname_writes_every_deterministic_field_and_faults_an_unmapped_buffer() {
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0x5000);
        machine.mem.map(0x3000, 0x1000, READ | WRITE).unwrap();
        let field = |machine: &Machine, index: usize| -> Vec<u8> {
            let start = index * UTSNAME_FIELD_BYTES;
            let mut bytes = vec![0u8; UTSNAME_FIELD_BYTES];
            machine.mem.read(0x3000 + start as u64, &mut bytes).unwrap();
            bytes
        };

        machine.regs.set_x(8, NR_UNAME);
        machine.regs.set_x(0, 0x3000);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(0, machine.regs.x(0));

        // Each field is NUL-padded inside its 65-byte slot, and the six slots fill the 390-byte struct exactly.
        let system = field(&machine, 0);
        assert_eq!(b"Linux", &system[..5]);
        assert_eq!(0, system[UTSNAME_SYSTEM.len() + 1]);
        assert_eq!(b"localhost", &field(&machine, 1)[..9]);
        assert_eq!(b"0.2.0-aemu", &field(&machine, 2)[..10]);
        assert_eq!(
            b"AEmulator-CLI bounded AArch64 interpreter",
            &field(&machine, 3)[..UTSNAME_VERSION.len()]
        );
        let machine_field = field(&machine, 4);
        assert_eq!(b"aarch64", &machine_field[..7]);
        assert_eq!(b"(none)", &field(&machine, 5)[..6]);

        // The answer is deterministic: a second call writes the same bytes over a cleared buffer.
        machine.mem.initialize(0x3000, &[0xAA; UTSNAME_TOTAL_BYTES]).unwrap();
        machine.regs.set_x(0, 0x3000);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(0, machine.regs.x(0));
        assert_eq!(b"Linux", &field(&machine, 0)[..5]);

        // A buffer the guest cannot write is EFAULT, not a zero-filled guess.
        machine.regs.set_x(0, 0xdead_0000);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!((-EFAULT) as u64, machine.regs.x(0));
    }

    #[test]
    fn getrusage_reports_the_guest_virtual_time_and_refuses_other_targets() {
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0x5000);
        machine.mem.map(0x3000, 0x1000, READ | WRITE).unwrap();
        let read_value = |machine: &Machine, offset: u64| machine.mem.read_u64(0x3000 + offset).unwrap();
        // The virtual clock advances one millisecond per clock_gettime, so hold it at a known value.
        state.vtime_ns = 2 * 1_000_000_000 + 500 * 1_000_000 + 250 * 1_000;

        machine.regs.set_x(8, NR_GETRUSAGE);
        machine.regs.set_x(0, RUSAGE_SELF);
        machine.regs.set_x(1, 0x3000);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(0, machine.regs.x(0));
        assert_eq!(2, read_value(&machine, 0), "ru_utime seconds");
        assert_eq!(500_250, read_value(&machine, 8), "ru_utime microseconds");
        assert_eq!(0, read_value(&machine, 16), "ru_stime has no host scheduler");
        assert_eq!(0, read_value(&machine, 24));
        for index in 0..RUSAGE_COUNTERS {
            assert_eq!(0, read_value(&machine, 32 + 8 * index as u64), "counter {index} is bounded to zero");
        }

        // RUSAGE_CHILDREN uses the kernel's -1 request value and reports zeros.
        machine.mem.initialize(0x3000, &[0xAA; RUSAGE_TOTAL_BYTES]).unwrap();
        machine.regs.set_x(0, RUSAGE_CHILDREN);
        machine.regs.set_x(1, 0x3000);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(0, machine.regs.x(0));
        assert_eq!(0, read_value(&machine, 0));
        assert_eq!(0, read_value(&machine, 8));

        // An unknown target is EINVAL and an unwritable buffer is EFAULT.
        machine.regs.set_x(0, 3);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!((-EINVAL) as u64, machine.regs.x(0));
        machine.regs.set_x(0, RUSAGE_SELF);
        machine.regs.set_x(1, 0xdead_0000);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!((-EFAULT) as u64, machine.regs.x(0));
    }

    #[test]
    fn eventfd_creates_reads_writes_and_refuses_what_it_cannot_answer() {
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0x5000);
        machine.mem.map(0x3000, 0x1000, READ | WRITE).unwrap();
        let read_record = |machine: &mut Machine| {
            let mut bytes = [0u8; 8];
            machine.mem.read(0x3000, &mut bytes).unwrap();
            u64::from_le_bytes(bytes)
        };
        let write_record = |machine: &mut Machine, value: u64| {
            machine.mem.write_u64(0x3000, value).unwrap();
        };
        let call = |machine: &mut Machine, host: &mut MemoryHost, state: &mut LinuxState, number: u64, arguments: [u64; 6]| -> u64 {
            machine.regs.set_x(8, number);
            for (index, value) in arguments.into_iter().enumerate() {
                machine.regs.set_x(index as u8, value);
            }
            handle_syscall(machine, host, state).unwrap();
            machine.regs.x(0)
        };

        // A non-blocking eventfd starts at the requested counter and reports the kernel's anonymous-inode shape.
        let nonblock = crate::emu::device::EFD_NONBLOCK;
        let semaphore = crate::emu::device::EFD_SEMAPHORE;
        let cloexec = crate::emu::device::EFD_CLOEXEC;
        let fd = call(&mut machine, &mut host, &mut state, NR_EVENTFD2, [7, nonblock, 0, 0, 0, 0]);
        assert_eq!(3, fd, "the first descriptor of a fresh host is 3");
        machine.mem.initialize(0x3000, &[0xFF; 8]).unwrap();
        assert_eq!(8, call(&mut machine, &mut host, &mut state, NR_READ, [fd, 0x3000, 8, 0, 0, 0]));
        assert_eq!(7, read_record(&mut machine), "a plain read drains the whole counter");
        assert_eq!(
            (-EAGAIN) as u64,
            call(&mut machine, &mut host, &mut state, NR_READ, [fd, 0x3000, 8, 0, 0, 0]),
            "an empty non-blocking counter answers EAGAIN"
        );
        assert_eq!(
            (-EINVAL) as u64,
            call(&mut machine, &mut host, &mut state, NR_READ, [fd, 0x3000, 4, 0, 0, 0]),
            "a record shorter than eight bytes is EINVAL"
        );
        assert_eq!(
            (-ENOTTY) as u64,
            call(&mut machine, &mut host, &mut state, NR_IOCTL, [fd, 0, 0x3000, 0, 0, 0])
        );
        assert_eq!(
            0,
            call(&mut machine, &mut host, &mut state, NR_LSEEK, [fd, 0, 0, 0, 0, 0]),
            "the kernel attaches noop_llseek to an eventfd"
        );
        machine.regs.set_x(0, fd);
        machine.regs.set_x(1, 0x3000);
        machine.regs.set_x(8, NR_FSTAT);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(0, machine.regs.x(0));
        assert_eq!(
            0o100600,
            machine.mem.read_u32(0x3000 + 16).unwrap(),
            "an anonymous inode is a regular file"
        );
        assert_eq!(0, machine.mem.read_u64(0x3000 + 48).unwrap());

        // A write of exactly eight bytes adds to the counter, and the sentinel value is refused.
        write_record(&mut machine, 4);
        assert_eq!(8, call(&mut machine, &mut host, &mut state, NR_WRITE, [fd, 0x3000, 8, 0, 0, 0]));
        machine.mem.initialize(0x3000, &[0xFF; 8]).unwrap();
        assert_eq!(8, call(&mut machine, &mut host, &mut state, NR_READ, [fd, 0x3000, 8, 0, 0, 0]));
        assert_eq!(4, read_record(&mut machine));
        assert_eq!(
            (-EINVAL) as u64,
            call(&mut machine, &mut host, &mut state, NR_WRITE, [fd, 0x3000, 4, 0, 0, 0]),
            "a write must be exactly eight bytes"
        );
        write_record(&mut machine, u64::MAX);
        assert_eq!(
            (-EINVAL) as u64,
            call(&mut machine, &mut host, &mut state, NR_WRITE, [fd, 0x3000, 8, 0, 0, 0]),
            "the u64::MAX sentinel is not a writable value"
        );
        write_record(&mut machine, u64::MAX - 1);
        assert_eq!(8, call(&mut machine, &mut host, &mut state, NR_WRITE, [fd, 0x3000, 8, 0, 0, 0]));
        write_record(&mut machine, 2);
        assert_eq!(
            (-EAGAIN) as u64,
            call(&mut machine, &mut host, &mut state, NR_WRITE, [fd, 0x3000, 8, 0, 0, 0]),
            "a sum past u64::MAX is refused instead of wrapped"
        );
        assert_eq!(0, call(&mut machine, &mut host, &mut state, NR_CLOSE, [fd, 0, 0, 0, 0, 0]));
        assert_eq!(
            (-EBADF) as u64,
            call(&mut machine, &mut host, &mut state, NR_READ, [fd, 0x3000, 8, 0, 0, 0]),
            "closing the descriptor drops its counter"
        );
        assert_eq!(0, host.eventfds.len(), "no counter survives a close");

        // EFD_SEMAPHORE reads one unit at a time, and unknown flags are EINVAL while blocking is EOPNOTSUPP.
        let semaphore = call(
            &mut machine,
            &mut host,
            &mut state,
            NR_EVENTFD2,
            [3, nonblock | semaphore, 0, 0, 0, 0],
        );
        machine.mem.initialize(0x3000, &[0xFF; 8]).unwrap();
        assert_eq!(
            8,
            call(&mut machine, &mut host, &mut state, NR_READ, [semaphore, 0x3000, 8, 0, 0, 0])
        );
        assert_eq!(1, read_record(&mut machine), "semaphore mode hands out one unit per read");
        assert_eq!(
            8,
            call(&mut machine, &mut host, &mut state, NR_READ, [semaphore, 0x3000, 8, 0, 0, 0])
        );
        assert_eq!(1, read_record(&mut machine));
        assert_eq!(
            8,
            call(&mut machine, &mut host, &mut state, NR_READ, [semaphore, 0x3000, 8, 0, 0, 0])
        );
        assert_eq!(1, read_record(&mut machine));
        assert_eq!(
            (-EAGAIN) as u64,
            call(&mut machine, &mut host, &mut state, NR_READ, [semaphore, 0x3000, 8, 0, 0, 0])
        );
        assert_eq!(
            (-EINVAL) as u64,
            call(&mut machine, &mut host, &mut state, NR_EVENTFD2, [0, 0x40, 0, 0, 0, 0])
        );
        assert_eq!(
            (-EOPNOTSUPP) as u64,
            call(&mut machine, &mut host, &mut state, NR_EVENTFD2, [0, 0, 0, 0, 0, 0]),
            "a blocking eventfd cannot park a guest thread in the bounded surface"
        );
        assert_eq!(
            (-EOPNOTSUPP) as u64,
            call(&mut machine, &mut host, &mut state, NR_EVENTFD2, [0, cloexec, 0, 0, 0, 0])
        );
    }

    #[test]
    fn eventfd_state_round_trips_through_the_device_bus_free_counter_abi() {
        // The counter is a pure device object, so the ABI is exercised directly without the host.
        let nonblock = crate::emu::device::EFD_NONBLOCK;
        let semaphore = crate::emu::device::EFD_SEMAPHORE;
        let flags = crate::emu::device::eventfd_request(nonblock | semaphore);
        let flags = match flags {
            crate::emu::device::EventFdRequest::Accepted(parsed) => parsed,
            _ => unreachable!(),
        };
        let mut state = crate::emu::device::EventFdState::new(3, flags);
        let mut bytes = [0u8; 8];
        for expected in [1u64, 1, 1] {
            assert_eq!(8, state.read(&mut bytes));
            assert_eq!(expected, u64::from_le_bytes(bytes), "semaphore mode hands out one unit per read");
        }
        assert_eq!(-EAGAIN, state.read(&mut bytes), "an empty semaphore counter answers EAGAIN");
        assert_eq!(-EINVAL, state.read(&mut [0u8; 4]), "a short record is EINVAL");
        assert_eq!(-EINVAL, state.write(&[0; 7]), "a write must be exactly eight bytes");
        assert_eq!(8, state.write(&1u64.to_le_bytes()));
        assert_eq!(8, state.read(&mut bytes));
        assert_eq!(1, u64::from_le_bytes(bytes));
        assert_eq!(8, state.write(&(u64::MAX - 1).to_le_bytes()));
        assert_eq!(-EAGAIN, state.write(&2u64.to_le_bytes()), "a sum past u64::MAX is refused");
        assert_eq!(8, state.write(&0u64.to_le_bytes()), "writing zero adds nothing but is accepted");
    }

    #[test]
    fn epoll_create1_rejects_unknown_flags_and_binds_one_instance() {
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0x5000);
        machine.mem.map(0x3000, 0x1000, READ | WRITE).unwrap();
        let call = |machine: &mut Machine, host: &mut MemoryHost, state: &mut LinuxState, number: u64, arguments: [u64; 6]| -> u64 {
            machine.regs.set_x(8, number);
            for (index, value) in arguments.into_iter().enumerate() {
                machine.regs.set_x(index as u8, value);
            }
            handle_syscall(machine, host, state).unwrap();
            machine.regs.x(0)
        };

        // Only EPOLL_CLOEXEC is a legal create flag; the kernel answers EINVAL for anything else.
        assert_eq!(
            (-EINVAL) as u64,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_CREATE1, [0x1, 0, 0, 0, 0, 0])
        );
        assert_eq!(
            (-EINVAL) as u64,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_CREATE1, [0x800, 0, 0, 0, 0, 0])
        );
        let epfd = call(&mut machine, &mut host, &mut state, NR_EPOLL_CREATE1, [0x80000, 0, 0, 0, 0, 0]);
        assert_eq!(3, epfd, "the first descriptor of a fresh host is 3");
        let second = call(&mut machine, &mut host, &mut state, NR_EPOLL_CREATE1, [0, 0, 0, 0, 0, 0]);
        assert_eq!(4, second, "each instance takes its own descriptor");
        assert_eq!(2, machine.devices.epolls.len());

        // An epoll instance is an anonymous inode with no stream data path.
        machine.regs.set_x(8, NR_FSTAT);
        machine.regs.set_x(0, epfd);
        machine.regs.set_x(1, 0x3000);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(0, machine.regs.x(0));
        assert_eq!(0o100600, machine.mem.read_u32(0x3000 + 16).unwrap());
        assert_eq!(
            (-EINVAL) as u64,
            call(&mut machine, &mut host, &mut state, NR_READ, [epfd, 0x3000, 8, 0, 0, 0])
        );
        assert_eq!(
            (-EINVAL) as u64,
            call(&mut machine, &mut host, &mut state, NR_WRITE, [epfd, 0x3000, 8, 0, 0, 0])
        );
        assert_eq!(
            (-ESPIPE) as u64,
            call(&mut machine, &mut host, &mut state, NR_LSEEK, [epfd, 0, 0, 0, 0, 0])
        );
    }

    #[test]
    fn epoll_ctl_validates_the_request_exactly_like_the_kernel() {
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0x5000);
        machine.mem.map(0x3000, 0x1000, READ | WRITE).unwrap();
        let open_eventfd = |machine: &mut Machine, host: &mut MemoryHost, state: &mut LinuxState, value: u64| -> u64 {
            machine.regs.set_x(8, NR_EVENTFD2);
            machine.regs.set_x(0, value);
            machine.regs.set_x(1, crate::emu::device::EFD_NONBLOCK);
            handle_syscall(machine, host, state).unwrap();
            machine.regs.x(0)
        };
        let write_event = |machine: &mut Machine, address: u64, events: u32, data: u64| {
            machine.mem.write_u32(address, events).unwrap();
            machine.mem.write_u64(address + 8, data).unwrap();
        };
        let call = |machine: &mut Machine, host: &mut MemoryHost, state: &mut LinuxState, number: u64, arguments: [u64; 6]| -> u64 {
            machine.regs.set_x(8, number);
            for (index, value) in arguments.into_iter().enumerate() {
                machine.regs.set_x(index as u8, value);
            }
            handle_syscall(machine, host, state).unwrap();
            machine.regs.x(0)
        };

        let epfd = call(&mut machine, &mut host, &mut state, NR_EPOLL_CREATE1, [0, 0, 0, 0, 0, 0]);
        let eventfd = open_eventfd(&mut machine, &mut host, &mut state, 0);

        // A record that crosses the page end is EFAULT before any descriptor is inspected, like the kernel's
        // copy_from_user; a record that ends exactly at the page boundary is fully readable.
        write_event(&mut machine, 0x3000, crate::emu::device::EPOLLIN, 0x51);
        assert_eq!(
            0,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_CTL, [epfd, 1, eventfd, 0x3ff0, 0, 0])
        );
        assert_eq!(
            0,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_CTL, [epfd, 2, eventfd, 0x3000, 0, 0])
        );
        write_event(&mut machine, 0x3000, crate::emu::device::EPOLLIN, 0x51);
        assert_eq!(
            (-EFAULT) as u64,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_CTL, [epfd, 1, eventfd, 0x3ff1, 0, 0])
        );
        // An unknown opcode is EINVAL only after the descriptor checks pass.
        assert_eq!(
            (-EINVAL) as u64,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_CTL, [epfd, 7, eventfd, 0x3000, 0, 0])
        );
        // A dead descriptor is EBADF, and a non-epoll epfd is EINVAL.
        assert_eq!(
            (-EBADF) as u64,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_CTL, [epfd, 1, 999, 0x3000, 0, 0])
        );
        assert_eq!(
            (-EINVAL) as u64,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_CTL, [eventfd, 1, epfd, 0x3000, 0, 0])
        );
        // Registering an epoll inside an epoll is refused: nested dispatch is out of scope.
        assert_eq!(
            (-EINVAL) as u64,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_CTL, [epfd, 1, epfd, 0x3000, 0, 0])
        );
        // EPOLLEXCLUSIVE needs an exclusive wakeup queue the surface does not implement.
        write_event(
            &mut machine,
            0x3000,
            crate::emu::device::EPOLLIN | crate::emu::device::EPOLLEXCLUSIVE,
            0x51,
        );
        assert_eq!(
            (-EINVAL) as u64,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_CTL, [epfd, 1, eventfd, 0x3000, 0, 0])
        );

        // A plain add, a duplicate add, a missing del, and a successful del follow the kernel table.
        write_event(&mut machine, 0x3000, crate::emu::device::EPOLLIN, 0x51);
        assert_eq!(
            0,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_CTL, [epfd, 1, eventfd, 0x3000, 0, 0])
        );
        assert_eq!(
            (-EEXIST) as u64,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_CTL, [epfd, 1, eventfd, 0x3000, 0, 0])
        );
        // A closed target descriptor is EBADF before the epoll instance is even consulted.
        assert_eq!(
            (-EBADF) as u64,
            call(
                &mut machine,
                &mut host,
                &mut state,
                NR_EPOLL_CTL,
                [epfd, 2, eventfd + 9, 0x3000, 0, 0]
            )
        );
        assert_eq!(
            0,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_CTL, [epfd, 2, eventfd, 0x3000, 0, 0])
        );
        // A del of the now-unregistered descriptor is ENOENT.
        assert_eq!(
            (-ENOENT) as u64,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_CTL, [epfd, 2, eventfd, 0x3000, 0, 0])
        );
        assert_eq!(
            (-ENOENT) as u64,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_CTL, [epfd, 2, eventfd, 0x3000, 0, 0])
        );

        // A DEL request ignores the event pointer entirely, so a dead one is fine.
        write_event(&mut machine, 0x3000, crate::emu::device::EPOLLIN, 0x51);
        assert_eq!(
            0,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_CTL, [epfd, 1, eventfd, 0x3000, 0, 0])
        );
        assert_eq!(
            0,
            call(
                &mut machine,
                &mut host,
                &mut state,
                NR_EPOLL_CTL,
                [epfd, 2, eventfd, 0xdead_0000, 0, 0]
            )
        );

        // The interest list is bounded, and the 257th add is refused with ENOSPC.
        for index in 0..crate::emu::device::MAX_EPOLL_INTERESTS {
            let fd = 100 + index as u64;
            host.devices
                .insert(fd, DeviceEntry::new(DeviceKind::Console, DeviceAccess::ReadOnly));
            assert_eq!(
                0,
                call(&mut machine, &mut host, &mut state, NR_EPOLL_CTL, [epfd, 1, fd, 0x3000, 0, 0]),
                "interest {index} is inside the bound"
            );
        }
        host.devices
            .insert(9999, DeviceEntry::new(DeviceKind::Console, DeviceAccess::ReadOnly));
        assert_eq!(
            (-ENOSPC) as u64,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_CTL, [epfd, 1, 9999, 0x3000, 0, 0])
        );
    }

    #[test]
    fn epoll_pwait_reports_the_ready_interests_and_refuses_a_wait() {
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0x5000);
        machine.mem.map(0x3000, 0x1000, READ | WRITE).unwrap();
        machine.mem.map(0x6000, 0x1000, READ | WRITE).unwrap();
        let call = |machine: &mut Machine, host: &mut MemoryHost, state: &mut LinuxState, number: u64, arguments: [u64; 6]| -> u64 {
            machine.regs.set_x(8, number);
            for (index, value) in arguments.into_iter().enumerate() {
                machine.regs.set_x(index as u8, value);
            }
            handle_syscall(machine, host, state).unwrap();
            machine.regs.x(0)
        };
        let write_event = |machine: &mut Machine, address: u64, events: u32, data: u64| {
            machine.mem.write_u32(address, events).unwrap();
            machine.mem.write_u64(address + 8, data).unwrap();
        };

        let epfd = call(&mut machine, &mut host, &mut state, NR_EPOLL_CREATE1, [0, 0, 0, 0, 0, 0]);
        let eventfd = call(
            &mut machine,
            &mut host,
            &mut state,
            NR_EVENTFD2,
            [3, crate::emu::device::EFD_NONBLOCK, 0, 0, 0, 0],
        );
        write_event(&mut machine, 0x3000, crate::emu::device::EPOLLIN, 0x71);
        assert_eq!(
            0,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_CTL, [epfd, 1, eventfd, 0x3000, 0, 0])
        );

        // An immediate poll reports one record: the 16-byte layout with the mask at 0 and the data token at 8.
        machine.mem.initialize(0x6000, &[0xFF; 64]).unwrap();
        assert_eq!(
            1,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_PWAIT, [epfd, 0x6000, 4, 0, 0, 0])
        );
        assert_eq!(
            crate::emu::device::EPOLLIN,
            machine.mem.read_u32(0x6000).unwrap(),
            "the eventfd counter is non-empty"
        );
        assert_eq!(0x71, machine.mem.read_u64(0x6000 + 8).unwrap(), "the data token round-trips");

        // Draining the counter makes the level query quiet, which is what a level-triggered poll needs.
        assert_eq!(8, call(&mut machine, &mut host, &mut state, NR_READ, [eventfd, 0x6100, 8, 0, 0, 0]));
        machine.mem.initialize(0x6000, &[0xFF; 64]).unwrap();
        assert_eq!(
            0,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_PWAIT, [epfd, 0x6000, 4, 0, 0, 0])
        );

        // A blocking or timed wait cannot park a guest thread, and a wrong signal mask size is EINVAL.
        assert_eq!(
            (-EOPNOTSUPP) as u64,
            call(
                &mut machine,
                &mut host,
                &mut state,
                NR_EPOLL_PWAIT,
                [epfd, 0x6000, 4, -1i64 as u64, 0, 0]
            )
        );
        assert_eq!(
            (-EOPNOTSUPP) as u64,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_PWAIT, [epfd, 0x6000, 4, 5, 0, 0])
        );
        assert_eq!(
            (-EINVAL) as u64,
            call(
                &mut machine,
                &mut host,
                &mut state,
                NR_EPOLL_PWAIT,
                [epfd, 0x6000, 4, 0, 0x3000, 64]
            )
        );
        // A zero or negative maxevents is EINVAL, and a short events buffer is EFAULT.
        assert_eq!(
            (-EINVAL) as u64,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_PWAIT, [epfd, 0x6000, 0, 0, 0, 0])
        );
        assert_eq!(
            (-EINVAL) as u64,
            call(
                &mut machine,
                &mut host,
                &mut state,
                NR_EPOLL_PWAIT,
                [epfd, 0x6000, -1i64 as u64, 0, 0, 0]
            )
        );
        assert_eq!(
            (-EFAULT) as u64,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_PWAIT, [epfd, 0x3ff1, 1, 0, 0, 0])
        );
        // A non-epoll descriptor is EINVAL, and a dead one is EBADF.
        assert_eq!(
            (-EINVAL) as u64,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_PWAIT, [eventfd, 0x6000, 4, 0, 0, 0])
        );
        assert_eq!(
            (-EBADF) as u64,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_PWAIT, [999, 0x6000, 4, 0, 0, 0])
        );
    }

    #[test]
    fn epoll_pwait_honours_oneshot_and_mod_rearms_it() {
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0x5000);
        machine.mem.map(0x3000, 0x1000, READ | WRITE).unwrap();
        machine.mem.map(0x6000, 0x1000, READ | WRITE).unwrap();
        let call = |machine: &mut Machine, host: &mut MemoryHost, state: &mut LinuxState, number: u64, arguments: [u64; 6]| -> u64 {
            machine.regs.set_x(8, number);
            for (index, value) in arguments.into_iter().enumerate() {
                machine.regs.set_x(index as u8, value);
            }
            handle_syscall(machine, host, state).unwrap();
            machine.regs.x(0)
        };
        let write_event = |machine: &mut Machine, address: u64, events: u32, data: u64| {
            machine.mem.write_u32(address, events).unwrap();
            machine.mem.write_u64(address + 8, data).unwrap();
        };

        let epfd = call(&mut machine, &mut host, &mut state, NR_EPOLL_CREATE1, [0, 0, 0, 0, 0, 0]);
        let eventfd = call(
            &mut machine,
            &mut host,
            &mut state,
            NR_EVENTFD2,
            [2, crate::emu::device::EFD_NONBLOCK, 0, 0, 0, 0],
        );
        write_event(
            &mut machine,
            0x3000,
            crate::emu::device::EPOLLIN | crate::emu::device::EPOLLONESHOT,
            0x99,
        );
        assert_eq!(
            0,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_CTL, [epfd, 1, eventfd, 0x3000, 0, 0])
        );
        machine.mem.initialize(0x6000, &[0xFF; 64]).unwrap();
        assert_eq!(
            1,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_PWAIT, [epfd, 0x6000, 4, 0, 0, 0]),
            "a one-shot interest reports exactly once"
        );
        assert_eq!(
            0,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_PWAIT, [epfd, 0x6000, 4, 0, 0, 0]),
            "the disarmed interest stays quiet while the counter is still non-empty"
        );
        // A MOD request re-arms it, so the same counter reports again.
        assert_eq!(
            0,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_CTL, [epfd, 3, eventfd, 0x3000, 0, 0])
        );
        assert_eq!(
            1,
            call(&mut machine, &mut host, &mut state, NR_EPOLL_PWAIT, [epfd, 0x6000, 4, 0, 0, 0])
        );
    }

    #[test]
    fn epoll_state_and_readiness_survive_a_snapshot_round_trip() {
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0x5000);
        machine.mem.map(0x3000, 0x1000, READ | WRITE).unwrap();
        machine.mem.map(0x6000, 0x1000, READ | WRITE).unwrap();
        let call = |machine: &mut Machine, host: &mut MemoryHost, state: &mut LinuxState, number: u64, arguments: [u64; 6]| -> u64 {
            machine.regs.set_x(8, number);
            for (index, value) in arguments.into_iter().enumerate() {
                machine.regs.set_x(index as u8, value);
            }
            handle_syscall(machine, host, state).unwrap();
            machine.regs.x(0)
        };

        // The eventfd is created first so it takes descriptor 3, which is the descriptor the interest records.
        let eventfd = call(
            &mut machine,
            &mut host,
            &mut state,
            NR_EVENTFD2,
            [1, crate::emu::device::EFD_NONBLOCK, 0, 0, 0, 0],
        );
        let epfd = call(&mut machine, &mut host, &mut state, NR_EPOLL_CREATE1, [0, 0, 0, 0, 0, 0]);
        assert_eq!(3, eventfd);
        assert_eq!(4, epfd);
        machine.mem.write_u32(0x3000, crate::emu::device::EPOLLIN).unwrap();
        machine.mem.write_u64(0x3000 + 8, 0x33).unwrap();
        assert_eq!(
            0,
            call(
                &mut machine,
                &mut host,
                &mut state,
                NR_EPOLL_CTL,
                [epfd, crate::emu::device::EPOLL_CTL_ADD, eventfd, 0x3000, 0, 0]
            )
        );

        // A full core snapshot round-trips the interest list and the instance.
        let snapshot = crate::emu::snapshot::CoreSnapshot::new(&machine, &state).unwrap();
        let mut restored = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut restored_state = LinuxState::new(0);
        snapshot
            .restore(&mut restored, &mut restored_state)
            .expect("a snapshot with an epoll instance restores");
        assert_eq!(1, restored.devices.epolls.len());
        let region = restored
            .devices
            .epolls
            .keys()
            .next()
            .copied()
            .expect("the restored instance keeps its region");
        assert_eq!(1, restored.devices.epoll(region).interests().len());
        assert_eq!(eventfd, restored.devices.epoll(region).interests()[0].fd());
        assert_eq!(0x33, restored.devices.epoll(region).interests()[0].data());

        // The interest list lives in the restored device bus; the host re-binds the same descriptor numbers. The
        // eventfd counter is host state a snapshot does not carry, so the test re-creates it at the recorded number.
        let mut restored_host = MemoryHost::new();
        assert_eq!(
            eventfd as i64,
            restored_host.create_eventfd(1, crate::emu::device::EFD_NONBLOCK),
            "the re-created eventfd takes the recorded descriptor number"
        );
        restored_host.devices.insert(
            epfd,
            DeviceEntry::with_region(DeviceKind::Epoll, DeviceAccess::ReadWrite, region as usize),
        );
        // The restored memory already maps the events buffer the snapshot captured.
        let wait = EpollWait {
            epfd,
            events: 0x6000,
            maxevents: 4,
            timeout: 0,
            sigmask: 0,
            sigsetsize: 0,
        };
        assert_eq!(
            1,
            epoll_pwait(&mut restored, &mut restored_host, &wait).expect("the restored instance polls"),
            "the restored interest reports the re-created counter"
        );
        assert_eq!(
            crate::emu::device::EPOLLIN,
            restored.mem.read_u32(0x6000).unwrap(),
            "the reported mask is the registered one"
        );
        assert_eq!(0x33, restored.mem.read_u64(0x6000 + 8).unwrap(), "the data token survived");
    }

    #[test]
    fn inotify_init1_accepts_only_the_kernel_flag_set() {
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0x5000);
        let call = |machine: &mut Machine, host: &mut MemoryHost, state: &mut LinuxState, flags: u64| -> u64 {
            machine.regs.set_x(8, NR_INOTIFY_INIT1);
            machine.regs.set_x(0, flags);
            handle_syscall(machine, host, state).unwrap();
            machine.regs.x(0)
        };
        let accepted = crate::emu::device::IN_CLOEXEC | crate::emu::device::IN_NONBLOCK;
        assert_eq!((-EINVAL) as u64, call(&mut machine, &mut host, &mut state, 0x1));
        assert_eq!((-EINVAL) as u64, call(&mut machine, &mut host, &mut state, 0x800_0000));
        // The bounded surface refuses a blocking instance because it cannot park a guest thread.
        assert_eq!(
            (-EOPNOTSUPP) as u64,
            call(&mut machine, &mut host, &mut state, crate::emu::device::IN_CLOEXEC)
        );
        let fd = call(&mut machine, &mut host, &mut state, accepted);
        assert!(fd > 2, "the inotify descriptor takes a free number");

        // An empty queue is EAGAIN, and the descriptor is a non-blocking read-only stream.
        let mut buffer = [0u8; 16];
        assert_eq!((-EAGAIN), host.inotify_read(fd, &mut buffer));
        assert_eq!(0, host.poll_ready(fd).expect("the queue answers readiness"));
        assert_eq!(0, host.close(fd));
        assert_eq!((-EBADF), host.inotify_read(fd, &mut buffer));
    }

    #[test]
    fn inotify_reports_the_anonymous_inode_shape_and_refuses_a_write() {
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0x5000);
        machine.mem.map(0x3000, 0x1000, READ | WRITE).unwrap();
        machine.mem.map(0x4000, 0x1000, READ | WRITE).unwrap();
        let fd = host.create_inotify(crate::emu::device::IN_NONBLOCK | crate::emu::device::IN_CLOEXEC);
        assert!(fd > 2, "the instance is created");

        // The kernel builds an inotify on an anonymous inode, so fstat reports an empty regular file.
        assert_eq!(0, write_stat(&mut machine, &mut host, fd as u64, 0x3000));
        let mut stat = [0u8; 128];
        machine.mem.read(0x3000, &mut stat).unwrap();
        assert_eq!(0o100600u32, u32::from_le_bytes(stat[16..20].try_into().unwrap()));
        assert_eq!(0, u64::from_le_bytes(stat[48..56].try_into().unwrap()));

        // A seek reports the unchanged position and an ioctl has no command for this descriptor.
        assert_eq!(0, lseek(&mut machine, &mut host, fd as u64, 4, 0));
        assert_eq!((-ENOTTY), ioctl(&mut machine, &mut host, &state, fd as u64, 0x5424, 0x4000));

        // Writing an inotify descriptor is EINVAL because the kernel gives it no write operation.
        machine.regs.set_x(8, NR_WRITE);
        machine.regs.set_x(0, fd as u64);
        machine.regs.set_x(1, 0x4000);
        machine.regs.set_x(2, 1);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!((-EINVAL) as u64, machine.regs.x(0));
    }

    #[test]
    fn inotify_add_watch_validates_the_request_exactly_like_the_kernel() {
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0x5000);
        machine.mem.map(0x3000, 0x1000, READ | WRITE).unwrap();
        host.files.insert("witness".to_string(), b"abcd".to_vec());
        let call = |machine: &mut Machine, host: &mut MemoryHost, state: &mut LinuxState, arguments: [u64; 6]| -> u64 {
            machine.regs.set_x(8, NR_INOTIFY_ADD_WATCH);
            for (index, value) in arguments.into_iter().enumerate() {
                machine.regs.set_x(index as u8, value);
            }
            handle_syscall(machine, host, state).unwrap();
            machine.regs.x(0)
        };
        let write_path = |machine: &mut Machine, text: &str| {
            machine.mem.initialize(0x3000, text.as_bytes()).unwrap();
            machine.mem.write_u8(0x3000 + text.len() as u64, 0).unwrap();
        };
        let fd = host.create_inotify(crate::emu::device::IN_NONBLOCK);

        // A zero mask or a bit outside the kernel set is EINVAL before the descriptor is even inspected.
        write_path(&mut machine, "witness");
        assert_eq!(
            (-EINVAL) as u64,
            call(&mut machine, &mut host, &mut state, [fd as u64, 0x3000, 0, 0, 0, 0])
        );
        assert_eq!(
            (-EINVAL) as u64,
            call(&mut machine, &mut host, &mut state, [fd as u64, 0x3000, 0x80_0000, 0, 0, 0])
        );
        // A dead descriptor is EBADF, and a descriptor that is not an instance is EINVAL.
        assert_eq!(
            (-EBADF) as u64,
            call(&mut machine, &mut host, &mut state, [999, 0x3000, 1, 0, 0, 0])
        );
        let file = host.openat(-100, "witness", 0);
        assert_eq!(
            (-EINVAL) as u64,
            call(&mut machine, &mut host, &mut state, [file as u64, 0x3000, 1, 0, 0, 0])
        );
        // IN_MASK_ADD and IN_MASK_CREATE together are EINVAL.
        let combined = crate::emu::device::IN_MASK_ADD | crate::emu::device::IN_MASK_CREATE;
        assert_eq!(
            (-EINVAL) as u64,
            call(&mut machine, &mut host, &mut state, [fd as u64, 0x3000, combined as u64, 0, 0, 0])
        );
        // An unreadable path is EFAULT and an unknown path is ENOENT.
        assert_eq!(
            (-EFAULT) as u64,
            call(&mut machine, &mut host, &mut state, [fd as u64, 0x2ff1, 1, 0, 0, 0])
        );
        write_path(&mut machine, "missing");
        assert_eq!(
            (-ENOENT) as u64,
            call(&mut machine, &mut host, &mut state, [fd as u64, 0x3000, 1, 0, 0, 0])
        );

        // The first watch is descriptor 1, and a repeat returns the same descriptor.
        write_path(&mut machine, "witness");
        assert_eq!(
            1,
            call(&mut machine, &mut host, &mut state, [fd as u64, 0x3000, 1, 0, 0, 0]),
            "the first watch descriptor is 1"
        );
        assert_eq!(
            1,
            call(&mut machine, &mut host, &mut state, [fd as u64, 0x3000, 2, 0, 0, 0]),
            "a repeat watch returns the same descriptor"
        );
        // IN_MASK_CREATE refuses a watch that already exists.
        assert_eq!(
            (-EEXIST) as u64,
            call(
                &mut machine,
                &mut host,
                &mut state,
                [fd as u64, 0x3000, (crate::emu::device::IN_MASK_CREATE | 1) as u64, 0, 0, 0]
            )
        );
        // The watch table is bounded: one watch is already registered, so 255 more fill it and the next is ENOSPC.
        for index in 0..crate::emu::device::MAX_INOTIFY_WATCHES - 1 {
            let name = format!("witness-{index}");
            host.files.insert(name.clone(), b"x".to_vec());
            write_path(&mut machine, &name);
            let watch = call(&mut machine, &mut host, &mut state, [fd as u64, 0x3000, 1, 0, 0, 0]);
            assert!(watch > 0, "watch {index} is allocated");
        }
        host.files.insert("overflow".to_string(), b"x".to_vec());
        write_path(&mut machine, "overflow");
        assert_eq!(
            (-ENOSPC) as u64,
            call(&mut machine, &mut host, &mut state, [fd as u64, 0x3000, 1, 0, 0, 0])
        );
    }

    #[test]
    fn inotify_reports_the_events_the_guest_operations_can_prove() {
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut host = MemoryHost::new();
        machine.mem.map(0x3000, 0x1000, READ | WRITE).unwrap();
        host.files.insert("witness".to_string(), b"abcd".to_vec());
        let fd = host.create_inotify(crate::emu::device::IN_NONBLOCK);
        machine.mem.initialize(0x3000, b"witness").unwrap();
        machine.mem.write_u8(0x3000 + 7, 0).unwrap();
        assert_eq!(
            1,
            add_watch_request(&mut machine, &mut host, fd as u64, 0x3000, crate::emu::device::IN_ALL_EVENTS),
            "the watch is registered"
        );

        // Open, read, write, and close arrive in the order the guest performed them.
        let file = host.openat(-100, "witness", 0);
        assert!(file > 2, "the watched file opens");
        let mut contents = [0u8; 4];
        assert_eq!(4, host.read(file as u64, &mut contents));
        assert_eq!(b"abcd", &contents[..]);
        assert_eq!(2, host.write(file as u64, b"xy"));
        assert_eq!(0, host.close(file as u64));

        let mut queue = [0u8; 64];
        assert_eq!(64, host.inotify_read(fd as u64, &mut queue), "four events of sixteen bytes");
        let expected: [(i32, u32); 4] = [
            (1, crate::emu::device::IN_OPEN),
            (1, crate::emu::device::IN_ACCESS),
            (1, crate::emu::device::IN_MODIFY),
            (1, crate::emu::device::IN_CLOSE_NOWRITE),
        ];
        for (index, (wd, mask)) in expected.into_iter().enumerate() {
            let offset = index * 16;
            assert_eq!(wd, i32::from_le_bytes(queue[offset..offset + 4].try_into().unwrap()));
            assert_eq!(mask, u32::from_le_bytes(queue[offset + 4..offset + 8].try_into().unwrap()));
            assert_eq!(
                0,
                u32::from_le_bytes(queue[offset + 8..offset + 12].try_into().unwrap()),
                "the cookie is zero"
            );
            assert_eq!(
                0,
                u32::from_le_bytes(queue[offset + 12..offset + 16].try_into().unwrap()),
                "the name is empty"
            );
        }
        assert_eq!(0, host.poll_ready(fd as u64).expect("the queue answers"), "the queue drained");

        // A buffer too small for the first record is EINVAL, exactly as the kernel's get_one_event answers.
        host.openat(-100, "witness", 0);
        let mut small = [0u8; 8];
        assert_eq!((-EINVAL), host.inotify_read(fd as u64, &mut small));

        // Removing a watch queues its IN_IGNORED event behind the still-unread open event, and a second
        // removal is EINVAL.
        assert_eq!(0, remove_inotify_watch(&host.devices, &mut host.inotifys, fd as u64, 1));
        let mut queue = [0u8; 32];
        assert_eq!(32, host.inotify_read(fd as u64, &mut queue), "the open event and its IN_IGNORED");
        assert_eq!(crate::emu::device::IN_OPEN, u32::from_le_bytes(queue[4..8].try_into().unwrap()));
        assert_eq!(
            crate::emu::device::IN_IGNORED,
            u32::from_le_bytes(queue[20..24].try_into().unwrap())
        );
        assert_eq!((-EINVAL), remove_inotify_watch(&host.devices, &mut host.inotifys, fd as u64, 1));
    }

    #[test]
    fn inotify_mask_add_and_mask_create_update_one_watch() {
        let mut host = MemoryHost::new();
        host.files.insert("witness".to_string(), b"abcd".to_vec());
        let fd = host.create_inotify(crate::emu::device::IN_NONBLOCK);
        let add = |host: &mut MemoryHost, mask: u32| -> i64 { host.inotify_add_watch(fd as u64, "witness", mask) };

        assert_eq!(1, add(&mut host, crate::emu::device::IN_OPEN));
        assert_eq!(
            (-EEXIST),
            add(&mut host, crate::emu::device::IN_MASK_CREATE | crate::emu::device::IN_OPEN)
        );
        // IN_MASK_ADD extends the mask of the same descriptor instead of creating a second watch.
        assert_eq!(1, add(&mut host, crate::emu::device::IN_MASK_ADD | crate::emu::device::IN_ACCESS));

        let file = host.openat(-100, "witness", 0);
        host.read(file as u64, &mut [0u8; 4]);
        let mut queue = [0u8; 32];
        assert_eq!(
            32,
            host.inotify_read(fd as u64, &mut queue),
            "the open and the read are both reported"
        );
        assert_eq!(crate::emu::device::IN_OPEN, u32::from_le_bytes(queue[4..8].try_into().unwrap()));
        assert_eq!(crate::emu::device::IN_ACCESS, u32::from_le_bytes(queue[20..24].try_into().unwrap()));
    }

    #[test]
    fn inotify_oneshot_reports_once_and_removes_the_watch() {
        let mut host = MemoryHost::new();
        host.files.insert("witness".to_string(), b"abcd".to_vec());
        let fd = host.create_inotify(crate::emu::device::IN_NONBLOCK);
        let mask = crate::emu::device::IN_ONESHOT | crate::emu::device::IN_OPEN;
        assert_eq!(1, host.inotify_add_watch(fd as u64, "witness", mask));

        let file = host.openat(-100, "witness", 0);
        let mut queue = [0u8; 32];
        assert_eq!(32, host.inotify_read(fd as u64, &mut queue), "the open event and its IN_IGNORED");
        assert_eq!(crate::emu::device::IN_OPEN, u32::from_le_bytes(queue[4..8].try_into().unwrap()));
        assert_eq!(
            crate::emu::device::IN_IGNORED,
            u32::from_le_bytes(queue[20..24].try_into().unwrap())
        );
        assert_eq!(0, host.close(file as u64));

        // The watch is gone, so a new one is descriptor 2 and the queue stays empty for the close.
        assert_eq!(
            2,
            host.inotify_add_watch(fd as u64, "witness", crate::emu::device::IN_CLOSE_NOWRITE)
        );
        let mut buffer = [0u8; 16];
        assert_eq!((-EAGAIN), host.inotify_read(fd as u64, &mut buffer));
    }

    #[test]
    fn memfd_create_validates_the_flags_and_the_name_like_the_kernel() {
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0x5000);
        machine.mem.map(0x3000, 0x1000, READ | WRITE).unwrap();
        machine.mem.map(0x4000, 0x1000, READ | WRITE).unwrap();
        let call = |machine: &mut Machine, host: &mut MemoryHost, state: &mut LinuxState, address: u64, flags: u64| -> u64 {
            machine.regs.set_x(8, NR_MEMFD_CREATE);
            machine.regs.set_x(0, address);
            machine.regs.set_x(1, flags);
            handle_syscall(machine, host, state).unwrap();
            machine.regs.x(0)
        };
        let write_name = |machine: &mut Machine, text: &str| {
            machine.mem.initialize(0x3000, text.as_bytes()).unwrap();
            machine.mem.write_u8(0x3000 + text.len() as u64, 0).unwrap();
        };

        // An unknown flag is EINVAL, and MFD_EXEC with MFD_NOEXEC_SEAL is EINVAL as the kernel answers it.
        write_name(&mut machine, "witness");
        assert_eq!((-EINVAL) as u64, call(&mut machine, &mut host, &mut state, 0x3000, 0x20));
        let conflict = crate::emu::device::MFD_EXEC | crate::emu::device::MFD_NOEXEC_SEAL;
        assert_eq!((-EINVAL) as u64, call(&mut machine, &mut host, &mut state, 0x3000, conflict as u64));
        // A huge-page file needs a backing store this surface does not have, so it is refused loudly.
        assert_eq!(
            (-EOPNOTSUPP) as u64,
            call(&mut machine, &mut host, &mut state, 0x3000, crate::emu::device::MFD_HUGETLB as u64)
        );
        // An unreadable name is EFAULT, exactly as the kernel's copy_from_user answers it.
        assert_eq!(
            (-EFAULT) as u64,
            call(&mut machine, &mut host, &mut state, 0x2ff1, crate::emu::device::MFD_CLOEXEC as u64)
        );
        // A name with no terminator inside the kernel's 250-byte window is EFAULT, exactly as strnlen_user answers.
        write_name(&mut machine, &"x".repeat(crate::emu::device::MFD_NAME_MAX_LEN + 1));
        assert_eq!((-EFAULT) as u64, call(&mut machine, &mut host, &mut state, 0x3000, 0));
        // The longest name the kernel accepts is MFD_NAME_MAX_LEN bytes plus its terminator.
        write_name(&mut machine, &"x".repeat(crate::emu::device::MFD_NAME_MAX_LEN));
        assert!(
            call(&mut machine, &mut host, &mut state, 0x3000, 0) > 2,
            "the longest name is accepted"
        );

        // The accepted request creates an anonymous inode the guest can stat, and no ioctl belongs to it.
        write_name(&mut machine, "witness");
        let fd = call(&mut machine, &mut host, &mut state, 0x3000, crate::emu::device::MFD_CLOEXEC as u64);
        assert!(fd > 2, "the memfd takes a free descriptor");
        assert_eq!(0, write_stat(&mut machine, &mut host, fd, 0x4000));
        let mut stat = [0u8; 128];
        machine.mem.read(0x4000, &mut stat).unwrap();
        assert_eq!(0o100600u32, u32::from_le_bytes(stat[16..20].try_into().unwrap()));
        assert_eq!(0, u64::from_le_bytes(stat[48..56].try_into().unwrap()));
        assert_eq!((-ENOTTY), ioctl(&mut machine, &mut host, &state, fd, 0x5424, 0x4100));
    }

    #[test]
    fn memfd_bytes_read_write_and_seek_like_a_shmem_file() {
        // The errno a shmem file gives for a write past its bound; only this proof needs it, so it stays local.
        const EFBIG: i64 = 27;
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0x5000);
        machine.mem.map(0x3000, 0x1000, READ | WRITE).unwrap();
        let fd = host.create_memfd().expect("the instance is allocated");
        let region = host.device_entry(fd as u64).and_then(|entry| entry.region()).unwrap_or(0) as u64;
        machine.devices.ensure_memfd(region, "witness".to_string(), 0).unwrap();

        // A write at the start is readable back, and the descriptor moves like a file position.
        assert_eq!(4, device_write(&mut machine, &mut host, &state, fd as u64, b"abcd"));
        assert_eq!(
            0,
            lseek(&mut machine, &mut host, fd as u64, 0, 0),
            "the write left the position at the end"
        );
        let mut contents = [0u8; 4];
        assert_eq!(4, device_read(&mut machine, &mut host, &state, fd as u64, &mut contents));
        assert_eq!(b"abcd", &contents[..]);

        // A write past the end zero-fills the gap the way shmem does, and the size follows the bytes.
        assert_eq!(8, lseek(&mut machine, &mut host, fd as u64, 8, 0), "SEEK_SET moves to the offset");
        assert_eq!(2, device_write(&mut machine, &mut host, &state, fd as u64, b"xy"));
        assert_eq!(10, machine.devices.memfd(region).size());
        assert_eq!(0, lseek(&mut machine, &mut host, fd as u64, 0, 0));
        let mut contents = [0u8; 10];
        assert_eq!(10, device_read(&mut machine, &mut host, &state, fd as u64, &mut contents));
        assert_eq!(b"abcd\0\0\0\0xy", &contents[..]);

        // pread reads at an offset without moving the lease, and a read past the end is short.
        machine.regs.set_x(8, NR_PREAD64);
        machine.regs.set_x(0, fd as u64);
        machine.regs.set_x(1, 0x3000);
        machine.regs.set_x(2, 2);
        machine.regs.set_x(3, 2);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        assert_eq!(2, machine.regs.x(0));
        let mut pread = [0u8; 2];
        machine.mem.read(0x3000, &mut pread).unwrap();
        assert_eq!(b"cd", &pread[..]);
        assert_eq!(
            10,
            lseek(&mut machine, &mut host, fd as u64, 0, 1),
            "pread leaves the position alone"
        );
        assert_eq!(10, lseek(&mut machine, &mut host, fd as u64, 0, 2), "SEEK_END lands on the size");
        assert_eq!(
            0,
            device_read(&mut machine, &mut host, &state, fd as u64, &mut [0u8; 4]),
            "a read at the end is short"
        );

        // A write past the bound is EFBIG, the errno a shmem file gives for it.
        assert_eq!(
            crate::emu::device::MAX_MEMFD_BYTES - 2,
            lseek(&mut machine, &mut host, fd as u64, crate::emu::device::MAX_MEMFD_BYTES - 2, 0),
            "SEEK_SET moves to the offset near the bound"
        );
        assert_eq!((-EFBIG), device_write(&mut machine, &mut host, &state, fd as u64, b"abcd"));
    }

    #[test]
    fn memfd_state_survives_a_snapshot_round_trip() {
        let mut machine = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut host = MemoryHost::new();
        let mut state = LinuxState::new(0x5000);
        machine.mem.map(0x3000, 0x1000, READ | WRITE).unwrap();
        machine.mem.initialize(0x3000, b"witness").unwrap();
        machine.mem.write_u8(0x3007, 0).unwrap();
        machine.regs.set_x(8, NR_MEMFD_CREATE);
        machine.regs.set_x(0, 0x3000);
        machine.regs.set_x(1, crate::emu::device::MFD_ALLOW_SEALING as u64);
        handle_syscall(&mut machine, &mut host, &mut state).unwrap();
        let fd = machine.regs.x(0);
        assert!(fd > 2, "the memfd takes a free descriptor");
        assert_eq!(5, device_write(&mut machine, &mut host, &state, fd, b"hello"));

        let snapshot = crate::emu::snapshot::CoreSnapshot::new(&machine, &state).unwrap();
        let mut restored = Machine::new(crate::emu::memory::Memory::new(), 0, 0);
        let mut restored_state = LinuxState::new(0);
        snapshot
            .restore(&mut restored, &mut restored_state)
            .expect("a snapshot with a memfd restores");
        assert_eq!(1, restored.devices.memfds.len());
        let region = restored
            .devices
            .memfds
            .keys()
            .next()
            .copied()
            .expect("the restored instance keeps its region");
        assert_eq!("witness", restored.devices.memfd(region).name());
        assert_eq!(crate::emu::device::MFD_ALLOW_SEALING, restored.devices.memfd(region).flags());
        assert_eq!(b"hello", restored.devices.memfd(region).data());
        assert_eq!(5, restored.devices.memfd(region).size());
    }

    #[test]
    fn uname_rejects_a_field_that_would_not_fit_its_slot() {
        // The published constants fit with room to spare; this pins the fail-closed guard for the next editor.
        let mut field = [0xFFu8; UTSNAME_FIELD_BYTES];
        assert!(write_utsname_field(&mut field, "a".repeat(UTSNAME_FIELD_BYTES).as_str()).is_err());
        assert!(write_utsname_field(&mut field, &"b".repeat(64)).is_ok());
        assert_eq!(0, field[64]);
    }
}
