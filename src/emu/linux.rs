//! Minimal Linux syscall layer (milestone E2).
//!
//! The AArch64 ABI is x8 = syscall number, x0..x5 = arguments, and x0 = return value (negative `-errno` on
//! failure). The CPU core stays pure: every host effect goes through the [`Host`] trait, so tests use
//! [`MemoryHost`] while the real binary uses [`StdHost`].

use crate::emu::machine::{Machine, Stop};
use crate::emu::memory::{READ, WRITE};
use crate::error::{bail, Result};
use std::collections::{BTreeMap, HashMap};

pub const NR_OPENAT: u64 = 56;
pub const NR_CLOSE: u64 = 57;
pub const NR_READ: u64 = 63;
pub const NR_WRITE: u64 = 64;
pub const NR_READV: u64 = 65;
pub const NR_WRITEV: u64 = 66;
pub const NR_FSTAT: u64 = 80;
pub const NR_EXIT: u64 = 93;
pub const NR_EXIT_GROUP: u64 = 94;
pub const NR_GETPID: u64 = 172;
pub const NR_BRK: u64 = 214;
pub const NR_MUNMAP: u64 = 215;
pub const NR_MMAP: u64 = 222;

const ENOENT: i64 = 2;
const EBADF: i64 = 9;
const EFAULT: i64 = 14;
const EINVAL: i64 = 22;
const ENOSYS: i64 = 38;
const AT_FDCWD: i64 = -100;
const MAX_IO: u64 = 16 * 1024 * 1024;
const MMAP_BASE: u64 = 0x1000_0000;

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
    fn openat(&mut self, dirfd: i64, path: &str, flags: u64) -> i64;
    fn close(&mut self, fd: u64) -> i64;
    fn fd_kind(&mut self, fd: u64) -> FdKind;
}

/// Mutable syscall-side state: the program break and the anonymous-mapping bump allocator.
#[derive(Debug, Clone)]
pub struct LinuxState {
    pub brk: u64,
    pub next_mmap: u64,
}

impl LinuxState {
    pub fn new(initial_brk: u64) -> Self {
        Self {
            brk: initial_brk,
            next_mmap: MMAP_BASE,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exit {
    pub code: i32,
    pub steps: u64,
}

/// Runs until the guest exits. The step budget is global, not per syscall, so a guest that loops forever still
/// stops with a clear error.
pub fn run<H: Host>(machine: &mut Machine, host: &mut H, state: &mut LinuxState, max_steps: u64) -> Result<Exit> {
    if max_steps == 0 {
        return bail("guest step budget must be greater than zero");
    }
    let mut total = 0u64;
    loop {
        let remaining = max_steps - total;
        let (steps, stop) = machine.run(remaining)?;
        total += steps;
        if stop == Stop::StepLimit {
            return bail(format!("guest exceeded its {max_steps}-step budget"));
        }
        if let Some(code) = handle_syscall(machine, host, state)? {
            return Ok(Exit { code, steps: total });
        }
    }
}

/// Services the SVC the machine just stopped on. Returns `Some(exit_code)` for exit/exit_group.
pub fn handle_syscall<H: Host>(machine: &mut Machine, host: &mut H, state: &mut LinuxState) -> Result<Option<i32>> {
    let number = machine.regs.x(8);
    let arg = |index: u8| machine.regs.x(index);
    match number {
        NR_EXIT | NR_EXIT_GROUP => return Ok(Some(arg(0) as i32)),
        NR_GETPID => machine.regs.set_x(0, 1), // the guest is its own init in this single-process machine
        NR_WRITE => {
            let (fd, address, count) = (arg(0), arg(1), arg(2).min(MAX_IO));
            let mut buffer = vec![0u8; count as usize];
            let result = match machine.mem.read(address, &mut buffer) {
                Ok(()) => host.write(fd, &buffer),
                Err(_) => -EFAULT,
            };
            eprintln!("trace write fd={fd} count={count} result={result}");
            machine.regs.set_x(0, result as u64);
        }
        NR_READ => {
            let (fd, address, count) = (arg(0), arg(1), arg(2).min(MAX_IO));
            let mut buffer = vec![0u8; count as usize];
            let result = host.read(fd, &mut buffer);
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
            let (fd, iov, count) = (arg(0), arg(1), arg(2));
            let result = writev(machine, host, fd, iov, count);
            eprintln!("trace writev fd={fd} iov={iov:#x} count={count} result={result}");
            machine.regs.set_x(0, result as u64);
        }
        NR_READV => {
            let result = readv(machine, host, arg(0), arg(1), arg(2));
            machine.regs.set_x(0, result as u64);
        }
        NR_OPENAT => {
            let result = match machine.mem.read_c_string(arg(1), 4096) {
                Ok(path) => host.openat(arg(0) as i64, &path, arg(2)),
                Err(_) => -EFAULT,
            };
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
            let result = mmap(machine, state, arg(0), arg(1), arg(2), arg(3), arg(4));
            machine.regs.set_x(0, result);
        }
        NR_MUNMAP => {
            machine.mem.unmap(arg(0), arg(1))?;
            machine.regs.set_x(0, 0);
        }
        _ => machine.regs.set_x(0, (-ENOSYS) as u64),
    }
    Ok(None)
}

fn writev<H: Host>(machine: &mut Machine, host: &mut H, fd: u64, iov: u64, count: u64) -> i64 {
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
        let result = host.write(fd, &buffer);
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

fn readv<H: Host>(machine: &mut Machine, host: &mut H, fd: u64, iov: u64, count: u64) -> i64 {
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
        let result = host.read(fd, &mut buffer);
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
    let (mode, size) = match host.fd_kind(fd) {
        FdKind::Missing => return (-EBADF) as u64,
        FdKind::Character => (0o020620u32, 0u64),
        FdKind::Regular(size) => (0o100644u32, size),
    };
    let mut stat = [0u8; 128];
    stat[16..20].copy_from_slice(&mode.to_le_bytes());
    stat[48..56].copy_from_slice(&size.to_le_bytes());
    match machine.mem.write(address, &stat) {
        Ok(()) => 0,
        Err(_) => (-EFAULT) as u64,
    }
}

fn mmap(machine: &mut Machine, state: &mut LinuxState, address: u64, length: u64, prot: u64, flags: u64, fd: u64) -> u64 {
    if length == 0 {
        return (-EINVAL) as u64;
    }
    if fd != u64::MAX {
        return (-ENOSYS) as u64; // only anonymous mappings exist at this milestone
    }
    let permissions = (prot & 7) as u8; // PROT_READ/WRITE/EXEC share the memory module's bit values
    let fixed = flags & 0x10 != 0; // MAP_FIXED
    let base = if address != 0 && fixed { address } else { state.next_mmap };
    let Some(rounded) = length.checked_add(4095).map(|value| value & !4095) else {
        return (-EINVAL) as u64;
    };
    match machine.mem.map(base, rounded, permissions) {
        Ok(()) => {
            if base == state.next_mmap {
                state.next_mmap = state.next_mmap.wrapping_add(rounded);
            }
            base
        }
        Err(_) => (-EINVAL) as u64,
    }
}

/// The real host: stdio plus files on the actual filesystem, opened relative to the process working directory.
pub struct StdHost {
    files: HashMap<u64, std::fs::File>,
    next_fd: u64,
}

impl StdHost {
    pub fn new() -> Self {
        Self {
            files: HashMap::new(),
            next_fd: 3,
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

impl Host for StdHost {
    fn write(&mut self, fd: u64, bytes: &[u8]) -> i64 {
        use std::io::Write;
        match fd {
            1 => {
                let mut output = std::io::stdout().lock();
                io_result(output.write_all(bytes).and_then(|_| output.flush()).map(|_| bytes.len()))
            }
            2 => io_result(std::io::stderr().lock().write_all(bytes).map(|_| bytes.len())),
            _ => match self.files.get_mut(&fd) {
                Some(file) => io_result(file.write_all(bytes).map(|_| bytes.len())),
                None => -EBADF,
            },
        }
    }

    fn read(&mut self, fd: u64, buffer: &mut [u8]) -> i64 {
        use std::io::Read;
        match fd {
            0 => io_result(std::io::stdin().lock().read(buffer)),
            _ => match self.files.get_mut(&fd) {
                Some(file) => io_result(file.read(buffer)),
                None => -EBADF,
            },
        }
    }

    fn openat(&mut self, dirfd: i64, path: &str, flags: u64) -> i64 {
        if dirfd != AT_FDCWD {
            return -EBADF;
        }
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
                let fd = self.next_fd;
                self.next_fd += 1;
                self.files.insert(fd, file);
                fd as i64
            }
            Err(error) => -(error.raw_os_error().unwrap_or(5) as i64),
        }
    }

    fn close(&mut self, fd: u64) -> i64 {
        if fd <= 2 {
            return 0;
        }
        match self.files.remove(&fd) {
            Some(_) => 0,
            None => -EBADF,
        }
    }

    fn fd_kind(&mut self, fd: u64) -> FdKind {
        if fd <= 2 {
            return FdKind::Character;
        }
        match self.files.get(&fd).and_then(|file| file.metadata().ok()) {
            Some(metadata) => FdKind::Regular(metadata.len()),
            None => FdKind::Missing,
        }
    }
}

/// An in-memory host for tests and embedding: files are byte vectors, writes are captured, stdin is scripted.
#[derive(Default)]
pub struct MemoryHost {
    pub files: BTreeMap<String, Vec<u8>>,
    pub stdin: Vec<u8>,
    pub writes: Vec<(u64, Vec<u8>)>,
    stdin_position: usize,
    open: HashMap<u64, (String, usize)>,
    next_fd: u64,
}

impl MemoryHost {
    pub fn new() -> Self {
        Self {
            next_fd: 3,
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
        let count = buffer.len().min(contents.len().saturating_sub(*position));
        buffer[..count].copy_from_slice(&contents[*position..*position + count]);
        *position += count;
        count as i64
    }

    fn openat(&mut self, dirfd: i64, path: &str, _flags: u64) -> i64 {
        if dirfd != AT_FDCWD {
            return -EBADF;
        }
        if !self.files.contains_key(path) {
            return -ENOENT;
        }
        let fd = self.next_fd;
        self.next_fd += 1;
        self.open.insert(fd, (path.to_string(), 0));
        fd as i64
    }

    fn close(&mut self, fd: u64) -> i64 {
        if fd <= 2 {
            return 0;
        }
        match self.open.remove(&fd) {
            Some(_) => 0,
            None => -EBADF,
        }
    }

    fn fd_kind(&mut self, fd: u64) -> FdKind {
        if fd <= 2 {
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
}
