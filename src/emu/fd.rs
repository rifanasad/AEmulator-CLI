//! Guest descriptor allocation. One pool serves every descriptor kind, so a virtual device lease and a host file can
//! never share a number. Descriptors 0..2 are the process's stdio and are never handed out; `release` keeps freed
//! numbers so a busy guest reopening files does not walk the counter upward without bound.

use crate::error::{bail, Result};
use std::collections::BTreeSet;

/// Handed out guest descriptor numbers. The lowest free number is reused first; once the pool is empty the counter
/// climbs from 3 and fails closed on overflow instead of wrapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdAllocator {
    next_fd: u64,
    free_fds: BTreeSet<u64>,
}

impl FdAllocator {
    /// A fresh pool: the first allocation returns 3, the next 4, and so on.
    pub fn new() -> Self {
        Self {
            next_fd: 3,
            free_fds: BTreeSet::new(),
        }
    }

    /// Takes the lowest released descriptor when one exists, otherwise the counter's next number. Stdio numbers are
    /// never produced, and an exhausted counter is an error rather than a wrap back onto a live descriptor.
    pub fn allocate(&mut self) -> Result<u64> {
        if let Some(&fd) = self.free_fds.iter().next() {
            self.free_fds.remove(&fd);
            return Ok(fd);
        }
        if self.next_fd < 3 {
            self.next_fd = 3; // defensive: stdio never enters the pool through this counter
        }
        let fd = self.next_fd;
        let Some(next) = fd.checked_add(1) else {
            return bail("guest descriptor counter overflowed");
        };
        self.next_fd = next;
        Ok(fd)
    }

    /// Records a descriptor as free again. Only numbers 3 and above belong to the pool, and a number already free is
    /// not inserted twice. Returns whether the number was newly freed.
    pub fn release(&mut self, fd: u64) -> bool {
        if fd < 3 {
            return false; // stdio is not pooled
        }
        if self.free_fds.contains(&fd) {
            return false; // a double release must not duplicate the entry
        }
        self.free_fds.insert(fd);
        true
    }
}

impl Default for FdAllocator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fresh_pool_starts_at_three() {
        let mut allocator = FdAllocator::new();
        assert_eq!(3, allocator.allocate().unwrap());
        let mut defaulted = FdAllocator::default();
        assert_eq!(3, defaulted.allocate().unwrap());
    }

    #[test]
    fn successive_allocations_climb_by_one() {
        let mut allocator = FdAllocator::new();
        for expected in 3..9u64 {
            assert_eq!(expected, allocator.allocate().unwrap());
        }
    }

    #[test]
    fn release_returns_the_lowest_free_descriptor() {
        let mut allocator = FdAllocator::new();
        let (a, b, c) = (
            allocator.allocate().unwrap(),
            allocator.allocate().unwrap(),
            allocator.allocate().unwrap(),
        );
        assert_eq!((3, 4, 5), (a, b, c));
        assert!(allocator.release(b));
        assert_eq!(4, allocator.allocate().unwrap());
        assert_eq!(6, allocator.allocate().unwrap());
    }

    #[test]
    fn release_reuses_the_lowest_number_after_several_closes() {
        let mut allocator = FdAllocator::new();
        for _ in 0..5 {
            allocator.allocate().unwrap();
        }
        assert!(allocator.release(5));
        assert!(allocator.release(3));
        assert_eq!(3, allocator.allocate().unwrap(), "the lowest free descriptor is reused first");
        assert_eq!(
            5,
            allocator.allocate().unwrap(),
            "after 3 is reused, 5 is the only other released descriptor"
        );
        assert_eq!(8, allocator.allocate().unwrap(), "the counter resumes above every live descriptor");
    }

    #[test]
    fn stdio_is_never_pooled() {
        let mut allocator = FdAllocator::new();
        for fd in 0..3u64 {
            assert!(!allocator.release(fd));
        }
        assert_eq!(3, allocator.allocate().unwrap());
        assert_eq!(
            FdAllocator {
                next_fd: 4,
                free_fds: BTreeSet::new(),
            },
            allocator,
            "closing stdio leaves the pool untouched"
        );
    }

    #[test]
    fn files_and_devices_share_one_pool() {
        let mut allocator = FdAllocator::new();
        let device = allocator.allocate().unwrap();
        assert!(allocator.release(device));
        let file = allocator.allocate().unwrap();
        assert_eq!(device, file, "a closed device number is the next file descriptor");
        let console = allocator.allocate().unwrap();
        let framebuffer = allocator.allocate().unwrap();
        assert_eq!(device + 1, console);
        assert_eq!(device + 2, framebuffer);
        assert!(allocator.release(console));
        assert!(!allocator.release(console), "a double close does not free the number twice");
    }

    #[test]
    fn an_exhausted_counter_fails_closed() {
        let mut allocator = FdAllocator {
            next_fd: u64::MAX,
            free_fds: BTreeSet::new(),
        };
        assert!(allocator.allocate().is_err(), "an exhausted counter fails on the first overflow");
        assert!(allocator.allocate().is_err(), "the counter must fail instead of wrapping onto fd 0");

        let mut reused = FdAllocator {
            next_fd: u64::MAX,
            free_fds: BTreeSet::from([7]),
        };
        assert_eq!(
            Ok(7),
            reused.allocate(),
            "a free descriptor is handed out even at the counter ceiling"
        );
    }
}
