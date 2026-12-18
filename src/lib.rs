//! AEmulator CLI: a from-scratch Android emulator in Rust.
//!
//! The emulator does not load QEMU, RSEmu, Unicorn, or a prebuilt AEmulator
//! engine. CPU execution, memory, virtual devices, firmware parsing and
//! snapshots live in this crate. The frontend is deliberately a thin shell.
//!
//! Current milestones (see `docs/emu-roadmap.md`): E0 (buildable core, memory,
//! ELF), E1 (AArch64 integer core), E2 (a minimal Linux syscall layer).

pub mod analyzer;
pub mod binder;
pub mod catalog;
pub mod download;
pub mod emu;
pub mod error;
pub mod ext4;
pub mod firmware;
pub mod symlink;
pub mod updater;

pub use error::{Error, Result};
