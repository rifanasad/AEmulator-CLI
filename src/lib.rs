//! `aemu_cli` — the engine behind the `aemu` binary.
//!
//! The crate is split into a **pure core** and a thin shell:
//!
//! - [`props`], [`profile`], [`search`], [`boot`] contain only data transformations. They never touch the file
//!   system, the clock or the network, so every rule is unit-testable and mirrors the Kotlin logic of AEmulator Plus.
//! - [`image`] reads and writes image profiles (JSON), preserving every field it does not know about.
//! - [`host`] and [`output`] are the only places that look at the machine the binary runs on or at stdout.
//!
//! Nothing here boots a guest. That is the point of the tool: inspecting and tuning a machine is milliseconds of
//! work, not a virtual Android start-up.

pub mod boot;
pub mod cli;
pub mod console;
pub mod desktop;
pub mod display;
pub mod error;
pub mod host;
pub mod image;
pub mod machine;
pub mod monitor;
pub mod output;
pub mod profile;
pub mod props;
pub mod search;
pub mod vnc;
pub mod web;

pub use error::{Error, Result};
