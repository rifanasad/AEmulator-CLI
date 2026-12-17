//! Bounded in-process snapshots for the pure execution core.
//!
//! A snapshot captures CPU, guest memory, and virtual-device state. Host-backed descriptors are intentionally not
//! captured: they belong to the shell/host edge and cannot be cloned safely by the core. Persistence is a later
//! milestone; this module only proves deterministic pause/restore inside one process.

use crate::emu::linux::LinuxState;
use crate::emu::machine::Machine;
use crate::error::{bail, Error, Result};
use std::collections::BTreeMap;

/// Eight in-process slots are enough for CLI checkpointing while bounding memory duplication.
pub const MAX_SNAPSHOT_SLOTS: usize = 8;
/// 8,192 mapped sparse pages is 32 MiB of guest memory per snapshot.
pub const MAX_SNAPSHOT_PAGES: usize = 8192;
/// The combined guest-visible memory/device bytes are bounded separately from the page count.
pub const MAX_SNAPSHOT_TOTAL_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_SNAPSHOT_NAME_BYTES: usize = 64;

#[derive(Debug, Clone)]
pub struct CoreSnapshot {
    machine: Machine,
    state: LinuxState,
}

impl CoreSnapshot {
    /// Captures one coherent paused pair. Callers must pass the `Machine` and `LinuxState` from the same pause point;
    /// a snapshot never captures host-backed descriptors.
    pub fn new(machine: &Machine, state: &LinuxState) -> Result<Self> {
        let pages = machine.mem.allocated_pages();
        if pages > MAX_SNAPSHOT_PAGES {
            return bail(format!(
                "snapshot has {pages} mapped pages, exceeding the {MAX_SNAPSHOT_PAGES}-page limit"
            ));
        }
        let device_bytes = machine.devices.console.output().len()
            + machine.devices.console.pending_input().len()
            + machine.devices.framebuffer.bytes().len()
            + machine.devices.properties.snapshot_len()
            + machine.devices.ashmem.name_bytes().len()
            + machine.devices.input.len() * crate::emu::device::INPUT_EVENT_SIZE;
        let total_bytes = pages
            .checked_mul(crate::emu::memory::PAGE_SIZE as usize)
            .and_then(|memory_bytes| memory_bytes.checked_add(device_bytes))
            .ok_or_else(|| crate::Error::new("snapshot core byte count wraps around"))?;
        if total_bytes > MAX_SNAPSHOT_TOTAL_BYTES {
            return bail(format!(
                "snapshot has {total_bytes} core bytes, exceeding the {MAX_SNAPSHOT_TOTAL_BYTES}-byte limit"
            ));
        }
        Ok(Self {
            machine: machine.clone(),
            state: state.clone(),
        })
    }

    pub const fn machine(&self) -> &Machine {
        &self.machine
    }

    pub const fn state(&self) -> &LinuxState {
        &self.state
    }
}

#[derive(Debug, Clone, Default)]
pub struct SnapshotStore {
    snapshots: BTreeMap<String, CoreSnapshot>,
}

impl SnapshotStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn save(&mut self, name: &str, machine: &Machine, state: &LinuxState) -> Result<()> {
        validate_snapshot_name(name)?;
        if !self.snapshots.contains_key(name) && self.snapshots.len() >= MAX_SNAPSHOT_SLOTS {
            return bail(format!("snapshot store has reached its {MAX_SNAPSHOT_SLOTS}-slot limit"));
        }
        let snapshot = CoreSnapshot::new(machine, state)?;
        self.snapshots.insert(name.to_string(), snapshot);
        Ok(())
    }

    pub fn restore(&self, name: &str, machine: &mut Machine, state: &mut LinuxState) -> Result<()> {
        let snapshot = self
            .snapshots
            .get(name)
            .ok_or_else(|| Error::new(format!("snapshot '{name}' does not exist")))?;
        *machine = snapshot.machine.clone();
        *state = snapshot.state.clone();
        Ok(())
    }

    pub fn remove(&mut self, name: &str) -> Result<()> {
        if self.snapshots.remove(name).is_none() {
            return bail(format!("snapshot '{name}' does not exist"));
        }
        Ok(())
    }

    pub fn names(&self) -> Vec<&str> {
        self.snapshots.keys().map(String::as_str).collect()
    }

    pub fn contains(&self, name: &str) -> bool {
        self.snapshots.contains_key(name)
    }

    pub fn len(&self) -> usize {
        self.snapshots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.snapshots.is_empty()
    }
}

fn validate_snapshot_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_SNAPSHOT_NAME_BYTES {
        return bail("snapshot name must be 1 to 64 bytes");
    }
    if !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')) {
        return bail("snapshot name contains an unsupported character");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{CoreSnapshot, SnapshotStore, MAX_SNAPSHOT_NAME_BYTES, MAX_SNAPSHOT_PAGES, MAX_SNAPSHOT_SLOTS};
    use crate::emu::device::{InputEvent, EV_KEY};
    use crate::emu::linux::LinuxState;
    use crate::emu::machine::Machine;
    use crate::emu::memory::{Memory, READ, WRITE};

    fn machine_with_state(byte: u8) -> (Machine, LinuxState) {
        let mut memory = Memory::new();
        memory.map(0x1000, 0x2000, READ | WRITE).unwrap();
        memory.write_u8(0x1000, byte).unwrap();
        let mut machine = Machine::new(memory, 0x1000, 0x2000);
        machine.regs.set_x(0, u64::from(byte));
        machine.devices.console.write(b"snapshot\n").unwrap();
        machine.devices.properties.set("ro.snapshot", "1").unwrap();
        machine.devices.framebuffer.write(0, &[byte, 0xCD]).unwrap();
        machine
            .devices
            .input
            .push_event(InputEvent::new(1, 2, EV_KEY, 116, 1).unwrap())
            .unwrap();
        (machine, LinuxState::new(0x3000))
    }

    #[test]
    fn core_snapshot_round_trips_machine_and_linux_state() {
        let (original, mut state) = machine_with_state(0xAB);
        state.brk = 0x4800;
        state.next_mmap = 0x2000_0000;
        let mut store = SnapshotStore::new();
        store.save("checkpoint", &original, &state).unwrap();

        // Corrupt every captured surface, including guest state after the snapshot.
        let (mut damaged, mut damaged_state) = machine_with_state(0x12);
        damaged.regs.set_x(0, 7);
        damaged.mem.unmap(0x1000, 0x2000).unwrap(); // restore must recreate mappings wholesale
        damaged.devices.console.clear_output();
        damaged.devices.properties.set("ro.snapshot", "2").unwrap();
        damaged.devices.framebuffer.write(0, &[0x00, 0x00]).unwrap();
        damaged.devices.input.clear();
        damaged_state.brk = 0x5000;
        damaged_state.next_mmap = 0x2100_0000;

        store.restore("checkpoint", &mut damaged, &mut damaged_state).unwrap();
        assert_eq!(0xAB, damaged.regs.x(0));
        assert_eq!(0xAB, damaged.mem.read_u8(0x1000).unwrap());
        assert_eq!(b"snapshot\n", damaged.devices.console.output());
        assert_eq!(Some("1"), damaged.devices.properties.get("ro.snapshot"));
        assert_eq!(&[0xAB, 0xCD], damaged.devices.framebuffer.bytes());
        assert_eq!(1, damaged.devices.input.len());
        assert_eq!(0x4800, damaged_state.brk);
        assert_eq!(0x2000_0000, damaged_state.next_mmap);
    }

    #[test]
    fn snapshot_names_are_bounded_and_fail_closed() {
        let (machine, state) = machine_with_state(1);
        let mut store = SnapshotStore::new();
        assert!(store.save("", &machine, &state).is_err());
        assert!(store.save(&"x".repeat(MAX_SNAPSHOT_NAME_BYTES + 1), &machine, &state).is_err());
        assert!(store.save("bad/name", &machine, &state).is_err());
        assert!(store.save(&"x".repeat(MAX_SNAPSHOT_NAME_BYTES), &machine, &state).is_ok());
        assert!(store.contains(&"x".repeat(MAX_SNAPSHOT_NAME_BYTES)));
        assert_eq!(vec!["x".repeat(MAX_SNAPSHOT_NAME_BYTES)], store.names());
    }

    #[test]
    fn snapshot_store_enforces_slots_and_missing_restore() {
        let (machine, state) = machine_with_state(1);
        let mut store = SnapshotStore::new();
        for index in 0..MAX_SNAPSHOT_SLOTS {
            store.save(&format!("snapshot-{index}"), &machine, &state).unwrap();
        }
        assert!(store.save("overflow", &machine, &state).is_err());
        assert_eq!(MAX_SNAPSHOT_SLOTS, store.len());

        assert!(store.remove("snapshot-0").is_ok());
        assert!(store.save("overflow", &machine, &state).is_ok());
        let (mut machine, mut state) = machine_with_state(2);
        assert!(store.restore("missing", &mut machine, &mut state).is_err());
        assert_eq!(2, machine.regs.x(0), "failed restore leaves the live machine untouched");
        assert!(store.remove("missing").is_err());
    }

    #[test]
    fn snapshot_page_boundary_and_overwrite_are_exact() {
        let mut memory = Memory::new();
        memory
            .map(0x1000, u64::try_from(MAX_SNAPSHOT_PAGES).unwrap() * 4096, READ | WRITE)
            .unwrap();
        let machine = Machine::new(memory, 0x1000, 0);
        let state = LinuxState::new(0);
        assert!(CoreSnapshot::new(&machine, &state).is_ok());
        let mut memory = Memory::new();
        memory
            .map(0x1000, u64::try_from(MAX_SNAPSHOT_PAGES + 1).unwrap() * 4096, READ | WRITE)
            .unwrap();
        let machine = Machine::new(memory, 0x1000, 0);
        assert!(CoreSnapshot::new(&machine, &state).is_err());
    }

    #[test]
    fn snapshot_save_overwrites_an_existing_name_at_the_slot_limit() {
        let (first_machine, first_state) = machine_with_state(1);
        let mut store = SnapshotStore::new();
        for index in 0..MAX_SNAPSHOT_SLOTS {
            store.save(&format!("snapshot-{index}"), &first_machine, &first_state).unwrap();
        }
        let (second_machine, second_state) = machine_with_state(2);
        store.save("snapshot-0", &second_machine, &second_state).unwrap();
        assert_eq!(MAX_SNAPSHOT_SLOTS, store.len());

        let (mut machine, mut state) = machine_with_state(9);
        store.restore("snapshot-0", &mut machine, &mut state).unwrap();
        assert_eq!(2, machine.regs.x(0));
        assert_eq!(2, machine.mem.read_u8(0x1000).unwrap());
        assert_eq!(0x3000, state.brk);
    }

    #[test]
    fn oversized_core_snapshots_are_rejected() {
        let mut memory = Memory::new();
        let too_many_pages = MAX_SNAPSHOT_PAGES + 1;
        memory
            .map(0x1000, u64::try_from(too_many_pages).unwrap() * 4096, READ | WRITE)
            .unwrap();
        let machine = Machine::new(memory, 0x1000, 0);
        let state = LinuxState::new(0);
        assert!(CoreSnapshot::new(&machine, &state).is_err());
    }
}
