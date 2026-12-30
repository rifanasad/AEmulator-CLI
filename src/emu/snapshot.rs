//! Bounded in-process snapshots for the pure execution core.
//!
//! A snapshot captures CPU, guest memory, and virtual-device state. Host-backed descriptors are intentionally not
//! captured: they belong to the shell/host edge and cannot be cloned safely by the core. This module also defines
//! the fail-closed little-endian file format used to persist one `CoreSnapshot` across processes; file I/O itself
//! lives in the CLI shell, not here.

use crate::emu::codec::{Reader, Writer};
use crate::emu::cpu::aarch64::Registers;
use crate::emu::device::{FrameBuffer, InputEvent, PixelFormat, INPUT_EVENT_SIZE, MAX_DEVICE_STREAM_BYTES};
use crate::emu::linux::LinuxState;
use crate::emu::machine::Machine;
use crate::emu::memory::Memory;
use crate::error::{bail, Error, Result};
use std::collections::BTreeMap;

/// Eight in-process slots are enough for CLI checkpointing while bounding memory duplication.
pub const MAX_SNAPSHOT_SLOTS: usize = 8;
/// 8,192 mapped sparse pages is 32 MiB of guest memory per snapshot.
pub const MAX_SNAPSHOT_PAGES: usize = 8192;
/// The combined guest-visible memory/device bytes are bounded separately from the page count.
pub const MAX_SNAPSHOT_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// A persistent snapshot may carry at most this many cooperative threads.
pub const MAX_SNAPSHOT_THREADS: usize = 1024;
/// Snapshot file magic and format version; any other prefix is rejected before parsing state.
pub const SNAPSHOT_FILE_MAGIC: [u8; 8] = *b"AUEMSNP1";
pub const SNAPSHOT_FILE_VERSION: u32 = 9;
/// A snapshot file carries the same bounded core bytes plus a small fixed header and length prefixes.
pub const MAX_SNAPSHOT_FILE_BYTES: usize = MAX_SNAPSHOT_TOTAL_BYTES + 1024 * 1024;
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
            + machine
                .devices
                .ashmem_regions
                .values()
                .map(|region| region.name_bytes().len() + region.data().len())
                .sum::<usize>()
            + machine.devices.binder.state_bytes()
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

    /// Restores this in-process snapshot into a live machine/state pair by cloning the captured pair. The clone is
    /// prepared before assignment, so a panic-free restore either fully succeeds or leaves the caller's values as
    /// they were.
    pub fn restore(&self, machine: &mut Machine, state: &mut LinuxState) -> Result<()> {
        *machine = self.machine.clone();
        *state = self.state.clone();
        Ok(())
    }

    /// Encodes this snapshot into the bounded `AUEMSNP` file format. Encoding is deterministic and fails closed
    /// when any captured surface exceeds its bound.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut writer = Writer::new();
        writer.bytes(&SNAPSHOT_FILE_MAGIC);
        writer.u32(SNAPSHOT_FILE_VERSION);
        self.machine.regs.encode(&mut writer);
        self.machine.mem.encode(&mut writer)?;
        encode_devices(&self.machine.devices, &mut writer)?;
        self.state.encode(&mut writer)?;
        if writer.as_bytes().len() > MAX_SNAPSHOT_FILE_BYTES {
            return bail(format!(
                "snapshot file is {} bytes, exceeding the {MAX_SNAPSHOT_FILE_BYTES}-byte limit",
                writer.as_bytes().len()
            ));
        }
        Ok(writer.as_bytes().to_vec())
    }

    /// Decodes one snapshot from the bounded file format. Truncated, trailing, foreign-magic, wrong-version, or
    /// oversized input is rejected instead of guessed.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_SNAPSHOT_FILE_BYTES {
            return bail(format!(
                "snapshot file is {} bytes, exceeding the {MAX_SNAPSHOT_FILE_BYTES}-byte limit",
                bytes.len()
            ));
        }
        let mut reader = Reader::new(bytes);
        let magic = reader.bytes()?;
        if magic.as_slice() != SNAPSHOT_FILE_MAGIC {
            return bail("snapshot file magic is not AUEMSNP");
        }
        let version = reader.u32()?;
        if version != SNAPSHOT_FILE_VERSION {
            return bail(format!("snapshot file version {version} is not supported"));
        }
        let regs = Registers::decode(&mut reader)?;
        let mem = Memory::decode(&mut reader)?;
        let devices = decode_devices(&mut reader)?;
        let state = LinuxState::decode(&mut reader)?;
        reader.finish()?;
        let machine = Machine { regs, mem, devices };
        Self::new(&machine, &state)
    }
}

/// Encodes the virtual device state that a snapshot captures: console streams, framebuffer layout and pixels, the
/// property snapshot text, host-seeded input events, the ashmem metadata region, and the binder broker queues.
fn encode_devices(devices: &crate::emu::device::Devices, out: &mut Writer) -> Result<()> {
    out.bytes(devices.console.output());
    out.bytes(devices.console.pending_input());

    out.u32(devices.framebuffer.width());
    out.u32(devices.framebuffer.height());
    out.u8(match devices.framebuffer.format() {
        PixelFormat::Rgb565 => 0,
        PixelFormat::Rgbx8888 => 1,
    });
    out.bytes(devices.framebuffer.bytes());

    out.bytes(&devices.properties.snapshot());

    let mut input = devices.input.clone();
    let mut events = vec![0u8; input.len() * INPUT_EVENT_SIZE];
    if !events.is_empty() {
        input.read(&mut events);
    }
    out.bytes(&events);

    out.u32(devices.ashmem_regions.len() as u32);
    for (region_id, region) in &devices.ashmem_regions {
        out.u64(*region_id as u64);
        match region.name() {
            Some(name) => {
                out.boolean(true);
                out.bytes(name);
            }
            None => out.boolean(false),
        }
        out.u64(region.size());
        out.u64(region.prot_mask());
        out.bytes(region.data());
    }
    devices.binder.encode(out)?;
    out.u32(devices.epolls.len() as u32);
    for (region, state) in &devices.epolls {
        out.u64(*region);
        out.u32(state.interests().len() as u32);
        for interest in state.interests() {
            out.u64(interest.fd());
            out.u32(interest.events());
            out.u64(interest.data());
            out.boolean(interest.oneshot_spent());
        }
    }
    out.u32(devices.memfds.len() as u32);
    for (region, state) in &devices.memfds {
        out.u64(*region);
        out.bytes(state.name().as_bytes());
        out.u32(state.flags());
        out.bytes(state.data());
    }
    Ok(())
}

/// Rebuilds the bounded virtual devices from the snapshot file, reusing every public constructor and setter so
/// malformed state fails the same way a guest request would.
fn decode_devices(input: &mut Reader<'_>) -> Result<crate::emu::device::Devices> {
    let mut devices = crate::emu::device::Devices::new();

    let console_output = input.bytes()?;
    if console_output.len() > MAX_DEVICE_STREAM_BYTES {
        return bail("snapshot console output exceeds the device stream limit");
    }
    devices.console.write(&console_output)?;
    let console_input = input.bytes()?;
    if console_input.len() > MAX_DEVICE_STREAM_BYTES {
        return bail("snapshot console input exceeds the device stream limit");
    }
    devices.console.push_input(&console_input)?;

    let width = input.u32()?;
    let height = input.u32()?;
    let format = match input.u8()? {
        0 => PixelFormat::Rgb565,
        1 => PixelFormat::Rgbx8888,
        value => return bail(format!("snapshot pixel format {value} is unknown")),
    };
    let mut framebuffer = FrameBuffer::new(width, height, format)?;
    let pixels = input.bytes()?;
    if pixels.len() != framebuffer.bytes().len() {
        return bail(format!(
            "snapshot framebuffer has {} bytes instead of {}",
            pixels.len(),
            framebuffer.bytes().len()
        ));
    }
    framebuffer.write(0, &pixels)?;
    devices.framebuffer = framebuffer;

    let properties = input.bytes()?;
    let property_text = String::from_utf8(properties).map_err(|_| crate::Error::new("snapshot property snapshot is not valid UTF-8"))?;
    for line in property_text.lines() {
        let Some((name, value)) = line.split_once('=') else {
            return bail(format!("snapshot property line '{line}' has no '=' separator"));
        };
        devices.properties.set(name, value)?;
    }

    let events = input.bytes()?;
    if events.len() % INPUT_EVENT_SIZE != 0 {
        return bail(format!(
            "snapshot input stream has {} bytes, which is not a whole number of events",
            events.len()
        ));
    }
    for record in events.chunks_exact(INPUT_EVENT_SIZE) {
        let mut fields = Reader::new(record);
        let seconds = fields.i64()?;
        let microseconds = fields.i64()?;
        let event_type = fields.u16()?;
        let code = fields.u16()?;
        let value = fields.i32()?;
        fields.finish()?;
        devices
            .input
            .push_event(InputEvent::new(seconds, microseconds, event_type, code, value)?)?;
    }

    let region_count = usize::try_from(input.u32()?).map_err(|_| Error::new("snapshot ashmem region count exceeds the address space"))?;
    if region_count > crate::emu::device::MAX_ASHMEM_REGIONS {
        return bail(format!(
            "snapshot ashmem region count {region_count} exceeds the {}-region limit",
            crate::emu::device::MAX_ASHMEM_REGIONS
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..region_count {
        let region_id = usize::try_from(input.u64()?).map_err(|_| Error::new("snapshot ashmem region id exceeds the address space"))?;
        if region_id >= crate::emu::device::MAX_ASHMEM_REGIONS {
            return bail(format!("snapshot ashmem region id {region_id} is outside the bounded region table"));
        }
        if !seen.insert(region_id) {
            return bail(format!("snapshot repeats ashmem region id {region_id}"));
        }
        devices.ensure_ashmem_region(region_id)?;
        if input.boolean()? {
            let name = input.bytes()?;
            devices.ashmem_region_mut(region_id).set_name(&name)?;
        }
        let ashmem_size = input.u64()?;
        devices.ashmem_region_mut(region_id).set_size(ashmem_size)?;
        devices.ashmem_region_mut(region_id).set_prot_mask(input.u64()?)?;
        let ashmem_data = input.bytes()?;
        devices.ashmem_region_mut(region_id).replace_data(&ashmem_data)?;
    }
    devices.binder = crate::binder::BinderBroker::decode(input)?;

    let epoll_count = usize::try_from(input.u32()?).map_err(|_| Error::new("snapshot epoll count exceeds the address space"))?;
    if epoll_count > crate::emu::device::MAX_EPOLL_INSTANCES {
        return bail(format!(
            "snapshot has {epoll_count} epoll instances, exceeding the {}-instance limit",
            crate::emu::device::MAX_EPOLL_INSTANCES
        ));
    }
    let mut epolls = std::collections::BTreeMap::new();
    for _ in 0..epoll_count {
        let region = input.u64()?;
        if epolls.contains_key(&region) {
            return bail(format!("snapshot repeats epoll instance {region}"));
        }
        let mut state = crate::emu::device::EpollState::new();
        let interest_count =
            usize::try_from(input.u32()?).map_err(|_| Error::new("snapshot epoll interest count exceeds the address space"))?;
        if interest_count > crate::emu::device::MAX_EPOLL_INTERESTS {
            return bail(format!(
                "snapshot epoll instance has {interest_count} interests, exceeding the {}-interest limit",
                crate::emu::device::MAX_EPOLL_INTERESTS
            ));
        }
        for _ in 0..interest_count {
            let fd = input.u64()?;
            let events = input.u32()?;
            let data = input.u64()?;
            let oneshot_spent = input.boolean()?;
            // add() rejects a duplicate descriptor, so a snapshot cannot smuggle one past the bound.
            if state.add_snapshot(fd, events, data, oneshot_spent).is_err() {
                return bail(format!("snapshot repeats epoll interest for fd {fd}"));
            }
        }
        epolls.insert(region, state);
    }
    devices.epolls = epolls;

    let memfd_count = usize::try_from(input.u32()?).map_err(|_| Error::new("snapshot memfd count exceeds the address space"))?;
    if memfd_count > crate::emu::device::MAX_MEMFDS {
        return bail(format!(
            "snapshot has {memfd_count} memfds, exceeding the {}-instance limit",
            crate::emu::device::MAX_MEMFDS
        ));
    }
    let mut memfds = std::collections::BTreeMap::new();
    for _ in 0..memfd_count {
        let region = input.u64()?;
        if memfds.contains_key(&region) {
            return bail(format!("snapshot repeats memfd instance {region}"));
        }
        let name = String::from_utf8(input.bytes()?).map_err(|_| Error::new("snapshot memfd name is not valid UTF-8"))?;
        let flags = input.u32()?;
        let mut state = crate::emu::device::MemfdState::new(name, flags);
        state.replace_data(&input.bytes()?)?;
        memfds.insert(region, state);
    }
    devices.memfds = memfds;
    Ok(devices)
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
    use crate::emu::device::{InputEvent, EV_KEY, INPUT_EVENT_SIZE};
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
        machine.devices.properties.set("demo.snapshot", "1").unwrap();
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
        damaged.devices.properties.set("demo.snapshot", "2").unwrap();
        damaged.devices.framebuffer.write(0, &[0x00, 0x00]).unwrap();
        damaged.devices.input.clear();
        damaged_state.brk = 0x5000;
        damaged_state.next_mmap = 0x2100_0000;

        store.restore("checkpoint", &mut damaged, &mut damaged_state).unwrap();
        assert_eq!(0xAB, damaged.regs.x(0));
        assert_eq!(0xAB, damaged.mem.read_u8(0x1000).unwrap());
        assert_eq!(b"snapshot\n", damaged.devices.console.output());
        assert_eq!(Some("1"), damaged.devices.properties.get("demo.snapshot"));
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
    fn snapshot_file_round_trips_every_captured_surface() {
        let (mut machine, mut state) = machine_with_state(0xAB);
        machine.devices.console.write(b"boot\n").unwrap();
        machine.devices.console.push_input(b"stdin\n").unwrap();
        machine.devices.properties.set("demo.snapshot", "file").unwrap();
        machine.devices.framebuffer.write(0, &[0xAB, 0xCD]).unwrap();
        machine.devices.input.clear();
        machine
            .devices
            .input
            .push_event(InputEvent::new(5, 6, EV_KEY, 116, 1).unwrap())
            .unwrap();
        machine.devices.ashmem_region_mut(0).set_name(b"persisted").unwrap();
        machine.devices.ashmem_region_mut(0).set_size(8192).unwrap();
        machine.devices.ashmem_region_mut(0).set_prot_mask(3).unwrap();
        let mut ashmem_bytes = vec![0u8; 8192];
        for (index, byte) in ashmem_bytes.iter_mut().enumerate() {
            *byte = (index % 253) as u8;
        }
        machine.devices.ashmem_region_mut(0).write_region(0, &ashmem_bytes).unwrap();
        machine.devices.ensure_ashmem_region(1).unwrap();
        machine.devices.ashmem_region_mut(1).set_name(b"second").unwrap();
        machine.devices.ashmem_region_mut(1).set_size(4096).unwrap();
        machine.devices.ashmem_region_mut(1).set_prot_mask(7).unwrap();
        let mut second_region = vec![0u8; 4096];
        for (index, byte) in second_region.iter_mut().enumerate() {
            *byte = (index % 251) as u8;
        }
        machine.devices.ashmem_region_mut(1).write_region(0, &second_region).unwrap();
        let service = machine.devices.binder.register(10, "svc").unwrap();
        let dying = machine.devices.binder.register(30, "dying").unwrap();
        machine.devices.binder.link_to_death(20, service).unwrap();
        machine.devices.binder.link_to_death(20, dying).unwrap();
        let in_flight = machine.devices.binder.transact(20, service, 7, b"ping").unwrap();
        assert!(machine.devices.binder.accept_incoming(10, in_flight));
        let replied = machine.devices.binder.transact(20, service, 8, b"pong").unwrap();
        assert!(machine.devices.binder.accept_incoming(10, replied));
        machine.devices.binder.reply(10, replied, b"pong").unwrap();
        let incoming = machine.devices.binder.transact(20, service, 9, b"queued").unwrap();
        machine.devices.binder.close_process(30).unwrap();
        let expected_binder = machine.devices.binder.clone();
        machine.regs.pc = 0x1080;
        machine.regs.nzcv.negative = true;
        machine.regs.nzcv.carry = true;
        machine.regs.exclusive = Some(0x1040);
        state.ensure_threads(&machine);
        state.brk = 0x4800;
        state.next_mmap = 0x2000_0000;

        let file = CoreSnapshot::new(&machine, &state).unwrap().to_bytes().unwrap();
        let restored = CoreSnapshot::from_bytes(&file).unwrap();
        let (mut machine, mut state) = (Machine::new(Memory::new(), 0, 0), LinuxState::new(0));
        restored.restore(&mut machine, &mut state).unwrap();

        assert_eq!(0xAB, machine.regs.x(0));
        assert_eq!(0x1080, machine.regs.pc);
        assert_eq!(Some(0x1040), machine.regs.exclusive);
        assert_eq!(0xAB, machine.mem.read_u8(0x1000).unwrap());
        assert_eq!(b"snapshot\nboot\n", machine.devices.console.output());
        assert_eq!(b"stdin\n", machine.devices.console.pending_input());
        assert_eq!(Some("file"), machine.devices.properties.get("demo.snapshot"));
        assert_eq!(&[0xAB, 0xCD], machine.devices.framebuffer.bytes());
        assert_eq!(1, machine.devices.input.len());
        let mut record = [0u8; INPUT_EVENT_SIZE];
        machine.devices.input.read(&mut record);
        let expected = InputEvent::new(5, 6, EV_KEY, 116, 1).unwrap().to_bytes();
        assert_eq!(&expected[..], &record[..]);
        assert_eq!(Some(&b"persisted"[..]), machine.devices.ashmem_region(0).name());
        assert_eq!(8192, machine.devices.ashmem_region(0).size());
        assert_eq!(3, machine.devices.ashmem_region(0).prot_mask());
        assert_eq!(ashmem_bytes.as_slice(), machine.devices.ashmem_region(0).data());
        assert_eq!(second_region.as_slice(), machine.devices.ashmem_region(1).data());
        assert_eq!(Some(&b"second"[..]), machine.devices.ashmem_region(1).name());
        assert_eq!(
            expected_binder, machine.devices.binder,
            "every binder queue must survive the snapshot"
        );
        assert_eq!(Some(service), machine.devices.binder.lookup(20, "svc").unwrap());
        assert_eq!(None, machine.devices.binder.lookup(20, "dying").unwrap());
        assert_eq!(
            Some(incoming),
            machine.devices.binder.first_incoming(10).map(|transaction| transaction.id)
        );
        assert_eq!(Some(replied), machine.devices.binder.first_reply(20).map(|reply| reply.id));
        assert_eq!(
            Some(dying),
            machine.devices.binder.first_death(20).map(|notification| notification.handle)
        );
        assert!(
            machine.devices.binder.reply(10, in_flight, b"third").is_ok(),
            "the in-flight transaction must survive"
        );
        let queued = machine.devices.binder.take_incoming(10);
        assert_eq!(1, queued.len());
        assert_eq!(incoming, queued[0].id);
        assert_eq!(20, queued[0].from);
        assert_eq!(b"queued", queued[0].payload.as_slice());
        let deaths = machine.devices.binder.close_process(10).unwrap();
        assert_eq!(1, deaths.len());
        assert_eq!(service, deaths[0].handle);
        let queued_deaths = machine.devices.binder.take_deaths(20);
        assert_eq!(2, queued_deaths.len());
        assert_eq!(dying, queued_deaths[0].handle);
        assert_eq!(service, queued_deaths[1].handle);
        assert_eq!(0x4800, state.brk);
        assert_eq!(0x2000_0000, state.next_mmap);
    }

    #[test]
    fn snapshot_file_round_trips_a_shared_framebuffer_share() {
        let (machine, mut state) = machine_with_state(0xAB);
        state.register_framebuffer_share(0x1000, 2, true).unwrap();
        let file = CoreSnapshot::new(&machine, &state).unwrap().to_bytes().unwrap();
        let restored = CoreSnapshot::from_bytes(&file).unwrap();
        assert!(
            restored.state().has_framebuffer_share(0x1000, 2),
            "the live share must survive persistence"
        );
    }

    #[test]
    fn snapshot_file_round_trips_a_shared_ashmem_mapping() {
        let (machine, mut state) = machine_with_state(0xAB);
        state.register_ashmem_share(0x1000, 4, 0).unwrap();
        let file = CoreSnapshot::new(&machine, &state).unwrap().to_bytes().unwrap();
        let restored = CoreSnapshot::from_bytes(&file).unwrap();
        assert!(
            restored.state().has_ashmem_share(0x1000, 4),
            "the live ashmem share must survive persistence"
        );
    }

    #[test]
    fn snapshot_file_preserves_the_default_ashmem_name() {
        let (machine, state) = machine_with_state(1);
        let file = CoreSnapshot::new(&machine, &state).unwrap().to_bytes().unwrap();
        let restored = CoreSnapshot::from_bytes(&file).unwrap();
        assert_eq!(None, restored.machine().devices.ashmem_region(0).name());
        assert_eq!(
            &b"dev/ashmem\0"[..],
            restored.machine().devices.ashmem_region(0).name_bytes().as_slice()
        );
        assert_eq!(0, restored.machine().devices.ashmem_region(0).size());
    }

    #[test]
    fn snapshot_file_rejects_truncated_trailing_and_foreign_headers() {
        let (machine, state) = machine_with_state(1);
        let mut file = CoreSnapshot::new(&machine, &state).unwrap().to_bytes().unwrap();

        let truncated = file[..file.len() - 1].to_vec();
        assert!(
            CoreSnapshot::from_bytes(&truncated).is_err(),
            "a truncated snapshot must not decode"
        );
        let corrupt_length = file.len();
        file.push(0);
        assert!(CoreSnapshot::from_bytes(&file).is_err(), "trailing bytes must not decode");
        assert_eq!(corrupt_length + 1, file.len());

        file[4] ^= 0xFF;
        assert!(CoreSnapshot::from_bytes(&file).is_err(), "a foreign magic must not decode");
        file[4] ^= 0xFF;
        for version in [0u32, 1, 2, 3, 4, 5, 6, 7, 8, u32::MAX] {
            file[8..12].copy_from_slice(&version.to_le_bytes());
            assert!(CoreSnapshot::from_bytes(&file).is_err(), "version {version} must not decode");
        }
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
