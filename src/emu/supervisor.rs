//! The bounded E7 supervisor that replaces the guest init with a service table and an action subset.
//!
//! It parses the `service` and `on <trigger>` subset of `init.rc`, plans the services selected by an action
//! (`start` and `class_start`) in file order, runs each as its own guest program with its own host, and reports
//! each one's exit and stdout. It never claims a boot; a missing program, an unsupported directive or command, or
//! a failing service fails closed instead of continuing.

use crate::binder::BinderBroker;
use crate::emu::linux::{self, LinuxState, MemoryHost};
use crate::emu::machine::Machine;
use crate::error::{bail, Error, Result};
use std::collections::BTreeMap;

/// Bounded supervisor limits that stand in for the kernel's service table.
pub const MAX_SERVICES: usize = 16;
pub const MAX_SERVICE_NAME: usize = 64;
pub const MAX_SERVICE_ARGUMENTS: usize = 8;
pub const MAX_SERVICE_TOKEN: usize = 256;
pub const MAX_OPTION_LINES: usize = 64;
pub const MAX_ACTIONS: usize = 16;
pub const MAX_ACTION_COMMANDS: usize = 32;

/// One `service` line of the init.rc subset: `service <name> <command> [argument...]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSpec {
    name: String,
    command: String,
    arguments: Vec<String>,
    class_name: Option<String>,
    disabled: bool,
    oneshot: bool,
}

impl ServiceSpec {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn command(&self) -> &str {
        &self.command
    }

    pub fn arguments(&self) -> &[String] {
        &self.arguments
    }

    /// The argv this service starts with: the command followed by its arguments.
    pub fn argv(&self) -> Vec<String> {
        let mut argv = vec![self.command.clone()];
        argv.extend(self.arguments.iter().cloned());
        argv
    }

    /// The service class; a service with no `class` option belongs to the `default` class, as Android init
    /// documents. Only the first `class` option is accepted; a repeat fails closed at parse time.
    pub fn class_name(&self) -> &str {
        self.class_name.as_deref().unwrap_or("default")
    }

    /// True when the service carries the `disabled` option, which keeps `class_start` from starting it.
    pub const fn disabled(&self) -> bool {
        self.disabled
    }

    /// True when the service carries the `oneshot` option; this supervisor never restarts a service anyway.
    pub const fn oneshot(&self) -> bool {
        self.oneshot
    }
}

/// One command inside an `on` action block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `start <service>`: plan that service unless it is already planned.
    Start(String),
    /// `class_start <class>`: plan every non-disabled service of that class in declaration order.
    ClassStart(String),
}

/// One `on <trigger>` action block: a bare trigger and its commands in file order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    trigger: String,
    commands: Vec<Command>,
}

impl Action {
    pub fn trigger(&self) -> &str {
        &self.trigger
    }

    pub fn commands(&self) -> &[Command] {
        &self.commands
    }
}

/// Which block the following indented lines belong to.
#[derive(Debug, Clone, Copy)]
enum Section {
    Service(usize),
    Action(usize),
}

/// The parsed supervisor: services in file order, actions in file order, and the inert option lines it counted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Supervisor {
    services: Vec<ServiceSpec>,
    actions: Vec<Action>,
    ignored_option_lines: usize,
}

/// One started service: its name, the exit code its program returned, the steps it consumed, and what it wrote to
/// stdout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceReport {
    name: String,
    exit: i32,
    steps: u64,
    stdout: Vec<u8>,
}

impl ServiceReport {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub const fn exit(&self) -> i32 {
        self.exit
    }

    pub const fn steps(&self) -> u64 {
        self.steps
    }

    pub fn stdout(&self) -> &[u8] {
        &self.stdout
    }
}

/// The whole run: one report per service, in the order they were started.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    started: Vec<ServiceReport>,
}

impl Report {
    pub fn started(&self) -> &[ServiceReport] {
        &self.started
    }

    /// True when every service exited zero, which is the only honest reading of "the chain ran".
    pub fn all_succeeded(&self) -> bool {
        !self.started.is_empty() && self.started.iter().all(|report| report.exit == 0)
    }
}

impl Supervisor {
    /// Parses the init.rc subset: `service` lines with their indented options (`class`, `disabled`, `oneshot`, and
    /// inert option lines that are counted), `on <trigger>` lines with indented `start`/`class_start` commands,
    /// comments, and blank lines. Unknown directives, unknown action commands, repeated service names or class
    /// options, over-long tables, and references to unknown services or classes all fail closed.
    pub fn parse(text: &str) -> Result<Self> {
        let mut services: Vec<ServiceSpec> = Vec::new();
        let mut actions: Vec<Action> = Vec::new();
        let mut ignored_option_lines = 0usize;
        let mut section: Option<Section> = None;
        for line in text.lines() {
            let trimmed = line.trim_end();
            let trimmed = trimmed.trim_start();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if line.starts_with([' ', '\t']) {
                let mut tokens = trimmed.split_whitespace();
                let keyword = tokens.next().unwrap_or_default();
                match section {
                    Some(Section::Service(index)) => {
                        let service = &mut services[index];
                        if keyword == "class" {
                            let class_name = tokens.next().ok_or_else(|| Error::new("a class option needs a class name"))?;
                            if tokens.next().is_some() {
                                return bail("a class option takes exactly one class name");
                            }
                            if class_name.len() > MAX_SERVICE_NAME {
                                return bail(format!("class name `{class_name}` exceeds {MAX_SERVICE_NAME} bytes"));
                            }
                            if service.class_name.is_some() {
                                return bail(format!("service `{}` repeats the class option", service.name));
                            }
                            service.class_name = Some(class_name.to_string());
                        } else if keyword == "disabled" {
                            if tokens.next().is_some() {
                                return bail("the disabled option takes no argument");
                            }
                            service.disabled = true;
                        } else if keyword == "oneshot" {
                            if tokens.next().is_some() {
                                return bail("the oneshot option takes no argument");
                            }
                            service.oneshot = true;
                        } else {
                            ignored_option_lines += 1;
                            if ignored_option_lines > MAX_OPTION_LINES {
                                return bail(format!("init.rc has more than {MAX_OPTION_LINES} ignored option lines"));
                            }
                        }
                    }
                    Some(Section::Action(index)) => {
                        let action = &mut actions[index];
                        if action.commands.len() >= MAX_ACTION_COMMANDS {
                            return bail(format!("init.rc action has more than {MAX_ACTION_COMMANDS} commands"));
                        }
                        let target = tokens.next().ok_or_else(|| Error::new("an action command needs a target"))?;
                        if tokens.next().is_some() {
                            return bail(format!("action command `{keyword}` takes exactly one target"));
                        }
                        if target.len() > MAX_SERVICE_NAME {
                            return bail(format!("action target `{target}` exceeds {MAX_SERVICE_NAME} bytes"));
                        }
                        let command = match keyword {
                            "start" => Command::Start(target.to_string()),
                            "class_start" => Command::ClassStart(target.to_string()),
                            _ => return bail(format!("init.rc action command `{keyword}` is outside the supported subset")),
                        };
                        action.commands.push(command);
                    }
                    None => return bail("init.rc indented line appears before a service or on block"),
                }
                continue;
            }
            let mut tokens = trimmed.split_whitespace();
            let directive = tokens.next().unwrap_or_default();
            match directive {
                "service" => {
                    if services.len() >= MAX_SERVICES {
                        return bail(format!("init.rc has more than {MAX_SERVICES} services"));
                    }
                    let name = tokens.next().ok_or_else(|| Error::new("a service line needs a name"))?;
                    if name.len() > MAX_SERVICE_NAME {
                        return bail(format!("service name `{name}` exceeds {MAX_SERVICE_NAME} bytes"));
                    }
                    if services.iter().any(|service: &ServiceSpec| service.name == name) {
                        return bail(format!("init.rc repeats the service name `{name}`"));
                    }
                    let command = tokens.next().ok_or_else(|| Error::new("a service line needs a command"))?;
                    if command.len() > MAX_SERVICE_TOKEN {
                        return bail(format!("service command exceeds {MAX_SERVICE_TOKEN} bytes"));
                    }
                    let mut arguments = Vec::new();
                    for argument in tokens {
                        if arguments.len() >= MAX_SERVICE_ARGUMENTS {
                            return bail(format!("service `{name}` has more than {MAX_SERVICE_ARGUMENTS} arguments"));
                        }
                        if argument.len() > MAX_SERVICE_TOKEN {
                            return bail(format!("argument of service `{name}` exceeds {MAX_SERVICE_TOKEN} bytes"));
                        }
                        arguments.push(argument.to_string());
                    }
                    services.push(ServiceSpec {
                        name: name.to_string(),
                        command: command.to_string(),
                        arguments,
                        class_name: None,
                        disabled: false,
                        oneshot: false,
                    });
                    section = Some(Section::Service(services.len() - 1));
                }
                "on" => {
                    let trigger = tokens.next().ok_or_else(|| Error::new("an on line needs a trigger"))?;
                    if tokens.next().is_some() {
                        return bail("an on line takes a single bare trigger in this subset");
                    }
                    if trigger.len() > MAX_SERVICE_TOKEN
                        || !trigger
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
                    {
                        return bail(format!("trigger `{trigger}` is outside the supported bare-trigger subset"));
                    }
                    if actions.len() >= MAX_ACTIONS {
                        return bail(format!("init.rc has more than {MAX_ACTIONS} actions"));
                    }
                    actions.push(Action {
                        trigger: trigger.to_string(),
                        commands: Vec::new(),
                    });
                    section = Some(Section::Action(actions.len() - 1));
                }
                _ => return bail(format!("init.rc directive `{directive}` is outside the supported subset")),
            }
        }
        for action in &actions {
            for command in &action.commands {
                match command {
                    Command::Start(name) => {
                        if !services.iter().any(|service| service.name == name.as_str()) {
                            return bail(format!("action `{}` starts unknown service `{name}`", action.trigger));
                        }
                    }
                    Command::ClassStart(class_name) => {
                        if !services.iter().any(|service| service.class_name() == class_name.as_str()) {
                            return bail(format!("action `{}` starts unknown class `{class_name}`", action.trigger));
                        }
                    }
                }
            }
        }
        Ok(Self {
            services,
            actions,
            ignored_option_lines,
        })
    }

    pub fn services(&self) -> &[ServiceSpec] {
        &self.services
    }

    pub fn actions(&self) -> &[Action] {
        &self.actions
    }

    pub const fn ignored_option_lines(&self) -> usize {
        self.ignored_option_lines
    }

    /// Starts the services selected by the `on boot` action, each as its own guest program with its own host, and
    /// reports the result. A fresh binder broker is shared across the run, so a service that registers a name is
    /// visible to services started after it. A missing action, a missing program, or a failing guest fails closed.
    pub fn run(&self, programs: &BTreeMap<String, Vec<u8>>, max_steps: u64) -> Result<Report> {
        let mut binder = BinderBroker::new();
        self.run_with_binder(programs, max_steps, &mut binder)
    }

    /// Starts the services selected by the `on boot` action against a caller-owned binder broker, so registrations,
    /// links, and transactions survive from one service to the next and remain observable after the run returns.
    pub fn run_with_binder(&self, programs: &BTreeMap<String, Vec<u8>>, max_steps: u64, binder: &mut BinderBroker) -> Result<Report> {
        self.run_trigger("boot", programs, max_steps, binder)
    }

    /// Runs the services selected by every `on <trigger>` action matching `trigger`, in action order and service
    /// declaration order inside `class_start`. A `class_start` skips `disabled` services; an explicit `start` may
    /// launch them. Planning the same service twice is a no-op, as repeated starts are in init. Each service gets
    /// its own address space, host, and descriptor table; only the caller's binder broker is carried between them.
    pub fn run_trigger(
        &self,
        trigger: &str,
        programs: &BTreeMap<String, Vec<u8>>,
        max_steps: u64,
        binder: &mut BinderBroker,
    ) -> Result<Report> {
        let mut matched = false;
        let mut planned: Vec<usize> = Vec::new();
        let mut scheduled = vec![false; self.services.len()];
        for action in self.actions.iter().filter(|action| action.trigger == trigger) {
            matched = true;
            for command in &action.commands {
                match command {
                    Command::Start(name) => {
                        let index = self
                            .services
                            .iter()
                            .position(|service| service.name == name.as_str())
                            .ok_or_else(|| Error::new(format!("unknown service `{name}`")))?;
                        if !scheduled[index] {
                            scheduled[index] = true;
                            planned.push(index);
                        }
                    }
                    Command::ClassStart(class_name) => {
                        for (index, service) in self.services.iter().enumerate() {
                            if service.class_name() == class_name.as_str() && !service.disabled && !scheduled[index] {
                                scheduled[index] = true;
                                planned.push(index);
                            }
                        }
                    }
                }
            }
        }
        if !matched {
            return bail(format!("init.rc has no `on {trigger}` action"));
        }
        let mut started = Vec::new();
        for index in planned {
            let service = &self.services[index];
            let bytes = programs
                .get(service.name())
                .ok_or_else(|| Error::new(format!("service `{}` has no program to start", service.name())))?;
            let (mut machine, initial_brk) = Machine::from_elf_with_args(bytes, &service.argv())?;
            machine.devices.binder = std::mem::take(binder);
            let mut host = MemoryHost::new();
            let mut state = LinuxState::new(initial_brk);
            let outcome = linux::run(&mut machine, &mut host, &mut state, max_steps);
            *binder = std::mem::take(&mut machine.devices.binder);
            let exit = outcome.map_err(|error| Error::new(format!("service `{}` failed: {error}", service.name())))?;
            started.push(ServiceReport {
                name: service.name().to_string(),
                exit: exit.code,
                steps: exit.steps,
                stdout: host.stdout(),
            });
        }
        Ok(Report { started })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One fixed ET_EXEC skeleton: a single RWX PT_LOAD maps file bytes 0..0x3000 onto virtual 0x1000..0x4000, so a
    /// virtual address `V` lives at file offset `V - 0x1000` and the entry at virtual `0x2000` is file offset `0x1000`.
    fn service_elf_skeleton() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x3000];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        bytes[18..20].copy_from_slice(&183u16.to_le_bytes()); // AArch64
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[24..32].copy_from_slice(&0x2000u64.to_le_bytes()); // entry, past the header inside the segment
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        bytes[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        bytes[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        bytes[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        bytes[68..72].copy_from_slice(&7u32.to_le_bytes()); // RWX
        bytes[80..88].copy_from_slice(&0x1000u64.to_le_bytes()); // p_vaddr
        bytes[88..96].copy_from_slice(&0x1000u64.to_le_bytes()); // p_paddr
        bytes[96..104].copy_from_slice(&0x3000u64.to_le_bytes()); // p_filesz
        bytes[104..112].copy_from_slice(&0x3000u64.to_le_bytes()); // p_memsz
        bytes[112..120].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align
        bytes
    }

    /// One hand-assembled guest program: it writes `text` to fd 1 and exits with `code`. The words are derived
    /// from the ARM ARM exactly as the E1/E2 fixtures are: MOVZ x0/x1/x2/x8, SVC #0, then MOVZ x0/x8 and SVC #0.
    fn service_elf(text: &[u8], code: u32) -> Vec<u8> {
        let mut bytes = service_elf_skeleton();
        let program: [u32; 8] = [
            0xD2800020,             // movz x0, #1                 ; fd 1
            0xD2860001,             // movz x1, #0x3000            ; buffer
            0xD2800082,             // movz x2, #4                 ; four bytes
            0xD2800808,             // movz x8, #64                ; write
            0xD4000001,             // svc  #0
            0xD2800000 | code << 5, // movz x0, #code
            0xD2800BA8,             // movz x8, #93                ; exit
            0xD4000001,             // svc  #0
        ];
        for (index, word) in program.iter().enumerate() {
            bytes[0x1000 + index * 4..0x1004 + index * 4].copy_from_slice(&word.to_le_bytes());
        }
        bytes[0x2000..0x2000 + text.len()].copy_from_slice(text);
        bytes
    }

    /// One hand-assembled guest that opens `/dev/binder`, issues one `BINDER_REGISTER` or `BINDER_LOOKUP` request,
    /// and exits with the ioctl result as its exit code. The 48-byte call record sits at virtual `0x3000` (pid at +0,
    /// payload pointer at +24 = virtual `0x3040`, payload length at +32), the service name at `0x3040`, and the
    /// device path at `0x3080`. `movn x0, #99` is `AT_FDCWD` (-100), the MOVZ/MOVK pair builds `0xC030_4201` or
    /// `0xC030_4202` from the two 16-bit halves, and SVC #0 traps. Both constants are checked against the adapter
    /// encodings in `tests/device_syscalls.rs`.
    fn binder_service_elf(pid: u32, name: &str, register: bool) -> Vec<u8> {
        assert!(name.len() <= crate::binder::MAX_BINDER_NAME_BYTES);
        let mut bytes = service_elf_skeleton();
        let low: u32 = if register { 0x4201 } else { 0x4202 };
        let program: [u32; 12] = [
            0x92800C60,                // movn x0, #99               ; AT_FDCWD (-100)
            0xD2861001,                // movz x1, #0x3080           ; "/dev/binder"
            0xD2800042,                // movz x2, #2                ; O_RDWR
            0xD2800708,                // movz x8, #56               ; openat
            0xD4000001,                // svc  #0
            0xD2B80601,                // movz x1, #0xC030, lsl #16  ; ioctl request high half
            0xF2800000 | 1 | low << 5, // movk x1, #0x4201|0x4202    ; low half, BINDER_REGISTER or LOOKUP
            0xD2860002,                // movz x2, #0x3000           ; BinderCall record
            0xD28003A8,                // movz x8, #29               ; ioctl
            0xD4000001,                // svc  #0
            0xD2800BA8,                // movz x8, #93               ; exit
            0xD4000001,                // svc  #0
        ];
        for (index, word) in program.iter().enumerate() {
            bytes[0x1000 + index * 4..0x1004 + index * 4].copy_from_slice(&word.to_le_bytes());
        }
        let call = 0x2000usize; // file offset of virtual 0x3000
        bytes[call..call + 4].copy_from_slice(&pid.to_le_bytes());
        bytes[call + 24..call + 32].copy_from_slice(&0x3040u64.to_le_bytes());
        bytes[call + 32..call + 40].copy_from_slice(&(name.len() as u64).to_le_bytes());
        let name_offset = 0x2040usize; // file offset of virtual 0x3040
        bytes[name_offset..name_offset + name.len()].copy_from_slice(name.as_bytes());
        let path_offset = 0x2080usize; // file offset of virtual 0x3080
        bytes[path_offset..path_offset + 12].copy_from_slice(b"/dev/binder\0");
        bytes
    }

    #[test]
    fn parse_keeps_service_order_options_and_action_commands() {
        let text = concat!(
            "# the chain\n\nservice servicemanager /system/bin/servicemanager\n\tclass core\n\tuser system\n",
            "service witness /system/bin/witness one two\n\tdisabled\n\toneshot\n",
            "on boot\n\tclass_start core\n\tstart witness\non boot\n\tstart servicemanager\n",
        );
        let supervisor = Supervisor::parse(text).expect("the subset parses");
        assert_eq!(2, supervisor.services().len());
        assert_eq!("servicemanager", supervisor.services()[0].name());
        assert_eq!("/system/bin/servicemanager", supervisor.services()[0].command());
        assert!(supervisor.services()[0].arguments().is_empty());
        assert_eq!("core", supervisor.services()[0].class_name());
        assert!(!supervisor.services()[0].disabled());
        assert!(!supervisor.services()[0].oneshot());
        assert_eq!("witness", supervisor.services()[1].name());
        assert_eq!(vec!["one".to_string(), "two".to_string()], supervisor.services()[1].arguments());
        assert_eq!(
            vec!["/system/bin/witness".to_string(), "one".to_string(), "two".to_string()],
            supervisor.services()[1].argv()
        );
        assert_eq!("default", supervisor.services()[1].class_name());
        assert!(supervisor.services()[1].disabled());
        assert!(supervisor.services()[1].oneshot());
        assert_eq!(1, supervisor.ignored_option_lines());
        assert_eq!(2, supervisor.actions().len());
        assert_eq!("boot", supervisor.actions()[0].trigger());
        assert_eq!(
            vec![Command::ClassStart("core".to_string()), Command::Start("witness".to_string())],
            supervisor.actions()[0].commands().to_vec()
        );
        assert_eq!(
            vec![Command::Start("servicemanager".to_string())],
            supervisor.actions()[1].commands().to_vec()
        );
        let empty = Supervisor::parse("on boot\n").expect("a bare trigger parses");
        assert!(empty.services().is_empty());
        assert_eq!(1, empty.actions().len());
        assert!(empty.actions()[0].commands().is_empty());
    }

    #[test]
    fn parse_refuses_everything_outside_the_subset() {
        assert!(Supervisor::parse("run boot\n").is_err());
        assert!(Supervisor::parse("service\n").is_err());
        assert!(Supervisor::parse("service onlyname\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\nservice a /bin/b\n").is_err());
        assert!(Supervisor::parse(&format!("service {} /bin/a\n", "n".repeat(MAX_SERVICE_NAME + 1))).is_err());
        let many = (0..=MAX_SERVICES)
            .map(|index| format!("service s{index} /bin/s{index}\n"))
            .collect::<String>();
        assert!(Supervisor::parse(&many).is_err());
        let options = "\tuser root\n".repeat(MAX_OPTION_LINES + 1);
        assert!(Supervisor::parse(&format!("service a /bin/a\n{options}")).is_err());
        assert!(Supervisor::parse("service a /bin/a\n\tclass\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\n\tclass core extra\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\n\tclass core\n\tclass core\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\n\tdisabled extra\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\n\toneshot extra\n").is_err());
        assert!(Supervisor::parse("\tstart a\n").is_err());
        assert!(Supervisor::parse("on boot extra\n").is_err());
        assert!(Supervisor::parse("on boot!\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\non boot\n\trestart a\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\non boot\n\tstart\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\non boot\n\tstart a b\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\non boot\n\tstart missing\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\non boot\n\tclass_start missing\n").is_err());
        let commands = "\tstart a\n".repeat(MAX_ACTION_COMMANDS + 1);
        assert!(Supervisor::parse(&format!("service a /bin/a\non boot\n{commands}")).is_err());
        let actions = "on boot\n".repeat(MAX_ACTIONS + 1);
        assert!(Supervisor::parse(&actions).is_err());
    }

    #[test]
    fn run_runs_boot_action_services_once_in_plan_order() {
        let text = concat!(
            "service late /bin/late\n\tclass core\n",
            "service skipped /bin/skipped\n\tclass core\n\tdisabled\n",
            "service explicit /bin/explicit\n\tclass core\n\tdisabled\n",
            "service plain /bin/plain\nservice extra /bin/extra\n",
            "on boot\n\tclass_start core\n\tstart explicit\n\tstart late\n\tclass_start default\n",
            "on boot\n\tstart extra\n",
        );
        let supervisor = Supervisor::parse(text).expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("late".to_string(), service_elf(b"OK!\n", 4));
        programs.insert("skipped".to_string(), service_elf(b"BAD\n", 9));
        programs.insert("explicit".to_string(), service_elf(b"OK!\n", 0));
        programs.insert("plain".to_string(), service_elf(b"OK!\n", 0));
        programs.insert("extra".to_string(), service_elf(b"OK!\n", 0));
        let report = supervisor.run(&programs, 10_000).expect("the chain runs");
        let names: Vec<&str> = report.started().iter().map(ServiceReport::name).collect();
        assert_eq!(vec!["late", "explicit", "plain", "extra"], names);
        assert_eq!(4, report.started()[0].exit());
        assert_eq!(0, report.started()[1].exit());
        assert_eq!(0, report.started()[2].exit());
        assert_eq!(0, report.started()[3].exit());
        assert_eq!(b"OK!\n", report.started()[0].stdout());
        assert!(report.started().iter().all(|service| service.steps() > 0));
        assert!(!report.all_succeeded(), "a non-zero exit is not a completed chain");
    }

    #[test]
    fn run_reports_all_succeeded_only_for_a_non_empty_zero_exit_chain() {
        let empty = Supervisor::parse("on boot\n").expect("the subset parses");
        let report = empty.run(&BTreeMap::new(), 10_000).expect("the empty action runs");
        assert!(report.started().is_empty());
        assert!(!report.all_succeeded(), "an empty chain is not a completed boot");
        let one = Supervisor::parse("service only /bin/only\non boot\n\tstart only\n").expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("only".to_string(), service_elf(b"OK!\n", 0));
        let report = one.run(&programs, 10_000).expect("the chain runs");
        assert!(report.all_succeeded());
    }

    #[test]
    fn run_fails_closed_without_a_boot_action_and_runs_other_triggers_on_request() {
        let supervisor = Supervisor::parse("service first /bin/first\non early\n\tstart first\n").expect("the subset parses");
        let error = supervisor.run(&BTreeMap::new(), 10_000).unwrap_err().to_string();
        assert!(error.contains("on boot"), "the missing boot action is named: {error}");
        let mut programs = BTreeMap::new();
        programs.insert("first".to_string(), service_elf(b"OK!\n", 0));
        let mut binder = BinderBroker::new();
        let report = supervisor
            .run_trigger("early", &programs, 10_000, &mut binder)
            .expect("the early action runs");
        assert_eq!(1, report.started().len());
        assert_eq!("first", report.started()[0].name());
        assert!(report.all_succeeded());
        let error = supervisor
            .run_trigger("late", &programs, 10_000, &mut binder)
            .unwrap_err()
            .to_string();
        assert!(error.contains("on late"), "the unknown trigger is named: {error}");
    }

    #[test]
    fn run_fails_closed_on_a_missing_program_before_starting_anything_later() {
        let supervisor = Supervisor::parse("service first /bin/first\nservice second /bin/second\non boot\n\tclass_start default\n")
            .expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("second".to_string(), service_elf(b"OK!\n", 0));
        let error = supervisor.run(&programs, 10_000).unwrap_err().to_string();
        assert!(error.contains("first"), "the missing program is named: {error}");
    }

    #[test]
    fn run_shares_the_binder_broker_across_services() {
        let supervisor = Supervisor::parse(
            "service servicemanager /system/bin/servicemanager\nservice native /system/bin/native\non boot\n\tclass_start default\n",
        )
        .expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("servicemanager".to_string(), binder_service_elf(10, "servicemanager", true));
        programs.insert("native".to_string(), binder_service_elf(20, "servicemanager", false));
        let mut binder = BinderBroker::new();
        let report = supervisor.run_with_binder(&programs, 10_000, &mut binder).expect("the chain runs");
        assert_eq!(1, report.started()[0].exit(), "registration returns handle 1");
        assert_eq!(
            1,
            report.started()[1].exit(),
            "lookup resolves the name the previous service registered"
        );
        assert_eq!(Some(1), binder.lookup(30, "servicemanager").unwrap());
    }

    #[test]
    fn lookup_without_registration_is_enoent_in_a_fresh_chain() {
        let supervisor = Supervisor::parse("service native /system/bin/native\non boot\n\tstart native\n").expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("native".to_string(), binder_service_elf(20, "servicemanager", false));
        let report = supervisor.run(&programs, 10_000).expect("the chain runs");
        assert_eq!(-2, report.started()[0].exit(), "an unregistered binder name is ENOENT");
    }
}
