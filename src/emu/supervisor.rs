//! The bounded E7 supervisor that replaces the guest init with an ordered service list.
//!
//! This is the first rung of the supervisor ladder: it parses the `service` subset of `init.rc`, starts every
//! service in file order as its own guest program, and reports each one's exit and stdout. It never claims a boot;
//! a missing program, an unsupported directive, or a failing service fails closed instead of continuing.

use crate::emu::linux::{self, LinuxState, MemoryHost};
use crate::emu::machine::Machine;
use crate::error::{bail, Result};
use std::collections::BTreeMap;

/// Bounded supervisor limits that stand in for the kernel's service table.
pub const MAX_SERVICES: usize = 16;
pub const MAX_SERVICE_NAME: usize = 64;
pub const MAX_SERVICE_ARGUMENTS: usize = 8;
pub const MAX_SERVICE_TOKEN: usize = 256;
pub const MAX_OPTION_LINES: usize = 64;

/// One `service` line of the init.rc subset: `service <name> <command> [argument...]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSpec {
    name: String,
    command: String,
    arguments: Vec<String>,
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
}

/// The parsed supervisor: the services in file order and the option lines it accepted but does not act on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Supervisor {
    services: Vec<ServiceSpec>,
    option_lines: usize,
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
    /// Parses the init.rc subset. Only `service` directives, comments, blank lines, and indented option lines are
    /// accepted; anything else is an unsupported directive, and a duplicate name or an over-long table fails closed.
    pub fn parse(text: &str) -> Result<Self> {
        let mut services = Vec::new();
        let mut option_lines = 0usize;
        for line in text.lines() {
            let trimmed = line.trim_end();
            let trimmed = trimmed.trim_start();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if line.starts_with([' ', '\t']) {
                option_lines += 1;
                if option_lines > MAX_OPTION_LINES {
                    return bail(format!("init.rc has more than {MAX_OPTION_LINES} option lines"));
                }
                continue;
            }
            let mut tokens = trimmed.split_whitespace();
            let directive = tokens.next().unwrap_or_default();
            if directive != "service" {
                return bail(format!("init.rc directive `{directive}` is outside the supported subset"));
            }
            if services.len() >= MAX_SERVICES {
                return bail(format!("init.rc has more than {MAX_SERVICES} services"));
            }
            let name = tokens
                .next()
                .ok_or_else(|| crate::error::Error::new("a service line needs a name"))?;
            if name.len() > MAX_SERVICE_NAME {
                return bail(format!("service name `{name}` exceeds {MAX_SERVICE_NAME} bytes"));
            }
            if services.iter().any(|service: &ServiceSpec| service.name == name) {
                return bail(format!("init.rc repeats the service name `{name}`"));
            }
            let command = tokens
                .next()
                .ok_or_else(|| crate::error::Error::new("a service line needs a command"))?;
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
            });
        }
        Ok(Self { services, option_lines })
    }

    pub fn services(&self) -> &[ServiceSpec] {
        &self.services
    }

    pub const fn option_lines(&self) -> usize {
        self.option_lines
    }

    /// Starts every service in file order, each as its own guest program with its own host, and reports the result.
    /// A missing program or a failing run stops the chain at that service instead of claiming a boot.
    pub fn run(&self, programs: &BTreeMap<String, Vec<u8>>, max_steps: u64) -> Result<Report> {
        let mut started = Vec::new();
        for service in &self.services {
            let bytes = programs
                .get(service.name())
                .ok_or_else(|| crate::error::Error::new(format!("service `{}` has no program to start", service.name())))?;
            let (mut machine, initial_brk) = Machine::from_elf_with_args(bytes, &service.argv())?;
            let mut host = MemoryHost::new();
            let mut state = LinuxState::new(initial_brk);
            let exit = linux::run(&mut machine, &mut host, &mut state, max_steps)
                .map_err(|error| crate::error::Error::new(format!("service `{}` failed: {error}", service.name())))?;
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

    /// One hand-assembled guest program: it writes `text` to fd 1 and exits with `code`. The words are derived
    /// from the ARM ARM exactly as the E1/E2 fixtures are: MOVZ x0/x1/x2/x8, SVC #0, then MOVZ x0/x8 and SVC #0.
    fn service_elf(text: &[u8], code: u32) -> Vec<u8> {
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
        let program: [u32; 8] = [
            0xD2800021,             // movz x0, #1                 ; fd 1
            0xD2E00001,             // movz x1, #0x3000            ; buffer
            0xD2800082,             // movz x2, #4                 ; four bytes
            0xD2800808,             // movz x8, #64                ; write
            0xD4000001,             // svc  #0
            0xD2800000 | code << 5, // movz x0, #code
            0xD2800BA0,             // movz x8, #93                ; exit
            0xD4000001,             // svc  #0
        ];
        for (index, word) in program.iter().enumerate() {
            bytes[0x1000 + index * 4..0x1004 + index * 4].copy_from_slice(&word.to_le_bytes());
        }
        bytes[0x2000..0x2000 + text.len()].copy_from_slice(text);
        bytes
    }

    #[test]
    fn parse_keeps_the_service_order_and_ignores_option_lines() {
        let text =
            "# the chain\n\nservice servicemanager /system/bin/servicemanager\n\tclass core\nservice witness /system/bin/witness one two\n";
        let supervisor = Supervisor::parse(text).expect("the subset parses");
        assert_eq!(2, supervisor.services().len());
        assert_eq!("servicemanager", supervisor.services()[0].name());
        assert_eq!("/system/bin/servicemanager", supervisor.services()[0].command());
        assert!(supervisor.services()[0].arguments().is_empty());
        assert_eq!("witness", supervisor.services()[1].name());
        assert_eq!(vec!["one".to_string(), "two".to_string()], supervisor.services()[1].arguments());
        assert_eq!(
            vec!["/system/bin/witness".to_string(), "one".to_string(), "two".to_string()],
            supervisor.services()[1].argv()
        );
        assert_eq!(1, supervisor.option_lines());
    }

    #[test]
    fn parse_refuses_everything_outside_the_subset() {
        assert!(Supervisor::parse("on boot\n").is_err());
        assert!(Supervisor::parse("service\n").is_err());
        assert!(Supervisor::parse("service onlyname\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\nservice a /bin/b\n").is_err());
        assert!(Supervisor::parse(&format!("service {} /bin/a\n", "n".repeat(MAX_SERVICE_NAME + 1))).is_err());
        let many = (0..=MAX_SERVICES)
            .map(|index| format!("service s{index} /bin/s{index}\n"))
            .collect::<String>();
        assert!(Supervisor::parse(&many).is_err());
        let options = "\ta\n".repeat(MAX_OPTION_LINES + 1);
        assert!(Supervisor::parse(&format!("service a /bin/a\n{options}")).is_err());
    }

    #[test]
    fn run_starts_each_service_in_order_and_reports_its_exit() {
        let supervisor = Supervisor::parse("service first /bin/first\nservice second /bin/second\n").expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("first".to_string(), service_elf(b"OK!\n", 3));
        programs.insert("second".to_string(), service_elf(b"OK!\n", 0));
        let report = supervisor.run(&programs, 10_000).expect("the chain runs");
        assert_eq!(2, report.started().len());
        assert_eq!("first", report.started()[0].name());
        assert_eq!(3, report.started()[0].exit());
        assert_eq!(b"OK!\n", report.started()[0].stdout());
        assert_eq!("second", report.started()[1].name());
        assert_eq!(0, report.started()[1].exit());
        assert!(!report.all_succeeded(), "a non-zero exit is not a completed chain");
    }

    #[test]
    fn run_fails_closed_on_a_missing_program_before_starting_anything_later() {
        let supervisor = Supervisor::parse("service first /bin/first\nservice second /bin/second\n").expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("second".to_string(), service_elf(b"OK!\n", 0));
        let error = supervisor.run(&programs, 10_000).unwrap_err().to_string();
        assert!(error.contains("first"), "the missing program is named: {error}");
    }
}
