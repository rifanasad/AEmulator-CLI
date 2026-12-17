//! Bounded console control for pausing, resuming, and stopping a guest machine.
//!
//! The state machine is host-independent. The shell supplies the machine, host, and LinuxState, and calls `step` to
//! execute one instruction. No external process can mutate guest memory while a step is paused.

use crate::emu::linux::{self, Host, LinuxState};
use crate::emu::machine::Machine;
use crate::error::{bail, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleState {
    Running,
    Paused,
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleEvent {
    Stepped,
    Exited(i32),
}

/// One machine plus its syscall state under explicit console control. A session owns the machine and host, so a
/// paused session cannot execute until the shell calls `resume`.
#[derive(Debug)]
pub struct ConsoleSession<H: Host> {
    machine: Machine,
    host: H,
    state: LinuxState,
    console: ConsoleState,
    slice_remaining: u64,
}

impl<H: Host> ConsoleSession<H> {
    pub fn new(machine: Machine, host: H, mut state: LinuxState) -> Self {
        state.ensure_threads(&machine);
        Self {
            machine,
            host,
            state,
            console: ConsoleState::Running,
            slice_remaining: linux::TIME_SLICE,
        }
    }

    pub const fn state(&self) -> ConsoleState {
        self.console
    }

    pub fn pause(&mut self) -> Result<()> {
        if self.console != ConsoleState::Running {
            return bail("console can only pause while running");
        }
        self.console = ConsoleState::Paused;
        Ok(())
    }

    pub fn resume(&mut self) -> Result<()> {
        if self.console != ConsoleState::Paused {
            return bail("console can only resume from a paused state");
        }
        self.console = ConsoleState::Running;
        Ok(())
    }

    pub fn stop(&mut self) -> Result<()> {
        if self.console == ConsoleState::Stopped {
            return bail("console is already stopped");
        }
        self.console = ConsoleState::Stopped;
        Ok(())
    }

    /// Executes one instruction and services its SVC if needed. Returns `Exited` only after the guest's exit syscall
    /// has been processed and the session is stopped. A paused session moves no PC and never services syscalls.
    pub fn step(&mut self) -> Result<ConsoleEvent> {
        match self.console {
            ConsoleState::Stopped => return bail("console is stopped"),
            ConsoleState::Paused => return bail("console is paused"),
            ConsoleState::Running => {}
        }
        let was_svc = self.machine.step()?;
        if was_svc {
            self.slice_remaining = linux::TIME_SLICE;
            if let Some(code) = linux::handle_syscall(&mut self.machine, &mut self.host, &mut self.state)? {
                self.console = ConsoleState::Stopped;
                return Ok(ConsoleEvent::Exited(code));
            }
            return Ok(ConsoleEvent::Stepped);
        }
        self.slice_remaining = self.slice_remaining.saturating_sub(1);
        if self.slice_remaining == 0 {
            self.state.rotate(&mut self.machine);
            self.slice_remaining = linux::TIME_SLICE;
        }
        Ok(ConsoleEvent::Stepped)
    }

    pub const fn machine(&self) -> &Machine {
        &self.machine
    }

    pub fn machine_mut(&mut self) -> &mut Machine {
        &mut self.machine
    }

    pub const fn host(&self) -> &H {
        &self.host
    }

    pub fn host_mut(&mut self) -> &mut H {
        &mut self.host
    }

    pub const fn linux_state(&self) -> &LinuxState {
        &self.state
    }

    pub fn linux_state_mut(&mut self) -> &mut LinuxState {
        &mut self.state
    }
}

#[cfg(test)]
mod tests {
    use super::{ConsoleEvent, ConsoleSession, ConsoleState};
    use crate::emu::linux::{LinuxState, MemoryHost, NR_WRITE};
    use crate::emu::machine::Machine;
    use crate::emu::memory::{Memory, EXEC, READ, WRITE};

    fn hello_machine() -> Machine {
        let mut memory = Memory::new();
        memory.map(0x1000, 0x1000, READ | EXEC).unwrap();
        memory.map(0x3000, 0x1000, READ | WRITE).unwrap();
        memory.map(0x8000, 0x1000, READ | WRITE).unwrap();
        // movz x8, #64; movz x0, #1; movz x1, #0x3000; movz x2, #6; svc #0; movz x8, #93; movz x0, #42; svc #0
        let code = [
            0xD2800808u32,
            0xD2800020,
            0xD2860001,
            0xD28000C2,
            0xD4000001,
            0xD2800BA8,
            0xD2800540,
            0xD4000001,
        ];
        let bytes: Vec<u8> = code.into_iter().flat_map(|word| word.to_le_bytes()).collect();
        memory.initialize(0x1000, &bytes).unwrap();
        memory.initialize(0x3000, b"hello\n").unwrap();
        Machine::new(memory, 0x1000, 0x8000)
    }

    #[test]
    fn console_pause_resume_stop_controls_guest_progress() {
        let mut session = ConsoleSession::new(hello_machine(), MemoryHost::new(), LinuxState::new(0x5000));
        assert_eq!(ConsoleState::Running, session.state());
        session.pause().unwrap();
        assert_eq!(ConsoleState::Paused, session.state());
        let pc_before = session.machine().regs.pc;
        assert!(session.step().is_err());
        assert_eq!(pc_before, session.machine().regs.pc);
        assert!(session.host().stdout().is_empty());

        session.resume().unwrap();
        assert_eq!(ConsoleState::Running, session.state());
        assert_eq!(ConsoleEvent::Stepped, session.step().unwrap());
        assert_eq!(ConsoleEvent::Stepped, session.step().unwrap());
        assert_eq!(ConsoleEvent::Stepped, session.step().unwrap());
        assert_eq!(ConsoleEvent::Stepped, session.step().unwrap());
        assert_eq!(ConsoleEvent::Stepped, session.step().unwrap());
        assert_eq!(ConsoleEvent::Stepped, session.step().unwrap());
        assert_eq!(ConsoleEvent::Stepped, session.step().unwrap());
        assert_eq!(ConsoleEvent::Exited(42), session.step().unwrap());
        assert_eq!(ConsoleState::Stopped, session.state());
        assert_eq!(b"hello\n", session.host().stdout().as_slice());
        assert!(session.step().is_err());
        assert!(session.stop().is_err());
    }

    #[test]
    fn console_step_executes_one_instruction_and_does_not_require_a_syscall() {
        let mut session = ConsoleSession::new(hello_machine(), MemoryHost::new(), LinuxState::new(0x5000));
        let event = session.step().unwrap();
        assert_eq!(ConsoleEvent::Stepped, event);
        assert_eq!(0x1004, session.machine().regs.pc);
        assert_eq!(NR_WRITE, session.machine().regs.x(8));
        assert!(session.host().stdout().is_empty());
    }

    #[test]
    fn console_pause_precedes_pending_svc_and_stop_blocks_resume() {
        let mut session = ConsoleSession::new(hello_machine(), MemoryHost::new(), LinuxState::new(0x5000));
        for _ in 0..4 {
            session.step().unwrap();
        }
        assert_eq!(0x1010, session.machine().regs.pc, "the next instruction is the write SVC");
        assert!(session.host().stdout().is_empty());

        session.pause().unwrap();
        assert!(session.step().is_err());
        assert_eq!(0x1010, session.machine().regs.pc);
        assert!(session.host().stdout().is_empty());
        session.resume().unwrap();
        assert_eq!(ConsoleEvent::Stepped, session.step().unwrap());
        assert_eq!(0x1014, session.machine().regs.pc);
        assert_eq!(b"hello\n", session.host().stdout().as_slice());

        let mut stopped = ConsoleSession::new(hello_machine(), MemoryHost::new(), LinuxState::new(0x5000));
        for _ in 0..4 {
            stopped.step().unwrap();
        }
        stopped.stop().unwrap();
        assert_eq!(ConsoleState::Stopped, stopped.state());
        assert!(stopped.resume().is_err());
        assert!(stopped.pause().is_err());
        assert!(stopped.step().is_err());
        assert_eq!(0x1010, stopped.machine().regs.pc);
        assert!(stopped.host().stdout().is_empty());

        let mut invalid = ConsoleSession::new(hello_machine(), MemoryHost::new(), LinuxState::new(0x5000));
        assert!(invalid.resume().is_err());
        assert_eq!(ConsoleState::Running, invalid.state());
        invalid.pause().unwrap();
        assert!(invalid.pause().is_err());
        assert_eq!(ConsoleState::Paused, invalid.state());
        invalid.stop().unwrap();
        assert_eq!(ConsoleState::Stopped, invalid.state());
        assert!(invalid.stop().is_err());
        assert!(invalid.resume().is_err());
        assert!(invalid.pause().is_err());
        assert!(invalid.host().stdout().is_empty());
    }

    #[test]
    fn console_step_rotates_threads_at_the_same_slice_boundary() {
        let mut memory = Memory::new();
        memory.map(0x1000, 0x1000, READ | EXEC).unwrap();
        memory.map(0x2000, 0x1000, READ | WRITE).unwrap();
        memory.map(0x8000, 0x1000, READ | WRITE).unwrap();
        // x0 = CLONE_VM; x1 = child stack; x2 = x3 = x4 = 0; svc clone;
        // child writes 1 at 0x2000 then exits; parent busy-loops 600 iterations before doing the same.
        let code = [
            0xD2802000u32,
            0xD2890001,
            0xD2800002,
            0xD2800003,
            0xD2800004,
            0xD2801B88,
            0xD4000001,
            0xB40000A0,
            0xD2804B02,
            0xD1000442,
            0xF100005F,
            0x54FFFFC1,
            0xD2840004,
            0xD2800020,
            0xF9000080,
            0xD2800BA8,
            0xD2800000,
            0xD4000001,
        ];
        let bytes: Vec<u8> = code.into_iter().flat_map(|word| word.to_le_bytes()).collect();
        memory.initialize(0x1000, &bytes).unwrap();
        let mut session = ConsoleSession::new(Machine::new(memory, 0x1000, 0x8000), MemoryHost::new(), LinuxState::new(0x5000));
        for _ in 0..526 {
            session.step().unwrap();
        }
        assert_eq!(
            1,
            session.machine().mem.read_u64(0x2000).unwrap(),
            "the child ran before the parent's 600-iteration loop ended"
        );
        assert_eq!(ConsoleState::Running, session.state());
        assert_eq!(
            0x1024,
            session.machine().regs.pc,
            "the parent resumes at its saved SUBS instruction"
        );
        assert_eq!(430, session.machine().regs.x(2), "the parent keeps the 430-loop counter");
    }
}
