//! Hand-assembled AArch64 guest programs for the E1/E2 tests (see docs/emu-roadmap.md).
//!
//! Every word below is a little-endian AArch64 instruction with its assembly and encoding derivation in the
//! comment. The expectations (buffer contents, stdout, exit code) are computed BY HAND from the ARM ARM, not from
//! any emulator — this file is the independent cross-check for the CPU core.
//!
//! Usage: include this file from an integration test (`#[path = "guest/programs.rs"] mod guest;`) and feed the
//! words to the machine's loader at the documented addresses.

/// E1: iterative Fibonacci.
///
/// Memory layout: code at 0x1000, output buffer at 0x2000 (ten u64 slots).
/// After running until the final SVC, the buffer must contain fib(0)..fib(9).
pub const FIBONACCI_CODE_ADDR: u64 = 0x1000;
pub const FIBONACCI_BUFFER_ADDR: u64 = 0x2000;
pub const FIBONACCI_EXPECTED: [u64; 10] = [0, 1, 1, 2, 3, 5, 8, 13, 21, 34];

/// Instruction words for the Fibonacci program (loop = the STR at index 4).
pub const FIBONACCI: [u32; 13] = [
    0xD2800000, // movz x0, #0          ; prev = 0                     (MOVZ base 0xD2800000 | imm16<<5 | Rd)
    0xD2800001, // movz x1, #1          ; curr = 1
    0xD2800142, // movz x2, #10         ; n = 10                       (10<<5 = 0x140)
    0xD2840004, // movz x4, #0x2000     ; buf                          (0x2000<<5 = 0x40000)
    0xF9000080, // str  x0, [x4]        ; *buf = prev                  (STR 64-bit unsigned offset: 0xF9000000 | Rn=4<<5 | Rt=0)
    0x8B010003, // add  x3, x0, x1      ; next = prev + curr           (ADD shifted register: 0x8B000000 | Rm=1<<16 | Rn=0<<5 | Rd=3)
    0xAA0103E0, // mov  x0, x1          ; prev = curr                  (ORR x0, xzr, x1: 0xAA000000 | Rm=1<<16 | Rn=31<<5)
    0xAA0303E1, // mov  x1, x3          ; curr = next                  (ORR x1, xzr, x3)
    0x91002084, // add  x4, x4, #8      ; buf += 8                     (ADD imm: 0x91000000 | 8<<10 | Rn=4<<5 | Rd=4)
    0xD1000442, // sub  x2, x2, #1      ; n -= 1                       (SUB imm: 0xD1000000 | 1<<10 | Rn=2<<5 | Rd=2)
    0xF100005F, // cmp  x2, #0          ;                              (SUBS xzr, x2, #0: 0xF1000000 | Rn=2<<5 | Rd=31)
    0x54FFFF21, // b.ne loop            ; -> instruction index 4       (imm19 = 4 - 11 = -7 => 0x7FFF9; cond NE = 1)
    0xD4000001, // svc  #0              ; end of program marker for the E1 harness
];

/// E1: BL/RET subroutine + link register.
///
/// Code at 0x1000, one u64 result slot at 0x2000 (x4 is loaded by the program itself).
/// main calls `add5and7`-style subroutine with BL; the subroutine returns x0 = x0 + x1 = 12 via RET to x30.
pub const SUBROUTINE_RESULT_ADDR: u64 = 0x2000;
pub const SUBROUTINE_EXPECTED: u64 = 12;

pub const SUBROUTINE: [u32; 8] = [
    0xD2840004, // movz x4, #0x2000    ; result slot
    0xD28000A0, // movz x0, #5         ;                             (5<<5 = 0xA0)
    0xD28000E1, // movz x1, #7         ;                             (7<<5 = 0xE0)
    0x94000003, // bl   sub            ; -> index 6, x30 = index 4    (BL: 0x94000000 | imm26 = 6 - 3 = 3)
    0xF9000080, // str  x0, [x4]       ; store the subroutine's return value
    0xD4000001, // svc  #0             ; end of program
    0x8B010000, // sub: add x0, x0, x1 ; x0 = 5 + 7 = 12             (ADD shifted register: Rm=1<<16, Rn=0, Rd=0)
    0xD65F03C0, // ret                 ; jump to x30                  (RET: 0xD65F0000 | Rn=30<<5)
];

/// E1: LDR literal (PC-relative 64-bit load).
///
/// The 64-bit constant 0x12345678DEADBEEF sits in the instruction stream at index 4 and must land in the result
/// slot as the little-endian u64 0x12345678DEADBEEF.
pub const LITERAL_RESULT_ADDR: u64 = 0x2000;
pub const LITERAL_EXPECTED: u64 = 0x12345678DEADBEEF;

pub const LITERAL: [u32; 6] = [
    0xD2840004,     // movz x4, #0x2000 ; result slot
    0x58000060,     // ldr  x0, magic   ; -> index 4                 (LDR literal: 0x58000000 | imm19 = 4 - 1 = 3 <<5 | Rt=0)
    0xF9000080,     // str  x0, [x4]
    0xD4000001,     // svc  #0
    0xDEADBEEF,     // magic: low word
    0x12345678,     // magic: high word
];

/// E2: openat(AT_FDCWD, path, O_RDONLY) -> read -> write(1) -> close -> exit(0).
///
/// The harness places the file path (NUL-terminated) at 0x3000 and creates that file with known contents.
/// Expected: stdout is exactly the file contents (up to 64 bytes) and exit code 0.
/// Syscalls: openat = 56, read = 63, write = 64, close = 57, exit = 93.
pub const READFILE_PATH_ADDR: u64 = 0x3000;
pub const READFILE_BUFFER_ADDR: u64 = 0x4000;
pub const READFILE_EXPECTED_EXIT: i32 = 0;

pub const READFILE: [u32; 23] = [
    0x92800C60, // movn x0, #99        ; AT_FDCWD = -100 (MOVN: 0x92800000 | 99<<5; ~99 = -100)
    0xD2860001, // movz x1, #0x3000    ; path pointer
    0xD2800002, // movz x2, #0         ; O_RDONLY
    0xD2800003, // movz x3, #0         ; mode (unused)
    0xD2800708, // movz x8, #56        ; openat                        (56<<5 = 0x700)
    0xD4000001, // svc  #0             ; x0 = fd
    0xAA0003E4, // mov  x4, x0         ; save fd                       (ORR x4, xzr, x0)
    0xAA0403E0, // mov  x0, x4         ; fd
    0xD2880001, // movz x1, #0x4000    ; read buffer                   (0x4000<<5 = 0x80000)
    0xD2800802, // movz x2, #64        ; count = 64                    (64<<5 = 0x800)
    0xD28007E8, // movz x8, #63        ; read                          (63<<5 = 0x7E0)
    0xD4000001, // svc  #0             ; x0 = bytes read
    0xAA0003E2, // mov  x2, x0         ; write length = bytes read     (ORR x2, xzr, x0)
    0xD2800020, // movz x0, #1         ; fd = 1 (stdout)
    0xD2880001, // movz x1, #0x4000    ; buffer
    0xD2800808, // movz x8, #64        ; write
    0xD4000001, // svc  #0
    0xAA0403E0, // mov  x0, x4         ; fd to close
    0xD2800728, // movz x8, #57        ; close                         (57<<5 = 0x720)
    0xD4000001, // svc  #0
    0xD2800000, // movz x0, #0         ; status = 0
    0xD2800BA8, // movz x8, #93        ; exit
    0xD4000001, // svc  #0
];

/// E2: write("hello\n") to fd 1, then exit(42).
///
/// Memory layout: code at 0x1000, string at 0x3000.
/// Expected: stdout exactly "hello\n" (6 bytes) and exit code 42.
pub const HELLO_CODE_ADDR: u64 = 0x1000;
pub const HELLO_STRING_ADDR: u64 = 0x3000;
pub const HELLO_STRING: [u8; 6] = *b"hello\n";
pub const HELLO_EXPECTED_EXIT: i32 = 42;

pub const HELLO: [u32; 8] = [
    0xD2800808, // movz x8, #64        ; __NR_write = 64
    0xD2800020, // movz x0, #1         ; fd = 1
    0xD2860001, // movz x1, #0x3000    ; buf = "hello\n"               (0x3000<<5 = 0x60000)
    0xD28000C2, // movz x2, #6         ; len = 6                       (6<<5 = 0xC0)
    0xD4000001, // svc  #0             ; write(1, 0x3000, 6)
    0xD2800BA8, // movz x8, #93        ; __NR_exit = 93                (93<<5 = 0xBA0)
    0xD2800540, // movz x0, #42        ; status = 42                   (42<<5 = 0x540)
    0xD4000001, // svc  #0             ; exit(42)
];
