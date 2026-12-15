// A freestanding static guest built by CI with clang --target=aarch64-linux-musl.
// It uses Linux syscalls directly, so no emulator-external runtime or libc is involved.

static long syscall3(long number, long first, long second, long third) {
    register long x0 __asm__("x0") = first;
    register long x1 __asm__("x1") = second;
    register long x2 __asm__("x2") = third;
    register long x8 __asm__("x8") = number;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    return x0;
}

__attribute__((noreturn)) void _start(void) {
    static const char message[] = "hello from clang\n";
    (void)syscall3(64, 1, (long)message, (long)(sizeof(message) - 1));
    (void)syscall3(93, 0, 0, 0);
    __builtin_unreachable();
}
