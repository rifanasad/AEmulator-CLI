// Built statically by CI against AArch64 musl. This is the E3 libc milestone: a real C runtime, not hand-written
// syscall stubs. No emulator-external execution is involved.

#include <stdio.h>

int main(void) {
    puts("hello from musl");
    return 0;
}
