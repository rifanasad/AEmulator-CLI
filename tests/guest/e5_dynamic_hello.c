// Built dynamically by CI against AArch64 musl. E5 milestone: our emulator runs the real musl dynamic linker,
// which maps this program and libc.so and performs every relocation itself before entering main.

#include <stdio.h>

int main(void) {
    puts("hello from dynamic musl");
    return 0;
}
