// A freestanding static guest built by CI with clang --target=aarch64-linux-musl.
// E6 device acceptance proof: a small non-Android userspace program opens every virtual device through raw
// syscalls, checks the AArch64 screeninfo and evdev identity ABI, writes one RGB565 pixel to fb0 and reads it
// back, writes the virtual console, reads the empty property snapshot, and prints "devices ok" on stdout.

static long syscall3(long number, long first, long second, long third) {
    register long x0 __asm__("x0") = first;
    register long x1 __asm__("x1") = second;
    register long x2 __asm__("x2") = third;
    register long x8 __asm__("x8") = number;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    return x0;
}

static long syscall4(long number, long first, long second, long third, long fourth) {
    register long x0 __asm__("x0") = first;
    register long x1 __asm__("x1") = second;
    register long x2 __asm__("x2") = third;
    register long x3 __asm__("x3") = fourth;
    register long x8 __asm__("x8") = number;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory");
    return x0;
}

static __attribute__((noreturn)) void exit_with(long status) {
    (void)syscall3(93, status, 0, 0);
    __builtin_unreachable();
}

static unsigned int read_le32(const unsigned char *bytes) {
    return (unsigned int)bytes[0] | ((unsigned int)bytes[1] << 8) | ((unsigned int)bytes[2] << 16) |
           ((unsigned int)bytes[3] << 24);
}

static int bytes_equal(const unsigned char *actual, const char *expected, unsigned long count) {
    for (unsigned long index = 0; index < count; index++) {
        if (actual[index] != (unsigned char)expected[index]) {
            return 0;
        }
    }
    return 1;
}

static unsigned char var_info[160];
static unsigned char fix_info[80];
static unsigned char input_bytes[32];
static unsigned char input_name[32];
static unsigned char readback[2];
static unsigned char property_byte[1];

static const char framebuffer_path[] = "/dev/graphics/fb0";
static const char input_path[] = "/dev/input/event0";
static const char console_path[] = "/dev/console";
static const char properties_path[] = "/dev/__properties__";
static const char fix_id[] = "aemu-fb0";
static const char expected_name[] = "aemu-input0";
static const char console_message[] = "console ok\n";
static const char ok_message[] = "devices ok\n";
static const unsigned char red_pixel[2] = {0x00, 0xF8};

__attribute__((noreturn)) void _start(void) {
    // openat(AT_FDCWD, "/dev/graphics/fb0", O_RDWR) = 56.
    long framebuffer = syscall4(56, -100, (long)framebuffer_path, 2, 0);
    if (framebuffer < 3) {
        exit_with(1);
    }

    // FBIOGET_VSCREENINFO = 0x4600: 1x1 RGB565 with red 11/5, green 5/6, blue 0/5.
    if (syscall3(29, framebuffer, 0x4600, (long)var_info) != 0) {
        exit_with(2);
    }
    if (read_le32(var_info) != 1 || read_le32(var_info + 4) != 1 || read_le32(var_info + 24) != 16) {
        exit_with(2);
    }
    if (read_le32(var_info + 32) != 11 || read_le32(var_info + 36) != 5) {
        exit_with(2);
    }
    if (read_le32(var_info + 44) != 5 || read_le32(var_info + 48) != 6) {
        exit_with(2);
    }
    if (read_le32(var_info + 56) != 0 || read_le32(var_info + 60) != 5) {
        exit_with(2);
    }

    // FBIOGET_FSCREENINFO = 0x4602: id "aemu-fb0", 2-byte packed truecolor line.
    if (syscall3(29, framebuffer, 0x4602, (long)fix_info) != 0) {
        exit_with(3);
    }
    if (!bytes_equal(fix_info, fix_id, 9)) {
        exit_with(3);
    }
    if (read_le32(fix_info + 24) != 2 || read_le32(fix_info + 28) != 0 || read_le32(fix_info + 36) != 2 ||
        read_le32(fix_info + 48) != 2) {
        exit_with(3);
    }

    // Write one red RGB565 pixel through the fb0 lease, then read it back through a fresh lease.
    if (syscall3(64, framebuffer, (long)red_pixel, 2) != 2) {
        exit_with(4);
    }
    long reader = syscall4(56, -100, (long)framebuffer_path, 0, 0);
    if (reader < 3) {
        exit_with(5);
    }
    if (syscall3(63, reader, (long)readback, 2) != 2) {
        exit_with(5);
    }
    if (readback[0] != 0x00 || readback[1] != 0xF8) {
        exit_with(5);
    }
    (void)syscall3(57, framebuffer, 0, 0);
    (void)syscall3(57, reader, 0, 0);

    // /dev/input/event0: EVIOCGVERSION = 0x80044501, EVIOCGID = 0x80084502, EVIOCGNAME(32) = 0x80204506.
    long input = syscall4(56, -100, (long)input_path, 0, 0);
    if (input < 3) {
        exit_with(6);
    }
    if (syscall3(29, input, 0x80044501, (long)input_bytes) != 0) {
        exit_with(7);
    }
    if (read_le32(input_bytes) != 0x00010001) {
        exit_with(7);
    }
    if (syscall3(29, input, 0x80084502, (long)input_bytes) != 0) {
        exit_with(8);
    }
    if (input_bytes[0] != 0x06 || input_bytes[1] != 0x00 || input_bytes[2] != 0x01 || input_bytes[3] != 0x00 ||
        input_bytes[4] != 0x01 || input_bytes[5] != 0x00 || input_bytes[6] != 0x00 || input_bytes[7] != 0x01) {
        exit_with(8);
    }
    if (syscall3(29, input, 0x80204506, (long)input_name) != 12) {
        exit_with(9);
    }
    if (!bytes_equal(input_name, expected_name, 12)) {
        exit_with(9);
    }
    (void)syscall3(57, input, 0, 0);

    // /dev/console: a bounded UART write.
    long console = syscall4(56, -100, (long)console_path, 2, 0);
    if (console < 3) {
        exit_with(10);
    }
    if (syscall3(64, console, (long)console_message, (long)(sizeof(console_message) - 1)) !=
        (long)(sizeof(console_message) - 1)) {
        exit_with(10);
    }
    (void)syscall3(57, console, 0, 0);

    // /dev/__properties__: an empty host-seeded snapshot reads as end of file.
    long properties = syscall4(56, -100, (long)properties_path, 0, 0);
    if (properties < 3) {
        exit_with(11);
    }
    if (syscall3(63, properties, (long)property_byte, 1) != 0) {
        exit_with(11);
    }
    (void)syscall3(57, properties, 0, 0);

    if (syscall3(64, 1, (long)ok_message, (long)(sizeof(ok_message) - 1)) !=
        (long)(sizeof(ok_message) - 1)) {
        exit_with(12);
    }
    exit_with(0);
}
