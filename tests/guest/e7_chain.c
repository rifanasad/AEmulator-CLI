// A freestanding static guest built by CI with clang --target=aarch64-linux-musl. One source file makes the six
// bounded E7 supervisor services selected by -DE7_ROLE=N:
//   1 servicemanager: registers "servicemanager" on /dev/binder as pid 10 (expects handle 1).
//   2 surfaceflinger: paints the boot frame {0x00,0x11,0x22,0x33} on /dev/graphics/fb0.
//   3 system_server: registers "package" on /dev/binder as pid 11 (expects handle 2), then sets
//     sys.boot_completed=1 through /dev/aemu/property_service.
//   4 package_client: looks up "package" on /dev/binder as pid 20 (expects handle 2), then transacts
//     "com.android.launcher" with code 1 (expects transaction id 1).
//   5 package_manager: drains the incoming transaction for pid 11, checks its fields and payload, replies
//     "com.android.launcher/.Launcher", then sets ctl.start=launcher through /dev/aemu/property_service so the
//     supervisor starts the launcher from that control message.
//   6 launcher: drains the reply for pid 20 to stdout, reads sys.boot_completed by name through
//     /dev/aemu/property_service (PROP_GET) and prints it, then paints the launcher frame {0xAB,0xCD,0xEF,0x01}
//     on /dev/graphics/fb0 and reads it back through a fresh lease.
// The ioctl numbers and record layouts are the bounded guest adapter encodings documented in src/emu/device.rs
// and src/emu/linux.rs, not the full AOSP binder or property protocol. Every role exits 0 on success and a
// distinct nonzero code when an expectation fails.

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

static void put_u32(unsigned char *bytes, unsigned long offset, unsigned int value) {
    bytes[offset] = (unsigned char)value;
    bytes[offset + 1] = (unsigned char)(value >> 8);
    bytes[offset + 2] = (unsigned char)(value >> 16);
    bytes[offset + 3] = (unsigned char)(value >> 24);
}

static void put_u64(unsigned char *bytes, unsigned long offset, unsigned long value) {
    for (unsigned long index = 0; index < 8; index++) {
        bytes[offset + index] = (unsigned char)(value >> (8 * index));
    }
}

static unsigned int get_u32(const unsigned char *bytes, unsigned long offset) {
    return (unsigned int)bytes[offset] | ((unsigned int)bytes[offset + 1] << 8) |
           ((unsigned int)bytes[offset + 2] << 16) | ((unsigned int)bytes[offset + 3] << 24);
}

static unsigned long get_u64(const unsigned char *bytes, unsigned long offset) {
    unsigned long value = 0;
    for (unsigned long index = 0; index < 8; index++) {
        value |= (unsigned long)bytes[offset + index] << (8 * index);
    }
    return value;
}

static unsigned long text_len(const char *text) {
    unsigned long length = 0;
    while (text[length] != '\0') {
        length++;
    }
    return length;
}

static int bytes_equal(const unsigned char *actual, const char *expected, unsigned long count) {
    for (unsigned long index = 0; index < count; index++) {
        if (actual[index] != (unsigned char)expected[index]) {
            return 0;
        }
    }
    return 1;
}

static long open_path(const char *path, long flags) {
    return syscall4(56, -100, (long)path, flags, 0);
}

static long binder_call(long fd, unsigned long request, unsigned char *record) {
    return syscall3(29, fd, (long)request, (long)record);
}

static void clear_bytes(unsigned char *bytes, unsigned long count) {
    for (unsigned long index = 0; index < count; index++) {
        bytes[index] = 0;
    }
}

#define BINDER_REGISTER 0xC0304201UL
#define BINDER_LOOKUP 0xC0304202UL
#define BINDER_TRANSACT 0xC0304203UL
#define BINDER_REPLY 0xC0304205UL
#define BINDER_DRAIN_INCOMING 0xC0104207UL
#define BINDER_DRAIN_REPLIES 0xC0104208UL
#define PROP_SET 0x40205001UL
#define PROP_GET 0xC0205002UL

static const char binder_path[] = "/dev/binder";
static const char property_service_path[] = "/dev/aemu/property_service";
static const char framebuffer_path[] = "/dev/graphics/fb0";
static const char servicemanager_name[] = "servicemanager";
static const char package_name[] = "package";
static const char query[] = "com.android.launcher";
static const char answer[] = "com.android.launcher/.Launcher";
static const char boot_property[] = "sys.boot_completed";
static const char boot_value[] = "1";
static const char start_property[] = "ctl.start";
static const char launcher_name[] = "launcher";
static const char boot_prefix[] = "sys.boot_completed=";
static const char newline[] = "\n";
static const unsigned char boot_frame[4] = {0x00, 0x11, 0x22, 0x33};
static const unsigned char launcher_frame[4] = {0xAB, 0xCD, 0xEF, 0x01};

static unsigned char call[48];
static unsigned char drain[16];
static unsigned char out[96];
static unsigned char prop_call[32];
static unsigned char prop_buf[64];
static unsigned char readback[4];

#if E7_ROLE == 1
static long role_servicemanager(void) {
    long fd = open_path(binder_path, 2);
    if (fd < 0) {
        return 1;
    }
    clear_bytes(call, sizeof(call));
    put_u32(call, 0, 10);
    put_u64(call, 24, (unsigned long)servicemanager_name);
    put_u64(call, 32, text_len(servicemanager_name));
    if (binder_call(fd, BINDER_REGISTER, call) != 1) {
        return 2;
    }
    (void)syscall3(57, fd, 0, 0);
    return 0;
}
#endif

#if E7_ROLE == 2
static long role_surfaceflinger(void) {
    long fd = open_path(framebuffer_path, 2);
    if (fd < 0) {
        return 1;
    }
    if (syscall3(64, fd, (long)boot_frame, 4) != 4) {
        return 2;
    }
    (void)syscall3(57, fd, 0, 0);
    return 0;
}
#endif

#if E7_ROLE == 3
static long role_system_server(void) {
    long binder = open_path(binder_path, 2);
    if (binder < 0) {
        return 1;
    }
    clear_bytes(call, sizeof(call));
    put_u32(call, 0, 11);
    put_u64(call, 24, (unsigned long)package_name);
    put_u64(call, 32, text_len(package_name));
    if (binder_call(binder, BINDER_REGISTER, call) != 2) {
        return 2;
    }
    long properties = open_path(property_service_path, 2);
    if (properties < 0) {
        return 3;
    }
    clear_bytes(prop_call, sizeof(prop_call));
    put_u64(prop_call, 0, (unsigned long)boot_property);
    put_u64(prop_call, 8, text_len(boot_property));
    put_u64(prop_call, 16, (unsigned long)boot_value);
    put_u64(prop_call, 24, text_len(boot_value));
    if (syscall3(29, properties, (long)PROP_SET, (long)prop_call) != 0) {
        return 4;
    }
    (void)syscall3(57, properties, 0, 0);
    (void)syscall3(57, binder, 0, 0);
    return 0;
}
#endif

#if E7_ROLE == 4
static long role_package_client(void) {
    long fd = open_path(binder_path, 2);
    if (fd < 0) {
        return 1;
    }
    clear_bytes(call, sizeof(call));
    put_u32(call, 0, 20);
    put_u64(call, 24, (unsigned long)package_name);
    put_u64(call, 32, text_len(package_name));
    if (binder_call(fd, BINDER_LOOKUP, call) != 2) {
        return 2;
    }
    put_u32(call, 4, 2);
    put_u32(call, 8, 1);
    put_u64(call, 24, (unsigned long)query);
    put_u64(call, 32, text_len(query));
    if (binder_call(fd, BINDER_TRANSACT, call) != 1) {
        return 3;
    }
    (void)syscall3(57, fd, 0, 0);
    return 0;
}
#endif

#if E7_ROLE == 5
static long role_package_manager(void) {
    long fd = open_path(binder_path, 2);
    if (fd < 0) {
        return 1;
    }
    clear_bytes(drain, sizeof(drain));
    clear_bytes(out, sizeof(out));
    put_u32(drain, 0, 11);
    put_u32(drain, 4, 1);
    put_u64(drain, 8, (unsigned long)out);
    if (binder_call(fd, BINDER_DRAIN_INCOMING, drain) != 1) {
        return 2;
    }
    unsigned long transaction = get_u64(out, 0);
    if (transaction != 1) {
        return 3;
    }
    if (get_u32(out, 8) != 20 || get_u32(out, 12) != 11 || get_u32(out, 16) != 2 || get_u32(out, 20) != 1) {
        return 4;
    }
    if (get_u32(out, 24) != text_len(query) || !bytes_equal(out + 28, query, text_len(query))) {
        return 5;
    }
    clear_bytes(call, sizeof(call));
    put_u32(call, 0, 11);
    put_u64(call, 16, transaction);
    put_u64(call, 24, (unsigned long)answer);
    put_u64(call, 32, text_len(answer));
    if (binder_call(fd, BINDER_REPLY, call) != 0) {
        return 6;
    }
    long properties = open_path(property_service_path, 2);
    if (properties < 0) {
        return 7;
    }
    clear_bytes(prop_call, sizeof(prop_call));
    put_u64(prop_call, 0, (unsigned long)start_property);
    put_u64(prop_call, 8, text_len(start_property));
    put_u64(prop_call, 16, (unsigned long)launcher_name);
    put_u64(prop_call, 24, text_len(launcher_name));
    if (syscall3(29, properties, (long)PROP_SET, (long)prop_call) != 0) {
        return 8;
    }
    (void)syscall3(57, properties, 0, 0);
    (void)syscall3(57, fd, 0, 0);
    return 0;
}
#endif

#if E7_ROLE == 6
static long role_launcher(void) {
    long fd = open_path(binder_path, 2);
    if (fd < 0) {
        return 1;
    }
    clear_bytes(drain, sizeof(drain));
    clear_bytes(out, sizeof(out));
    put_u32(drain, 0, 20);
    put_u32(drain, 4, 1);
    put_u64(drain, 8, (unsigned long)out);
    if (binder_call(fd, BINDER_DRAIN_REPLIES, drain) != 1) {
        return 2;
    }
    if (get_u64(out, 0) != 1) {
        return 3;
    }
    if (get_u32(out, 8) != 11 || get_u32(out, 12) != 20 || get_u32(out, 16) != 1) {
        return 4;
    }
    if (get_u32(out, 20) != text_len(answer) || !bytes_equal(out + 24, answer, text_len(answer))) {
        return 5;
    }
    if (syscall3(64, 1, (long)(out + 24), (long)text_len(answer)) != (long)text_len(answer)) {
        return 6;
    }
    long properties = open_path(property_service_path, 0);
    if (properties < 0) {
        return 7;
    }
    clear_bytes(prop_call, sizeof(prop_call));
    put_u64(prop_call, 0, (unsigned long)boot_property);
    put_u64(prop_call, 8, text_len(boot_property));
    put_u64(prop_call, 16, (unsigned long)prop_buf);
    put_u64(prop_call, 24, sizeof(prop_buf));
    long property_bytes = syscall3(29, properties, (long)PROP_GET, (long)prop_call);
    if (property_bytes != (long)text_len(boot_value)) {
        return 8;
    }
    if (!bytes_equal(prop_buf, boot_value, (unsigned long)property_bytes) || prop_buf[property_bytes] != '\0') {
        return 9;
    }
    if (syscall3(64, 1, (long)boot_prefix, (long)text_len(boot_prefix)) != (long)text_len(boot_prefix)) {
        return 10;
    }
    if (syscall3(64, 1, (long)prop_buf, property_bytes) != property_bytes) {
        return 11;
    }
    if (syscall3(64, 1, (long)newline, 1) != 1) {
        return 12;
    }
    long framebuffer = open_path(framebuffer_path, 2);
    if (framebuffer < 0) {
        return 13;
    }
    if (syscall3(64, framebuffer, (long)launcher_frame, 4) != 4) {
        return 14;
    }
    (void)syscall3(57, framebuffer, 0, 0);
    long reader = open_path(framebuffer_path, 0);
    if (reader < 0) {
        return 15;
    }
    if (syscall3(63, reader, (long)readback, 4) != 4) {
        return 16;
    }
    if (!bytes_equal(readback, (const char *)launcher_frame, 4)) {
        return 17;
    }
    (void)syscall3(57, reader, 0, 0);
    (void)syscall3(57, properties, 0, 0);
    (void)syscall3(57, fd, 0, 0);
    return 0;
}
#endif

__attribute__((noreturn)) void _start(void) {
    long status;
#if E7_ROLE == 1
    status = role_servicemanager();
#elif E7_ROLE == 2
    status = role_surfaceflinger();
#elif E7_ROLE == 3
    status = role_system_server();
#elif E7_ROLE == 4
    status = role_package_client();
#elif E7_ROLE == 5
    status = role_package_manager();
#elif E7_ROLE == 6
    status = role_launcher();
#else
#error "E7_ROLE must be 1..6"
#endif
    exit_with(status);
}
