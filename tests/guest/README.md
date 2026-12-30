# Guest test programs (hand-assembled)

`programs.rs` berisi program AArch64 yang di-assemble tangan untuk milestone E1/E2 di `docs/emu-roadmap.md`:

- **FIBONACCI** (E1): loop fibonacci iteratif; kode di `0x1000`, buffer output di `0x2000`. Setelah SVC terakhir,
  buffer harus berisi `0,1,1,2,3,5,8,13,21,34` (sepuluh u64 little-endian). Loop = instruksi indeks 4 (STR);
  `b.ne` di indeks 11 melompat kembali ke indeks 4 (imm19 = -7).
- **HELLO** (E2): `write(1, 0x3000, 6)` lalu `exit(42)`; stdout harus persis `hello\n` dan exit code 42.

Setiap word punya komentar assembly + derivasi encoding, dan ekspektasi dihitung manual dari ARM ARM — bukan dari
emulator lain (QEMU dilarang bahkan sebagai oracle test). Jika CPU core dan file ini tidak setuju, periksa dua-duanya;
kesalahan bisa ada di encoding di sini, dan koreksinya harus disertai perhitungan yang membuktikan.

Cara pakai dari integration test:

```rust
#[path = "guest/programs.rs"]
mod guest;
// muat guest::FIBONACCI sebagai u32 little-endian di FIBONACCI_CODE_ADDR,
// jalankan sampai SVC / batas langkah, lalu bandingkan buffer dengan FIBONACCI_EXPECTED.
```

## CI-built C guests

File C di direktori ini dikompilasi dan dijalankan oleh `.github/workflows/ci.yml` dengan
`clang --target=aarch64-linux-musl`, bukan dirakit tangan:

- `e3_hello.c`, `e3_musl_hello.c`: guest hello freestanding dan musl statis (E3).
- `e4_threads.c`: pthread mutex/join statis musl (E4).
- `e5_dynamic_hello.c`: guest PIE yang di-link dinamis oleh ld-musl guest (E5).
- `e6_devices.c`: guest freestanding yang menguji ABI device (fb0, evdev, console, properti).
- `e7_chain.c`: satu sumber, enam role via `-DE7_ROLE=1..6` (servicemanager, surfaceflinger, system_server,
  package_client, package_manager, launcher) yang dijalankan `aemu supervisor` dengan init.rc dan root dir;
  CI menaruh keenam layanan di `/system/etc/init/e7.rc` bawah root dan init.rc hanya berisi import path itu.
  Role package_manager membalas query lalu men-set `ctl.start=launcher` lewat node property-service; supervisor
  yang memulai launcher dari control message itu, bukan dari aksi `on property:` di init.rc. Role launcher membaca
  `sys.boot_completed` berdasarkan nama lewat `PROP_GET` pada node property-service lalu mencetak nilainya, lalu
  melukis frame launcher dan membacanya kembali; CI juga memeriksa ringkasan stderr
  `aemu: framebuffer 2x1 rgb565 fnv1a64=fbd613ec258af0cd` sebagai bukti frame akhir adalah frame launcher.

Recipe build (freestanding) mengikuti `e6_devices.c`/`e7_chain.c`: `-O1 -ffreestanding -fno-builtin
-fno-stack-protector -nostdlib -static -Wl,-e,_start -Wl,--build-id=none`; guest musl/pthread/dynamic memakai
flag yang terlihat di step CI masing-masing. Guest E7 memakai adapter ioctl binder/properti bounded, bukan
protokol AOSP.
