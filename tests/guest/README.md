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
