# Engine direction — design review (oracle, 2026-12-15)

Static design review for "run real Android like AEmulator-Plus", with the user constraint "semuanya harus di
bangun dari 0" (no prebuilt AEmulator-Plus binaries).

## Facts established from the AEmulator-Plus source

- Plus does **not** exec Android `/init` directly: `GuestVm` replaces init and runs services per a boot plan.
- Plus's binder is a **userspace** broker (`binderd64`), not the host kernel binder.
- Plus's display is a **raw virtual framebuffer**, not `adb screencap`; its ADB is host-served.
- Its runner virtualises paths/ids/ashmem/exec/mount via seccomp and a QEMU binder frontend — large components,
  not thin glue.

## Verdict

1. Fastest proof of real Android: **system emulation** (qemu-system built from pinned upstream source, one fixed
   Android-x86/AOSP image, TCG). The guest kernel supplies init, binder, drivers, adbd and networking.
2. Plus-style **user-mode** backend remains the right end-game for phone firmware on Termux, but only after a
   binder spike proves register/lookup/transaction/death-notification between two guest processes using our own
   broker. `qemu-user upstream + /init` is explicitly rejected as a first milestone.
3. Frame path: virtual fb0 / QEMU VNC first; `adb screencap` is a diagnostic fallback only (slow, late availability).
4. A **from-scratch ARM/AArch64 CPU translator is not a realistic prerequisite** for booting Android: ARM+Thumb+
   AArch64, VFP/NEON, atomics, signals/TLS, JIT/self-modifying code, syscall ABI and the performance ART needs are
   a multi-year project. Interpretation recommended: our own runner/supervisor/IPC/binder/devices written from
   zero; QEMU compiled from source in CI. Third-party open source built from source is a normal dependency, not a
   violation of "from zero".
5. Engine protocol needs a v2 before a real engine: separate lifecycle / frame-source / input-sink; versioned
   frame header (stride, format, generation, sequence); shared double buffering; explicit keycodes and UTF-8
   escaping; readiness/heartbeat/backpressure/log path/graceful stop; structured argv; and **never fall back to
   the diagnostic pattern guest when the real engine fails**.
6. Lifecycle fixes required regardless: keep engine stdout/stderr as logs, supervise the whole process tree,
   graceful stop before SIGKILL for persistent /data.

## Milestones proposed

- M0 build+lifecycle (pinned QEMU source build in CI, logs, doctor, process-tree ownership)
- M1 real Android via system emulation (guest shell, `sys.boot_completed=1`, package manager answers, real
  screenshot) — QEMU VNC exposed first, CLI frame integration after
- M2 CLI integration + on-device validation (Termux)
- M3 user-mode spike (dynamic Android binary + linker, execve tree, path/props/ashmem; binder go/no-go gate)
- M4 Android framework via user-mode (init.rc subset, servicemanager, native services, SurfaceFlinger fb0,
  zygote/system_server, launcher)
- M5 generalisation (firmware import, ABIs, ADB compatibility, host GPU, performance)

Validation split: per-PR build/unit/lifecycle tests; nightly CI boots Android system-mode with TCG; devices prove
Termux packaging, SELinux, JIT mapping, performance and real firmware.

## DECISION (user, 2026-12-15)

User memilih **100% dari nol termasuk emulator CPU — tanpa QEMU dalam bentuk apa pun** (bukan dari source, bukan
binary jadi). Rekomendasi oracle bahwa translator ARM from-scratch adalah proyek bertahun-tahun sudah disampaikan
dan diterima sebagai konsekuensi. Artinya:

- Tidak ada QEMU/Unicorn/RSEmu/prebuilt engine di mana pun dalam desain, build, maupun test.
- Emulator CPU (AArch64 lebih dulu), memory, bus, ELF loader, syscall Linux, device virtual, firmware, snapshot:
  semua ditulis dari nol dalam Rust di repo ini.
- Target "Android sungguhan" adalah horizon jangka panjang dengan tangga milestone bertahap (lihat
  docs/emu-roadmap.md); keberhasilan awal diukur dari menjalankan binary guest kecil dengan benar, bukan boot
  Android.
- Kerja berlangsung di branch `feat/rust-android-port`; `main` (CLI v0.1.0) tetap dijaga hijau.

## DECISION REVISION (user, 2026-12-15, later clarification)

Arah terakhir diperjelas: inti emulator tetap ditulis dari nol dalam Rust, tetapi komponen dan pengetahuan dari
AEmulator-Plus boleh diambil dan di-porting dengan atribusi GPL. Yang boleh diambil antara lain rancangan supervisor
pengganti init, broker binder userspace, protokol framebuffer/input, dan semantik device/syscall. Tidak ada binary
engine jadi yang dibundel atau dimuat. Branch `feat/plus-engine` tidak dipakai; pekerjaan berlanjut pada
`feat/rust-android-port`.

## DECISION REVISION (user, 2026-12-16, firmware and catalog requirements)

Import firmware harus setara dengan workflow pengguna AEmulator: arsip **ZIP**, **TAR**, metadata/checksum **MD5**,
dan **IMG mentah** untuk ROM stock maupun custom. Pencarian dan pendownloadan katalog ROM online juga termasuk scope,
sampai hasil download tervalidasi dan dapat langsung diimpor. Implementasi mengikuti format dan kontrak nyata yang
ditemukan di AEmulator-Plus/CLI lama; tidak membuat format katalog baru bila yang lama tersedia.

Batas rekayasa: parser arsip harus menolak path traversal, absolute paths, link keluar-root, special files, dan ukuran
yang melewati batas eksplisit. IMG jangan diasumsikan sebagai satu filesystem sebelum dipetakan. Download wajib memakai
cache dan checksum sebelum import. Test parser, pencarian, dan download memakai fixture serta HTTP host palsu/offline;
CI tidak boleh tergantung pada server ROM publik yang berubah atau tidak tersedia. Fitur jaringan berada di shell/host
edge, bukan di CPU core, dan tidak menambah dependensi berat tanpa justifikasi di commit.
