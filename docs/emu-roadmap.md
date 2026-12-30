# Roadmap emulator dari nol (tanpa QEMU)

Keputusan user: mesin 100% dari nol, termasuk CPU. Klarifikasi 2026-12-15: komponen dan pengetahuan dari
AEmulator-Plus boleh di-porting dengan atribusi GPL, tetapi tidak ada binary engine jadi yang dibundel atau dimuat
(lihat `docs/engine-direction.md`). Dokumen ini adalah tangga milestone; setiap anak tangga punya bukti penerimaan
yang bisa dicek. Semua build/test di GitHub Actions. Jangan melompat anak tangga: decoder yang belum teruji tidak
akan menjadi kernel yang benar.

## Prinsip

1. **Core murni, shell tipis.** CPU/memory/bus/ELF/syscall adalah fungsi dan struktur data murni dengan unit test;
   efek (file, soket, proses) hanya di tepi. Ini aturan AGENTS.md yang sama, diterapkan pada mesin.
2. **Test dulu pada instruksi.** Setiap instruksi/ekstensi baru datang dengan test encoding dan test perilaku
   (register, flag NZCV, memori, exception). Vektor dihitung manual/dari ARM ARM, bukan dari emulator lain.
3. **Bounded dan fail-closed.** Loop eksekusi punya batas instruksi/tick; akses memori di luar mapping adalah
   fault yang dilaporkan, bukan panic; decoder menolak encoding yang belum dikenal dengan pesan jelas.
4. **Biner guest uji tanpa toolchain khusus.** Program uji AArch64 kecil ditulis sebagai byte yang di-assemble
   tangan (atau hex dengan komentar assembly) di dalam test, sehingga CI tidak butuh cross-assembler. Bila nanti
   perlu program lebih besar, CI membangunnya dengan `clang --target=aarch64-linux-musl` (tersedia di runner).
5. **Jangan klaim tanpa bukti.** "Menjalankan X" berarti test CI yang menjalankan X lolos; boot Android baru
   diklaim ketika kriteria E7 benar-benar terpenuhi.

## Bukti CI

- **E0, E1, E2 — TERVERIFIKASI** pada run GitHub Actions **49479868717** (commit `5e23abe`): formatting, clippy
  dengan warnings sebagai error, semua unit/guest test, dan release build sukses. E1 dibuktikan oleh program
  Fibonacci, BL/RET dan LDR literal; E2 oleh `hello\n`/exit 42 serta baca-tulis file melalui guest syscall.
  Selama verifikasi ditemukan dan diperbaiki mask decode move-wide serta satu encoding fixture MOVZ yang keliru;
  koreksi fixture disertai derivasi bit, sesuai aturan audit dua arah.
- **E3 — TERVERIFIKASI** pada run GitHub Actions **49553327189** (commit `e1ab004`; bukti awal di run
  `49552634047` commit `c673f70`): formatting ketat, clippy tanpa warning, seluruh unit/instruction/guest test
  (25 + 9 + 7), release build, guest clang freestanding (`hello from clang`) dan guest musl statis
  (`hello from musl`, exit 0 dalam 952 instruksi) hijau. Cakupan E3: keluarga instruksi compiler di
  `src/emu/cpu/aarch64/extra.rs` (ADR/ADRP, CBZ/CBNZ/TBZ/TBNZ, CCMP, bitfield, multiply/divide, logical immediate,
  shifted/extended register, load/store pair, unscaled/register-offset, pre/post-index, subset NEON, TPIDR_EL0,
  PAC/BTI NOP), syscall `readv`/`writev`, serta decode field `opc` load/store untuk LDRSB/LDRSH/LDRSW dan PRFM.
  Selama verifikasi diperbaiki: aritmetika SP yang menimpa register umum, urutan signedness `opc` load/store, dan
  encoding fixture MOVZ yang keliru (audit dua arah).
- **E4 — TERVERIFIKASI** pada run GitHub Actions **49588221664** (commit `27ccb13`; bukti fungsional pertama di run
  **49581312998** commit `876b8fd`): `cargo fmt --all -- --check` ketat (langkah auto-rustfmt sementara sudah
  dihapus), clippy `-D warnings`, 30 unit + 9 E3 + 12 E4 + 7 guest test, release build, dan guest E3 tetap hijau.
  Guest pthread statis musl `tests/guest/e4_threads.c` mencetak persis `threads ok 100 3` dan exit 0 setelah 10.342
  instruksi: dua worker masing-masing menaikkan counter 50 kali di bawah mutex, lalu join mengembalikan 1 dan 2.
  Cakupan E4: scheduler kooperatif round-robin (time slice 512), TLS TPIDR_EL0 per thread, `clone`, `futex`,
  `gettid`, `set_tid_address`, `set_robust_list`, `rseq` (`-ENOSYS`), `sched_yield`, signal/limit/random/clock/
  sleep syscalls, LDXR/LDAXR/STXR/STLXR/LDAR/STLR + barrier/CLREX, serta instruksi libc tambahan (ADC/SBC, shift
  variabel, CLZ, EXTR/ROR, scalar FP/FMOV/MOVI/ORR vektor, dan SMADDL/SMSUBL/SMULH/UMADDL/UMSUBL/UMULH). Decode
  `op31` yang sebelumnya salah membaca UMULH sebagai MADD diperbaiki dengan test encoding dan perilaku turunan
  tangan; kesalahan itulah yang membuat output `printf` guest rusak sebelum perbaikan.
- **E5 — TERVERIFIKASI** pada run GitHub Actions **49627246353** (commit `426523a`): strict fmt, clippy `-D warnings`,
  32 unit + 10 E3 + 12 E4 + 7 guest test, release build, dan guest E3/E4 tetap hijau. CI membuktikan binary
  `guest-e5-dynamic` adalah ET_DYN/PIE dengan `PT_INTERP` dan `DT_NEEDED libc.so`. Emulator menjalankan
  `/lib/ld-musl-aarch64.so.1 --library-path /usr/lib/aarch64-linux-musl ./guest-e5-dynamic`; dynamic linker guest
  yang memetakan program/libc dan melakukan seluruh relocasi, bukan loader host. Output persis
  `hello from dynamic musl`, exit 0 setelah 29.416 instruksi. Cakupan: load bias ET_DYN, argv dan auxv lengkap untuk
  ldso, file-backed `mmap`/`pread64`, serta `MAP_FIXED` yang mengganti isi dan izin mapping.
  Bug decoder yang ditemukan lewat trace
  relocasi juga diperbaiki: `ANDS/BICS` immediate sebelumnya hanya mengubah flag dan tidak menulis `Rd` (`w27` tipe
  `GLOB_DAT` tetap nol); test regresi membuktikan penulisan tujuan dan perilaku `TST` (`Rd = XZR`). Subset NEON/FP
  yang dipakai binary nyata tetap dilindungi test DUP, load/store vektor, MOVI/ORR, FMOV dan scalar FP.
- **E6 (bounded) — devices, firmware import & ROM catalog: TERVERIFIKASI** pada run GitHub Actions
  **49699750193** (commit `00f7af8`): strict fmt, clippy `-D warnings`, 84 test, dan guest E3/E4/E5 tetap hijau.
  Terbukti: JSON/`rom.list` Plus dengan warning record rusak, pencarian lokal AND, ZIP/TAR/Odin fixture,
  MD5 sidecar dan trailer, batas traversal/special file/ukuran, redirect HTTPS→HTTP ditolak, `Content-Length`,
  SHA-256 streaming, `.part` tidak dijadikan berkas final, serta `aemu rom import` dan `rom download --import`.
  Validator struktural Android sparse hijau terpisah pada run **49705124984** (commit `238006d`): magic/version,
  block size, chunk RAW/FILL/DONT_CARE/CRC32, jumlah blok per chunk, total blok, dan data harus berada di file.
  Expander terbatas ke raw image juga hijau pada run **49709396484** (commit `9c76bcb`): RAW disalin, FILL dan
  DONT_CARE dimaterialisasi, CRC32 dilewati, hasil akhir byte tepat, dan output stale dihapus saat gagal.
  Total test terakhir: 91 setelah opsi `--expand` pada raw IMG dan TAR ikut hijau pada run **49713239328**
  (commit `669a1dd`). Ekspansi hanya terjadi bila eksplisit diminta; default tetap menyimpan sparse image asli.
  Primitif device inti hijau pada run **49718076881** (commit `c3eea0a`): framebuffer RGB565/RGBX, serial UART
  bounding, dan property store bergaya Android; total test 95. Device-file syscall pertama hijau pada run
  **49729473726** (commit `9da1088`): path exact `/dev/console` dan `/dev/graphics/fb0`, satu alokator fd Host,
  `open/write/read/writev/readv/fstat/close`, short-count fb, `pread64` device `ESPIPE`, `mmap` device `ENOSYS`,
  near-path fallback ke Host, dan 10 bukti syscall hand-derived; total test 105 dan guest E3/E4/E5 tetap hijau.
  Semantik deskriptor device hijau pada run **49805463691** (commit `fbbd981`, gate attempt 2 GO): `FdAllocator`
  terpisah dengan lowest-free fd + reuse setelah close, pool fd dipakai bersama file/device, access `O_RDONLY`/
  `O_WRONLY`/`O_RDWR` ditolak dengan `EBADF`, `lseek` bertanda untuk framebuffer dengan `SEEK_END/-1` dan invalid
  whence mempertahankan offset, console `lseek` `ESPIPE`, post-close `EBADF`; total test 121 dan guest E3/E4/E5 tetap
  hijau.
  Semantik host `lseek` hijau pada run **49815009134** (commit `5e6414e`): file host reguler (in-memory dan file
  nyata StdHost) melayani `SEEK_SET`/`SEEK_CUR`/`SEEK_END` lewat trait Host, seek melewati EOF lalu baca nol byte,
  target negatif dan whence invalid `EINVAL` tanpa menggeser posisi, stream stdio `ESPIPE`, fd tak dikenal `EBADF`,
  dan proof clamp positif `SEEK_END` framebuffer dipulihkan; total test 123 dan guest E3/E4/E5 tetap hijau.
  Known issue clamp positif `SEEK_END` dari gate sebelumnya sudah dipulihkan dan ditutup pada pass ini.
  Ekstraksi rootfs ext4 hijau pada run **49885679740** (commit `8406db1`): reader from-scratch untuk direktori
  linear/htree, extent depth-2/uninit/overlap/siklus, pointer legacy, fast/slow symlink, system-as-root,
  64-bit GDT, collision arsip, budget byte/entry global, dan warning cap; total test 152 dan guest E3/E4/E5 tetap
  hijau. Ekstraksi hanya menyimpan symlink sebagai metadata `image.json`, bukan membuat host symlink.
  Metadata symlink archive dan analisis statement `symlink(...)` pada updater-script hijau pada run **49892541929**
  (commit `7bb765c`): entry symlink ZIP/TAR, parser bounded 4 MiB per script dan 16 MiB total, containment target,
  precedence arsip di atas ext4, urutan deterministik, cleanup staging, dan total test 164. Tidak ada host symlink
  yang dibuat pada pass ini.
  Validasi target symlink bersama hijau pada run **49895500723** (commit `927eb33`): ext4 dan archive/importer kini
  memakai satu validator target bounded dan resolver containment guest-root; unit test dan regresi ext4 mencakup
  backslash, kontrol karakter, target escape, dan target relatif valid; total test 167. Ini masih metadata-only dan
  belum menjadi klaim bootable.
  Penerapan mode updater-script hijau pada run **49920515631** (commit `621689f`): parser bounded untuk
  `set_perm`, `set_perm_recursive`, `set_metadata`, dan `set_metadata_recursive`, termasuk argumen path ganda, token
  oktal tanpa kutip, mode maksimum `07777`, batas 100.000 rule, dan pengabaian keyword di dalam string. Mode hanya
  diterapkan ke daftar file reguler staging setelah ekstraksi/collision selesai dan sebelum `image.json`/rename:
  semua read bit aktif, execute untuk semua iff ada execute bit, write bit host dipertahankan, sedangkan
  suid/sgid/sticky tidak dimaterialisasi. Prefix partisi seperti `product` dipetakan ke layout staging; target
  hilang diabaikan; symlink tidak diikuti; kegagalan mode menghapus staging. `image.json` tetap schema 1 tanpa
  field mode, dan tidak ada host symlink. Total test 179.
  Property store kini guest-visible pada run **49924555862** (commit `0f80bc6`): path exact `/dev/__properties__`
  membuka snapshot read-only karakter device; snapshot deterministik `name=value\n`, karakter kontrol pada value
  ditolak, write/lseek/pread gagal dengan `EBADF`/`ESPIPE`, dan read tidak menyentuh host. Total test 181. Ini
  permukaan kompatibilitas bounded, bukan property area Android penuh.
  Input event node dasar hijau pada run **49926173876** (commit `c1d30b5`): path exact `/dev/input/event0` membuka
  antrian evdev host-seeded read-only. Event 24-byte AArch64 (`timeval` + type/code/value) hanya dikirim sebagai
  record utuh, batas antrian 4.096, timestamp bounded, write ditolak, dan `lseek`/`pread` tetap `ESPIPE`; total
  test 183. Ini belum mencakup evdev `ioctl` capability query atau bus input penuh.
  Mmap framebuffer pertama hijau pada run **49930444958** (commit `a9de5ca`): `MAP_PRIVATE` read-only dari
  `/dev/graphics/fb0` menyalin byte framebuffer bounded ke halaman guest; mapping bersama atau writable ditolak
  dengan `ENOSYS`/`EACCES`, device lain `ENXIO`, offset nonzero dan panjang melebihi framebuffer `EINVAL`. Total
  test 184. Ini snapshot, bukan framebuffer shared-live; `ioctl` framebuffer masih belum ada.
  Framebuffer ioctl info hijau pada run **49935109328** (commit `1a99cdf`): `FBIOGET_VSCREENINFO` dan
  `FBIOGET_FSCREENINFO` mengembalikan layout AArch64 LP64 eksak (`fb_var_screeninfo` 160 byte,
  `fb_fix_screeninfo` 80 byte), termasuk RGB565 bitfield, line length, packed-pixel type, truecolor visual, dan
  `aemu-fb0`; request asing/device lain `ENOTTY`, buffer invalid `EFAULT`; total test 186. Hanya dua query
  information ini yang diklaim; ioctl mutasi, panning, colormap, dan evdev capability ioctl belum ada.
  Analyzer profil firmware hijau pada run **49944358571** (commit `eb4942b`): `image.json` memuat field additive
  `profile` berisi `api`, `release`, `abi`, `arch`, dan `has_build_prop`; parser properti bounded 256 KiB per file
  dan 1.024 properti, arch dari probe ELF 64-bit lebih dulu dengan fallback ABI, symlink tidak diikuti, warning
  capped, dan staging tetap read-only. Total test 196. Ini profil deskriptif; `bootable` tetap `false` dan analyzer
  init/boot-plan belum ada.
  Snapshot inti in-memory hijau pada run **49963769007** (commit `90c1129`): `CoreSnapshot` menyimpan
  `Machine` + `LinuxState` dari satu pause point dengan batas 8 slot, 8.192 halaman (32 MiB) dan 64 MiB
  gabungan guest-visible bytes; round-trip register, mapping, UART, framebuffer, properties, input queue,
  overwrite di slot penuh, boundary 64-byte name dan failure restore tanpa mengubah live state. Total test 202.
  Host-backed descriptors sengaja tidak ikut. Ini pause/restore in-process; snapshot persisten dan CLI masih
  belum ada.
  Console pause/resume/stop hijau pada run **49990543859** (commit `1e6df65`): `ConsoleSession` mengeksekusi
  satu instruksi per langkah dengan PC efek yang tepat, pause sebelum pending SVC tanpa output, stop dari Running
  atau Paused, transisi invalid fail-closed, dan rotasi thread pada slice 512 yang sama dengan `linux::run`; total
  test 206. Ini primitive in-process; integrasi perintah `aemu console` interaktif masih belum ada.
  Perintah console `aemu console <elf>` hijau pada run **50072553179** (commit `706ae5b`): script stdin
  whitespace-separated `pause`/`resume`/`step`/`stop` menjalankan satu instruksi per `step` lewat `ConsoleSession`,
  melaporkan output guest dan exit code, dan command asing gagal tanpa memajukan PC; total test 208. Ini script
  command bounded, bukan monitor interaktif penuh.
  Evdev capability ioctl hijau pada run **50083274794** (commit `a2acb17`): `/dev/input/event0` menjawab
  `EVIOCGVERSION` dan `EVIOCGID` dengan status 0, serta `EVIOCGNAME`, `EVIOCGPROP`, dan `EVIOCGBIT` variable-length
  dengan jumlah byte disalin. Encoding request, `input_id` 8 byte, nama `aemu-input0`, bitmap tipe event `0x0B`,
  key 96 byte, abs 8 byte, properti `INPUT_PROP_DIRECT`, zero-length tanpa menyentuh memori, pointer invalid
  `EFAULT`, request asing/tipe tidak didukung `EINVAL`, device lain `ENOTTY`, dan antrian event tidak berubah;
  total test 213. Ini query capability bounded, bukan seluruh permukaan evdev.
  Guest userspace kecil membuktikan jalur device end-to-end pada run **50094113244** (commit `7fa05a2`):
  `tests/guest/e6_devices.c` dibangun freestanding dengan clang dan dijalankan `aemu exec`; ia membuka
  `/dev/graphics/fb0`, `/dev/input/event0`, `/dev/console`, dan `/dev/__properties__` lewat syscall mentah,
  membaca `fb_var_screeninfo`/`fb_fix_screeninfo` dan identitas evdev, menulis satu piksel RGB565 merah ke fb0 dan
  membaca byte yang sama kembali lewat lease kedua, menulis UART virtual, membaca snapshot properti kosong, lalu
  mencetak `devices ok` dan exit 0 setelah 392 instruksi; total test tetap 213, binary 3.002.504 byte, dan guest
  E3/E4/E5 tetap hijau. Ini bukti "init userspace kecil (bukan Android) memakai devices lewat syscall" dan
  "framebuffer menampilkan pola yang ditulis guest" sesuai bukti E6; bukti host-side bytes tetap berada di
  `tests/device_syscalls.rs`.
  Ioctl mutating framebuffer hijau pada run **50103281598** (commit `315ae43`): `FBIOPUT_VSCREENINFO` hanya menerima
  geometri eksak yang dilaporkan permukaan virtual (byte-for-byte termasuk `activate`) dan menyalin var identik
  kembali seperti kernel; var lain `EINVAL`. `FBIOPAN_DISPLAY` selalu `EINVAL` karena permukaan virtual tidak punya
  op pan (kernel `fb_pan_display` menolak driver tanpa pan op). Pointer invalid `EFAULT` sebelum validasi, device
  lain `ENOTTY`, fd asing `EBADF`, request ber-encode size/direction gagal closed, dan tidak ada request yang
  mengubah framebuffer; total test 216, binary 3.003.016 byte. Ini permukaan mutating bounded, bukan double-buffer.
  Boot plan deskriptif hijau pada run **50116272789** (commit `5bcd1f4`): `image.json` mendapat field top-level
  additive `boot_plan` yang memuat rantai layanan supervisor E7 (servicemanager, surfaceflinger, zygote,
  system_server) dengan path staged yang dibutuhkan tiap langkah, flag `present`, daftar `missing` berurutan, dan
  flag `complete`. Plan dimulai dari servicemanager karena supervisor E7 menggantikan init guest, dihitung hanya dari
  daftar file staged yang bounded, tidak pernah mengikuti symlink, dan tidak pernah mem-flip `bootable` yang tetap
  `false`; total test 219, binary 3.006.152 byte. Ini metadata deskriptif, bukan analisis bootability.
  Ashmem compatibility surface hijau pada run **50139272569** (commit `9133ad8`): `/dev/ashmem` melayani
  `ASHMEM_SET_NAME`/`GET_NAME`, `SET_SIZE`/`GET_SIZE`, dan `SET_PROT_MASK`/`GET_PROT_MASK` dengan encoding
  AArch64 LP64 eksak (`__ASHMEMIOC=0x77`, `ASHMEM_NAME_LEN=256`), nama default `dev/ashmem`, truncation 255 byte +
  NUL bila tidak ada terminator, `EFAULT` untuk pointer invalid, batas ukuran 16 MiB, dan `ENOTTY` untuk
  `PIN`/`UNPIN`/`GET_PIN_STATUS` serta request tak dikenal; read/write, `lseek`, dan mmap tetap fail-closed; total
  test 222, binary 3.007.496 byte. Ini metadata/ABI bounded, bukan shared-live ashmem, backing pages, atau semantik
  purge/pin penuh.
  Snapshot persisten dan CLI hijau pada run **50165254169** (commit `391ffc8`): format file `AUEMSNP1` versi 1
  menyimpan register, halaman memori guest yang mapped, stream console, layout dan piksel framebuffer, snapshot
  properti, event input, metadata ashmem, serta tabel thread kooperatif, dengan batas 8192 halaman, 1024 thread,
  64 MiB core byte + 1 MiB overhead file. Decoder fail-closed menolak magic/version salah, input terpotong, trailing
  byte, ukuran berlebih, page unaligned, dan tabel thread tidak koheren; CLI `aemu snapshot save|load|info`
  melakukan pre-check ukuran file sebelum membaca; total test 228, binary 3.033.992 byte. Ini persistence bounded
  untuk core state, bukan snapshot host fd dan bukan shared-live.
  Boot-readiness deskriptif hijau pada run **50170541931** (commit `d4624a6`): `image.json` mendapat field top-level
  additive `boot_readiness` berisi komponen runtime dasar (init, linker, libc, zygote, framework) dengan alternatif
  path staged yang diterima, flag `present`, path `found` pertama, daftar `missing` berurutan, dan flag kelengkapan
  `ready`; dihitung hanya dari daftar file staged yang bounded, tidak mengikuti symlink, dan tidak pernah mem-flip
  `bootable` yang tetap `false`; total test 230, binary 3.038.280 byte. Ini readiness deskriptif, bukan keputusan
  bahwa Android boot.
  Shared-live framebuffer mapping hijau pada run **50187107468** (commit `9616d76`): `MAP_SHARED` pada
  `/dev/graphics/fb0` menjadi jendela live yang diinisialisasi dari byte device; store guest mencapai framebuffer
  sebelum read/ioctl/exit framebuffer berikutnya, dan write device/host disalin balik ke jendela shared, sehingga
  kedua arahan sinkron. Surface dibatasi satu live share, menolak offset nonzero/panjang berlebih/proteksi tanpa
  read, melepas share pada `munmap` eksak, dan menyimpan share di snapshot; format snapshot menjadi `AUEMSNP`
  versi 2 (versi 1 ditolak fail-closed). `MAP_PRIVATE` tetap snapshot read-only; total test 233, binary 3.042.184
  byte. Ini shared-live framebuffer bounded, bukan ashmem shared-live.
  Shared-live ashmem mapping hijau pada run **50201231319** (commit `5179407`): `ASHMEM_SET_SIZE` mengalokasikan
  region zeroed; `MAP_SHARED` pada `/dev/ashmem` mewajibkan region berukuran, panjang mapping di dalam region, dan
  subset proteksi dari mask. Store guest lewat mapping mencapai region ashmem sebelum read atau exit, dan region itu
  kemudian memasok read/lseek serta snapshot. Perubahan size ditolak saat mapping live, satu share diizinkan,
  `munmap` eksak melakukan sync lalu melepas, dan `MAP_PRIVATE` tetap deferred; snapshot menjadi `AUEMSNP` versi 3,
  menyimpan share ashmem dan byte region; total test 236, binary 3.047.304 byte. Ini shared-live ashmem bounded,
  bukan backing shmem/pin/purge penuh.
  Ashmem region independen hijau pada run **50225029266** (commit `36b88b9`): setiap open `/dev/ashmem` membuat
  region independen bounded dengan nama, ukuran, mask proteksi, dan data zeroed sendiri, sementara window
  `MAP_SHARED` untuk region berbeda tetap live paralel. Store guest lewat mapping mencapai region yang sesuai,
  sehingga read/lseek independen menghasilkan isi berbeda. Perubahan size ditolak hanya untuk region yang sedang
  mapped, `munmap` eksak melakukan sync lalu melepas, dan snapshot menjadi `AUEMSNP` versi 4, menyimpan semua
  region dan share live-nya; total test 238, binary 3.058.024 byte. Dengan device bus, shared-live framebuffer dan
  ashmem, serta persistence snapshot bounded sudah terverifikasi, **E6 selesai (bounded, bukan klaim VM bootable)**.
  E7 dimulai dengan broker binder userspace bounded pada run **50247041980** (commit `0b2feff`): `BinderBroker`
  meregistrasi layanan bernama, me-resolve nama, menautkan client untuk death notification, mengantre dan membalas
  transaksi dengan payload dan outstanding state bounded, serta saat close menghapus layanan owner dan mengirim satu
  notifikasi per client tertaut. Ia mengembalikan hanya notifikasi yang dibuat oleh close tersebut dan membatalkan
  lalu lintas pending yang melibatkan proses tertutup; total test 241, binary 3.058.024 byte. Ini gate broker-only,
  bukan klaim Android userspace berjalan.
  Adapter binder guest di atas broker hijau pada run **50300090620** (commit `0d66339`): `/dev/binder` menjadi device
  syscall-level dengan ioctl ABI bounded. Setiap byte struct call 48-byte (pid@0, handle@4, code@8, reserved@12,
  id@16, payload_ptr@24, payload_len@32, tail u64@40) dan struct drain 16-byte (pid@0, max@4, out@8) dibaca sebelum
  dipakai, sehingga struct terpotong menghasilkan `EFAULT` dan errno payload asli dipropagasi alih-alih
  disamakan. Operasi register/lookup/link/transact/reply/close memakai broker bounded; drain `incoming`, `replies`,
  dan `deaths` mengantre satu record per panggilan dengan skema peek-then-commit, sehingga copy guest yang gagal
  tidak pernah mengonsumsi record. Snapshot file menjadi `AUEMSNP` versi 5, menyeimbangkan state broker lengkap
  (tabel layanan, peta nama, tautan death, kedua antrean transaksi, antrean reply, dan notice) dengan `state_bytes()`
  yang harus sama persis dengan byte yang ditulis; versi lain (0–4, 6, `u32::MAX`) ditolak fail-closed. Diuji: dua
  proses guest (owner layanan pid 10, client 20/30) untuk register/lookup/transaksi/reply dan tautan death,
  nama 0–65 byte dan pid nol, payload pointer unmapped serta batas 64 KiB, dan batas halaman memori untuk call
  maupun drain; `lseek` `-ESPIPE`, `fstat` character device, read `-EIO`, write `-ENOSPC`, mmap `-ENXIO`, ioctl tak
  dikenal `-ENOTTY` tetap fail-closed. Total test 252, binary 3.107.080 byte. Ini adapter bounded di atas broker
  userspace, bukan kompatibilitas bionic penuh dan bukan Android userspace berjalan.
  Langkah bionic pertama hijau pada run **50317417232** (commit `afaff22`): `prctl` (167) menjawani
  `PR_SET_NAME`/`PR_GET_NAME` pada comm 16-byte NUL-padded, `PR_GET_DUMPABLE`/`PR_SET_DUMPABLE` dengan validasi
  argumen kernel, dan `PR_SET_NO_NEW_PRIVS` satu arah beserta argumen lima-registernya; `PR_PAC_RESET_KEYS` dan
  kontrol tagged-address AArch64 dijawab dalam batasnya, sementara setiap opsi tanpa semantik interpreter (nama map
  `PR_SET_VMA`, seccomp, capability, timerslack, pdeath signal, subreaper) ditolak `-EINVAL` alih-alih dipalsukan.
  Tiga opsi bersenyawa hidup di state thread sehingga snapshot file menjadi `AUEMSNP` versi 6 — comm 16 byte
  length-prefixed plus dua flag prctl per thread — dan versi 0–5, 7, `u32::MAX` tetap ditolak. Batas broker melalui
  ioctl kini punya tes eksplisit: service ke-65 dan transaksi outstanding ke-257 ditolak tanpa mengubah antrean yang
  sudah diterima; total test 258, binary 3.108.488 byte. Ini permukaan bionic bounded, bukan kompatibilitas bionic
  penuh.
  Validasi flag `mmap` Android hijau pada run **50322708816** (commit `964c04e`): `mmap` menolak flag yang tidak
  diimplementasikan dengan `-EOPNOTSUPP` dan menuntut tepat satu tipe mapping, sementara flag khas Android
  (`MAP_STACK`, `MAP_NORESERVE`, `MAP_POPULATE`, dan `MAP_FIXED_NOREPLACE`) diterima — `MAP_FIXED_NOREPLACE`
  mempertahankan range yang sudah hidup dan melaporkan `-EEXIST` alih-alih menggantinya. `MAP_SYNC`,
  `MAP_SHARED_VALIDATE`, dan `MAP_UNINITIALIZED` tetap ditolak supaya guest dapat membedakan mapping yang didukung
  dari yang ditebak. Guest E3/E4/E5/E6 semuanya hijau pada run yang sama; total test 259, binary 3.108.424 byte.
  `sigaltstack` (131) hijau pada run **50330727325** (commit `4cfcd06`): struct `stack_t` 24 byte dibaca dan
  ditulis field demi field sehingga struct terpotong menjadi `EFAULT`, kata flag divalidasi terhadap dua flag yang
  diterima Linux (`SS_ONSTACK`, `SS_DISABLE`), stack baru menuntut ukuran minimum AArch64 `MINSIGSTKSZ` (5.120 byte)
  alih-alih ditebak, `SS_ONSTACK` ditolak pada request baru, dan stack lama ditulis sebelum request baru divalidasi
  seperti kernel. Range yang direkam dilaporkan kembali verbatim pada pemanggil berikutnya; snapshot file menjadi
  `AUEMSNP` versi 7 dengan base, size, dan flags per thread, sementara versi 0–6, 8, `u32::MAX` tetap ditolak.
  Permukaan ini tidak mengirim sinyal, jadi tidak ada handler yang berjalan di stack yang direkam — request ada
  agar guest dapat mengamati pengaturannya sendiri; total test 261, binary 3.109.704 byte.
  `uname` (160) hijau pada run **50334086600** (commit `303b7df`): struct `utsname` 390 byte dengan enam slot
  NUL-padded diisi deterministik — `sysname` `"Linux"` dan `machine` `"aarch64"` menggambarkan guest AArch64 yang
  diemulasi secara eksak, `nodename` tetap `localhost`, dan `release`/`version` menyebut interpreter ini alih-alih
  berpura-pura menjadi kernel Linux. Nilai yang tidak masuk ke slot adalah error sentence, bukan truncation senyap,
  dan buffer yang tidak dapat ditulis guest menjadi `EFAULT`; total test 263, binary 3.110.632 byte. Ini identitas
  guest yang jujur, bukan klaim kernel Linux sungguhan.
  `getrusage` (165) hijau pada run **50336160468** (commit `212c873`): untuk dua target yang didefinisikan Linux,
  `RUSAGE_SELF` melaporkan waktu virtual guest sebagai `ru_utime` dan `RUSAGE_CHILDREN` melaporkan nol karena anak
  bounded yang belum melaporkan pemakaian tidak punya apa pun untuk dilaporkan. Waktu sistem serta seluruh counter
  page, signal, dan context-switch adalah nol karena interpreter tidak memiliki scheduler host untuk diatribusikan;
  target lain `-EINVAL` dan buffer yang tidak dapat ditulis `-EFAULT`; total test 264, binary 3.111.432 byte. Ini
  pemakaian nyata dari counter waktu milik interpreter, bukan statistik host yang dipalsukan.
  `eventfd2` (19) hijau pada run **50357083890** (commit `654420c`): counter mengikuti `eventfd_ctx_do_read` dan
  `eventfd_write` kernel — read biasa menguras seluruh counter, `EFD_SEMAPHORE` menyerahkan satu unit per read,
  buffer < 8 byte adalah `EINVAL`, nilai sentinel `u64::MAX` tidak dapat ditulis, dan jumlah yang melewati `u64::MAX`
  adalah `EAGAIN` alih-alih wrap. Counter kosong menjawab `EAGAIN` karena permukaan ini menolak membuat eventfd
  blocking (`-EOPNOTSUPP`) ketimbang mem-parkir thread guest, dan kata flag di luar himpunan `EFD` adalah `EINVAL`
  seperti `do_eventfd` kernel. Counter hidup sepasang dengan lease deskriptor sehingga close menjatuhkannya, `lseek`
  melaporkan posisi tak berubah sebagaimana `noop_llseek` kernel, `fstat` melaporkan bentuk anonymous-inode (regular
  file 0600), dan `ioctl` melaporkan `ENOTTY`; total test 266, binary 3.119.944 byte. Ini counter ABI kernel yang
  nyata, bukan placeholder yang mengembalikan nol.
  `epoll_create1` (20), `epoll_ctl` (21), dan `epoll_pwait` (22) hijau pada run **52589800594** (commit `dff2a35`):
  `epoll_create1` hanya menerima `EPOLL_CLOEXEC` dan mengikat satu instance di bus device; `epoll_ctl` mengikuti
  urutan pemeriksaan kernel — record 16 byte disalin lebih dulu untuk semua op kecuali `DEL`, lalu deskriptor, lalu
  penolakan khas epoll, baru opcode — dengan jawaban `EBADF`, `EINVAL`, `EEXIST`, `ENOENT`, `ENOSPC`, dan `EFAULT`.
  `EPOLLWAKEUP` dilucuti seperti kernel, registrasi diri sendiri, epoll bersarang, dan `EPOLLEXCLUSIVE` ditolak
  `EINVAL`, dan interest list dibatasi 256 entri sehingga add ke-257 adalah `ENOSPC`. `epoll_pwait` hanya melayani
  poll seketika: timeout selain nol atau signal mask apa pun ditolak `EOPNOTSUPP` ketimbang mem-parkir thread guest,
  `maxevents` divalidasi sebagai int positif, dan seluruh rentang output diperiksa dapat ditulis sebelum satu record
  pun disalin. Kesiapan hanya dilaporkan bila dapat dibuktikan — mask bus device, counter eventfd, cursor file
  in-memory, `EPOLLERR` untuk binder dan interest tulis pada ashmem — sementara stdio host ditolak `EPERM`;
  `EPOLLONESHOT` dilucuti setelah dilaporkan dan di-arm ulang oleh `MOD`, dan `EPOLLET` dilayani sebagai query level.
  Snapshot versi 8 membawa interest list epoll, sedangkan counter eventfd hidup di host dan harus di-bind ulang saat
  restore; total test 272, binary 3.128.352 byte.
  Audit nomor syscall hijau pada run **52590703480** (commit `5926a66`): setiap konstanta `__NR_*` yang
  diimplementasikan kini diuji terhadap nilai di `include/uapi/asm-generic/unistd.h`, dan `sigaltstack` dikoreksi
  dari `131` (slot `tgkill`) menjadi `132` sesuai ABI AArch64 sehingga guest yang mengirim nomor kernel sungguhan
  mencapai handler-nya; total test 273, binary 3.128.352 byte.
  `inotify_init1` (26), `inotify_add_watch` (27), dan `inotify_rm_watch` (28) hijau pada run **52641912099**
  (commit `90cb23e`): `inotify_init1` hanya menerima `IN_CLOEXEC` dan `IN_NONBLOCK` serta menolak instance blocking
  dengan `EOPNOTSUPP`; `inotify_add_watch` mengikuti urutan dan himpunan mask kernel (22 bit, `EEXIST` untuk
  `IN_MASK_CREATE` pada watch yang sudah ada, `ENOSPC` lewat 256 watch, `EBADF`/`EINVAL`/`EFAULT`/`ENOENT` sesuai
  kernel); `inotify_rm_watch` mengantrekan record `IN_IGNORED` di belakang penghapusan. Event hanya dihasilkan dari
  operasi yang bisa dibuktikan interpreter ini: `IN_OPEN` dan `IN_CREATE` dengan nama anak pada `openat`, `IN_ACCESS`
  pada read, `IN_MODIFY` pada write, `IN_CLOSE_WRITE`/`IN_CLOSE_NOWRITE` pada close, pengiriman `IN_ONESHOT` yang
  diikuti `IN_IGNORED`, dan satu `IN_Q_OVERFLOW` ketika antrean 1024 event penuh. Format wire adalah header 16 byte
  kernel plus nama ter-padding, antrean kosong adalah `EAGAIN`, dan record pertama yang lebih besar dari buffer
  adalah `EINVAL`. Event anak direktori untuk rename/unlink tidak dihasilkan karena permukaan guest ini belum punya
  syscall rename/unlink, dan tabel watch serta antrean event adalah state host yang tidak ikut snapshot sehingga
  restore melakukan re-bind; total test 280, binary 3.153.984 byte.
  `memfd_create` (279) hijau pada run **52660883266** (commit `38f1699`): kata flag divalidasi persis seperti
  `SYSCALL_DEFINE2(memfd_create)` kernel (bit tak dikenal dan `MFD_EXEC` bersama `MFD_NOEXEC_SEAL` adalah `EINVAL`,
  file huge-page adalah `EOPNOTSUPP` karena permukaan ini tidak punya backing store untuk itu, dan nama tanpa
  terminator dalam jendela 250 byte kernel adalah `EFAULT`); file adalah anonymous inode yang `fstat` laporkan sebagai
  regular file 0600 dengan ukuran sama dengan byte yang ditulis. Read di ujung file singkat, write lewat ujung
  zero-fill celah seperti shmem, `pread64` membaca pada offset tanpa memindah lease, `lseek` dapat dipindah ke mana pun
  dari awal file, dan write lewat batas 16 MiB adalah `EFBIG`. Snapshot versi 9 membawa tabel memfd sehingga restore
  mempertahankan nama, flag, dan byte-nya; total test 284, binary 3.162.752 byte.
  Supervisor init.rc bertingkat pertama hijau pada run **52668167823** (commit `7473036`): `emu::supervisor`
  mem-parse subset `service` dari `init.rc` (baris `service` sesuai urutan file, komentar, baris kosong, dan baris
  opsi ber-indent yang dihitung tetapi tidak dijalankan) dan gagal tertutup pada direktif lain, nama layanan ganda,
  tabel yang melebihi batas, atau baris `service` tanpa command. `Supervisor::run` menjalankan tiap layanan berurutan
  sebagai program guest sendiri dengan `MemoryHost` dan `LinuxState` sendiri, mencatat nama, exit code, jumlah steps,
  dan stdout tiap layanan, lalu berhenti pada program yang hilang atau error guest alih-alih melanjutkan rantai.
  Report dianggap rantai selesai hanya bila tidak kosong dan semua layanan keluar dengan kode nol; supervisor ini
  belum mem-boot OS maupun mengklaim boot di luar itu; total test 288, binary 3.162.816 byte.
  Supervisor kini membawa satu broker binder sepanjang rantai layanan, hijau pada run **52669177180** (commit
  `ab11fe4`): layanan yang meregistrasi `/dev/binder` lewat ABI ioctl guest terlihat oleh layanan yang dijalankan
  sesudahnya, sedangkan lookup tanpa registrasi tetap `ENOENT` di run baru. Setiap layanan tetap punya ruang alamat,
  host, dan tabel deskriptor sendiri; hanya broker yang dibagi, dan `run_with_binder` membiarkannya dapat diamati
  setelah rantai kembali sehingga host atau layanan berikutnya bisa memeriksa registrasi, link, dan transaksi.
  Layanan yang keluar tanpa `BINDER_CLOSE` meninggalkan registrasinya, sebuah penyederhanaan adapter bounded yang
  terdokumentasi dan bukan pembersihan kematian binder ala kernel; total test 290, binary 3.162.816 byte.
  Supervisor kini merencanakan layanan lewat aksi `on <trigger>` pada init.rc, hijau pada run **52670230524**
  (commit `2679135`): layanan boleh mendeklarasikan `class` (default `default`), `disabled`, dan `oneshot`; aksi
  menerima `start <service>` dan `class_start <class>`; `class_start` melewati layanan `disabled` sedangkan `start`
  eksplisit boleh menjalankannya, dan perencanaan layanan yang sama dua kali tidak berefek. `run` menjalankan aksi
  `on boot` dan `run_trigger` menjalankan trigger polos lain, menggabungkan blok berulang sesuai urutan file; trigger,
  layanan, class, atau perintah aksi yang tidak dikenal serta opsi yang cacat gagal tertutup, dan supervisor tetap
  belum mem-boot OS; total test 292, binary 3.162.816 byte.
  Supervisor kini me-resolve `import` top-level init.rc dari peta file yang diberikan pemanggil, hijau pada run
  **52670984522** (commit `d268b6a`): import diurai depth-first di baris import sehingga layanan dan aksi hasil impor
  menjaga urutan file, dan referensi aksi divalidasi lintas seluruh kumpulan file. Path import wajib absolut, literal,
  ASCII ternormalisasi, dalam batas path 256 byte, total 16 file, dan kedalaman 8; ekspansi properti, wildcard, path
  relatif, segmen `.`/`..`, file hilang, import berulang/siklik, dan import ber-indent gagal tertutup. `parse` tetap
  menangani satu sumber dan menolak `import` tanpa peta file; supervisor tetap belum mem-boot OS; total test 295,
  binary 3.162.816 byte.
  Supervisor kini menjalankan perintah `setprop` init.rc, hijau pada run **52671612046** (commit `af050e4`): aksi
  menerima `setprop <name> <value>` yang divalidasi dengan aturan bounded yang sama seperti property store guest, dan
  blok aksi yang cocok dieksekusi dalam urutan teks. Tiap layanan menerima salinan store saat `start`-nya sehingga
  membaca properti itu lewat `/dev/__properties__`; `setprop` sesudah `start` tidak terlihat oleh layanan yang sudah
  berjalan, dan guest tidak dapat mengubah store pemanggil. `run_trigger_with_properties` memakai store milik
  pemanggil, sedangkan `run`, `run_with_binder`, dan `run_trigger` memakai store baru per panggilan; perintah aksi
  yang salah tempat di blok service gagal tertutup; total test 296, binary 3.162.816 byte.
  Supervisor kini menerima perintah `trigger <name>` init.rc, hijau pada run **52672249648** (commit `6456b2f`):
  perintah `trigger` mengantrekan bare trigger lain untuk dijalankan setelah sisa perintah dan aksi event saat ini
  selesai, sehingga `setprop` yang diantrekan tetap terjadi setelah layanan event saat ini dan `start` layanan yang
  sama lintas event tetap no-op. Target trigger wajib ada di antara aksi `on` yang diurai dan mengikuti aturan kata
  polos pendek yang sama; pekerjaan tertunda dibatasi 64 event dan 64 trigger tertunda, siklus trigger atau antrean
  penuh gagal tertutup. `trigger` yang salah tempat di blok service ditolak, dan supervisor tetap belum mem-boot OS;
  total test 299, binary 3.162.816 byte.
  Supervisor kini menjalankan aksi `property:<name>=<value>` init.rc yang dipicu `setprop`, hijau pada run
  **52673299760** (commit `3211ac6`): `on property:<name>=<value>` menerima tepat satu pasangan nama/nilai yang
  divalidasi aturan property store, menolak wildcard, nilai kosong, dan nama cacat, dan berbeda dari trigger polos;
  `setprop` yang nama dan nilai barunya cocok mengantrekan event itu di belakang sisa event saat ini, termasuk saat
  nilai tersimpan tidak berubah, dan semua blok aksi yang cocok berjalan sesuai urutan file. Properti awal di store
  pemanggil tidak mengantrekan apa pun dengan sendirinya, perintah `trigger` hanya boleh menargetkan trigger polos,
  dan siklus property trigger gagal tertutup pada batas 64 event yang sama; total test 302, binary 3.162.816 byte.
  Supervisor kini menerima trigger majemuk `&&` pada init.rc, hijau pada run **52674920095** (commit `02b00c9`):
  `on <trigger> [&& <trigger>]*` menerima paling banyak satu trigger event polos dan kondisi
  `property:<name>=<value>` eksak dengan batas 8 trigger, serta menolak `&&` yang hilang/berlebih, event ganda,
  nama properti ganda, properti cacat, dan wildcard. Aksi ber-event hanya berjalan saat event-nya diproses bila
  semua kondisi properti terpenuhi di store live, sehingga properti yang baru diset sesudahnya tidak menghidupkan
  event lama; aksi khusus properti berjalan saat perubahan `setprop` yang diantrekan cocok dengan salah satu
  kondisinya memakai nilai tertangkap event itu dan kondisi lain dicek ke store live, berurutan sesuai file bersama
  aksi polos. Supervisor tetap belum mem-boot OS; total test 307, binary 3.162.816 byte.
  Supervisor kini membagi satu framebuffer di seluruh rantai layanan, hijau pada run **52684989108** (commit `bc58c87`):
  `run_trigger_with_framebuffer` membawa `FrameBuffer` milik pemanggil antar-layanan dengan serah-terima `mem::take`
  yang sama seperti binder broker, sehingga layanan yang menggambar ke `/dev/graphics/fb0` terlihat oleh layanan
  berikutnya dan oleh pemanggil setelah run selesai; `run_trigger_with_properties` mempertahankan signature dan
  mendelegasi dengan framebuffer internal. Fixture surfaceflinger hand-assembled menulis pola RGB565 dan launcher
  membacanya kembali dalam satu rantai ber-urutan boot, membuktikan leg display dari urutan layanan E7; supervisor
  tetap belum mem-boot OS; total test 308, binary 3.162.816 byte.
  Supervisor kini merangkai seluruh rantai boot E7 dalam satu run terbukti, hijau pada run **52687095139** (commit
  `2c3c22d`): satu aksi `on boot` menjalankan servicemanager (mendaftarkan nama binder), lalu surfaceflinger menggambar
  frame RGB565, dan gerbang `property:` dua tahap menjalankan system_server lalu launcher hanya setelah
  `sys.boot_completed` diset; launcher membaca balik property store dan melihat `sys.boot_completed=1`, registrasi
  binder bertahan setelah run, dan frame surfaceflinger ada di framebuffer bersama. Ini urutan layanan E7 terbukti
  end-to-end di atas state binder/properti/framebuffer bersama; supervisor tetap belum mem-boot OS; total test 309,
  binary 3.162.816 byte.
  Supervisor kini memungkinkan guest men-set properti melalui node property-service bounded, hijau pada run
  **52693715329** (commit `e5728f1`): guest membuka node ioctl-only `/dev/aemu/property_service` dan mengirim `PROP_SET`
  dengan record nama/nilai, yang divalidasi saat request dengan aturan `PropertySet` AOSP dan diantrekan untuk
  diterapkan supervisor ke store pemanggil setelah layanan exit, memicu aksi `on property:` di run yang sama. Properti
  `ro.*` write-once (set kedua `EACCES`), `ctl.*`/`sys.powerctl`/`persist.*`/`next_boot.*` ditolak `EOPNOTSUPP`, dan
  nama/nilai cacat `EINVAL`; property service AOSP yang asli adalah socket AF_UNIX yang sengaja tidak diimplementasi
  permukaan ini. Supervisor tetap belum mem-boot OS; total test 313, binary 3.166.912 byte.
  Supervisor kini menautkan loop `boot_completed` yang digerakkan guest, hijau pada run **52694875792** (commit
  `cd37922`): guest system_server men-set `sys.boot_completed=1` lewat node property-service bounded, memicu aksi
  `on property:sys.boot_completed=1` yang memulai launcher, dan guest launcher membaca `sys.boot_completed=1` kembali
  dari clone store properti. Supervisor tetap belum mem-boot OS; total test 314, binary 3.166.912 byte.
  Launcher kini juga melukis frame-nya ke display bersama, hijau pada run **52698015540** (commit `8e88920`):
  setelah guest system_server men-set `sys.boot_completed=1`, guest launcher membaca kembali snapshot propertinya dan
  melukis frame RGB565 ke framebuffer bersama. Supervisor tetap belum mem-boot OS; total test 315, binary 3.166.912
  byte.
  Package manager kini menjawab query launcher lewat broker binder guest, hijau pada run **52698854951** (commit
  `8765db5`): guest system_server mendaftarkan service binder `package`, guest client lookup lalu transact query
  `com.android.launcher`, guest package_manager drain transaksi yang terantre dan membalas
  `com.android.launcher/.Launcher`, dan guest launcher drain balasan lalu membaca jawabannya. Karena supervisor
  menjalankan layanan berurutan sampai selesai, transaksi menunggu sampai run guest pemiliknya di-drain; supervisor
  tetap belum mem-boot OS; total test 316, binary 3.166.912 byte.
  Ketiga elemen E7 bounded juga terbukti dalam satu rantai terpadu, hijau pada run **52699624679** (commit
  `9965319`): guest servicemanager mendaftarkan handle 1, guest surfaceflinger melukis frame boot, guest
  system_server mendaftarkan service `package` sekaligus men-set `sys.boot_completed=1`, lalu trigger properti
  menjalankan guest package client, package manager yang drain dan membalas `com.android.launcher/.Launcher`, dan
  guest launcher yang membaca balasan, membaca snapshot properti, lalu melukis frame-nya menimpa frame boot.
  Supervisor tetap menjalankan program guest berurutan sampai selesai dan belum mem-boot OS; total test 317,
  binary 3.166.912 byte.
  CLI kini menjalankan supervisor bounded yang sama, hijau pada run **52700622026** (commit `9a44ec9`): perintah
  `aemu supervisor [--trigger NAME] [--max-steps N] [--fb WIDTHxHEIGHT] <init.rc> <root-dir>` mem-parse subset
  init.rc, memetakan path command absolut ternormalisasi tiap service ke bawah direktori root, menjalankan trigger
  pilihan dengan state binder/properti/framebuffer bersama, meneruskan stdout tiap layanan yang start, mencetak
  ringkasan exit/langkah ke stderr, dan gagal tertutup pada path tidak aman, program hilang, run kosong, atau exit
  non-nol. `import` top-level tetap di luar bentuk CLI ini dan supervisor belum mem-boot OS; total test 321 (15
  binary test), binary 3.232.448 byte.
  Rantai E7 bounded kini dijalankan guest C freestanding hasil kompilasi clang CI, hijau pada run **52701191573**
  (commit `63b012d`): CI mengompilasi satu sumber `tests/guest/e7_chain.c` menjadi enam binary AArch64 statis
  (`-DE7_ROLE=1..6`), menatanya di bawah direktori root init.rc, lalu menjalankan `aemu supervisor --trigger boot
  --fb 2x1`; servicemanager (315 instruksi), surfaceflinger (30), system_server (645), package_client (417),
  package_manager (1110), dan launcher (1110) semuanya exit 0, dan stdout persis `com.android.launcher/.Launcher`
  diikuti snapshot properti `sys.boot_completed=1`. Guest memakai adapter ioctl binder/properti bounded yang sama
  dengan fixture hand-assembled, bukan protokol wire binder AOSP atau userland init/bionic nyata, dan supervisor
  tetap belum mem-boot OS; total test 321 (15 binary test), binary 3.232.448 byte.
  CLI `aemu supervisor` kini me-resolve `import` top-level dengan membaca file impor di bawah direktori root,
  depth-first di baris import, memakai batas path absolut literal ternormalisasi, jumlah file, kedalaman, dan siklus
  yang sama dengan parser inti, dan gagal tertutup pada impor hilang, berulang, siklik, atau tidak aman; hijau pada
  run **52702576731** (commit `b5caded`). Step CI E7 kini menulis keenam layanan ke `/system/etc/init/e7.rc` di
  bawah root guest dan memberi CLI init.rc yang hanya berisi `import /system/etc/init/e7.rc`; keenam layanan guest
  hasil kompilasi clang tetap exit 0 dengan stdout jawaban dan snapshot properti yang sama. Path impor selalu path
  literal di bawah root, bukan path absolut host, dan supervisor tetap belum mem-boot OS; total test 324 (15 binary
  test), binary 3.233.568 byte.
  CLI `aemu supervisor` kini memperlakukan `ctl.start` sebagai control message bounded, hijau pada run
  **52703540934** (commit `c2ba85e`): set `ctl.start` dari guest lewat `/dev/aemu/property_service` maupun perintah
  `setprop` init.rc tidak disimpan sebagai properti, melainkan menjadwalkan service bernama nilainya paling banyak
  sekali per run; service tak dikenal gagal tertutup, sedangkan `ctl.*` lain, `sys.powerctl`, `persist.*`, dan
  `next_boot.*` tetap `EOPNOTSUPP`. Di rantai E7 CI, package_manager (1440 instruksi) menyerahkan ke launcher dengan
  mengeset `ctl.start=launcher` setelah membalas, dan aksi `on property:` hanya memulai package_client dan
  package_manager; keenam layanan guest clang tetap exit 0 dengan stdout yang sama, dan supervisor belum mem-boot
  OS; total test 327 (15 binary test), binary 3.234.624 byte.
  Node properti guest kini juga membaca satu properti berdasarkan nama, hijau pada run **52705180161** (commit
  `718486a`): `PROP_GET` (`_IOWR('P', 2, 32)`) pada `/dev/aemu/property_service` memakai record 32 byte yang sama,
  memvalidasi nama dengan aturan `PropertySet`, lalu menyalin nilai ber-NUL dari clone store guest ke buffer
  pemanggil dan mengembalikan panjang nilai; properti hilang `ENOENT`, nama ilegal `EINVAL`, buffer lebih pendek
  dari nilai plus NUL `ENOSPC` sebelum menulis byte apa pun, record tak terbaca atau buffer tak tertulis `EFAULT`,
  dan request asing tetap `ENOTTY`. Di rantai E7 CI, launcher (1292 instruksi) kini membaca `sys.boot_completed`
  berdasarkan nama lewat `PROP_GET`, bukan snapshot `/dev/__properties__`, lalu mencetak `sys.boot_completed=1` dari
  nilai itu; keenam layanan guest clang tetap exit 0 dengan stdout yang sama, dan supervisor belum mem-boot OS;
  total test 330 (15 binary test), binary 3.235.584 byte.
  Perintah aksi init.rc `enable <service>` kini didukung supervisor, hijau pada run **52706303611** (commit
  `c7020ba`): `enable` menyebut service yang terdeklarasi dan menghapus flag `disabled`-nya untuk sisa run sehingga
  `class_start` sesudahnya dapat merencanakannya, sedangkan `class_start` sebelum `enable` tetap melewatinya;
  `start` eksplisit tetap boleh menjalankan service disabled kapan pun, nama tak dikenal atau perintah salah tempat
  gagal tertutup, dan flag ini state runtime yang mulai bersih tiap run. Di rantai E7 CI keenam layanan guest clang
  tetap exit 0 dengan stdout yang sama, dan supervisor belum mem-boot OS; total test 332 (15 binary test), binary
  3.236.448 byte. Perintah init.rc `disable` tetap di luar subset dan gagal tertutup, sehingga state enabled suatu
  layanan hanya pernah dibuka.
  CLI `aemu supervisor` kini melaporkan keadaan akhir framebuffer, hijau pada run **52707058341** (commit `0804b96`):
  sesudah layanan selesai, CLI mencetak `aemu: framebuffer <lebar>x<tinggi> <format> fnv1a64=<hex>` ke stderr berisi
  fingerprint FNV-1a 64-bit dari byte mentah framebuffer, sehingga satu run melaporkan keadaan display hingga batas
  64 MiB secara ringkas. Step CI E7 kini juga memeriksa frame akhir persis frame launcher, `fnv1a64=fbd613ec258af0cd`
  untuk empat byte-nya pada surface 2x1 RGB565, di samping stdout keenam layanan yang tidak berubah, dan supervisor
  belum mem-boot OS; total test 333 (15 binary test), binary 3.236.704 byte.
  Trigger properti wildcard init.rc kini didukung supervisor, hijau pada run **52707608050** (commit `5125962`):
  `property:<name>=*` memakai `*` sebagai seluruh nilai untuk mencocokkan nilai apa pun dari properti yang terisi,
  sedangkan nilai eksak tetap divalidasi aturan property store; nama atau nilai kosong, wildcard di posisi selain
  seluruh nilai, dan nama properti ganda tetap gagal tertutup. Aksi khusus properti dengan wildcard berjalan saat
  properti bernama itu berubah ke nilai apa pun, dan dalam gabungan `&&` kondisi wildcard pada properti lain
  mensyaratkan properti itu terisi sehingga properti yang belum diset tidak memenuhi kondisi apa pun. Rantai E7 CI
  tetap menjalankan keenam layanan guest clang sampai exit 0 dengan output dan frame launcher yang sama, dan
  supervisor belum mem-boot OS; total test 336 (15 binary test), binary 3.237.024 byte.
  Opsi `class` layanan init.rc kini menerima beberapa nama kelas, hijau pada run **52708610475** (commit `342ccd3`):
  satu opsi `class` memuat satu sampai delapan nama, menggantikan daftar kelas sebelumnya untuk layanan itu, dan
  dideduplikasi menjadi urutan terurut seperti set kelas init; layanan tanpa opsi `class` tetap di kelas `default`.
  `class_start <class>` mencocokkan layanan saat salah satu nama kelasnya sama dengan target, dan validasi tetap
  gagal tertutup untuk kelas tak dikenal. Rantai E7 CI tetap menjalankan keenam layanan guest clang sampai exit 0
  dengan output dan frame launcher yang sama, dan supervisor belum mem-boot OS; total test 338 (15 binary test),
  binary 3.242.272 byte.
  Nama properti istimewa pada `setprop` init.rc kini ditolak saat parse, hijau pada run **52709587519** (commit
  `5fc9833`): `do_setprop` init AOSP menolak semua `ctl.*` dan `selinux.restorecon_recursive`, sehingga parser
  gagal tertutup untuk keduanya serta `sys.powerctl`, `persist.*`, dan `next_boot.*` yang semantiknya tidak dimodeli
  store bounded; dukungan lama `setprop ctl.start` di init.rc yang tidak sesuai init dihapus. Node properti guest
  tetap memperlakukan `ctl.start` sebagai control message dan kini juga menolak `selinux.restorecon_recursive`
  dengan `EOPNOTSUPP`. Rantai E7 CI tetap menjalankan keenam layanan guest clang sampai exit 0 dengan output dan
  frame launcher yang sama, dan supervisor belum mem-boot OS; total test 339 (15 binary test), binary 3.243.040
  byte.
  Supervisor kini mencerminkan `SVC_DISABLED_START` init untuk layanan `disabled`, hijau pada run **52710407362**
  (commit `16670bf`): `class_start` merencanakan layanan non-disabled di kelasnya dan mencatat pending start untuk
  tiap layanan `disabled`, bukan sekadar melewatinya; `enable` menghapus flag dan menjalankan layanan di titik itu
  bila pending start ada, sedangkan tanpa pending start ia hanya menandai layanan enabled untuk `class_start`
  berikutnya, dan `start` eksplisit menghapus status disabled yang dijalankannya. Cabang `ctl.start` mati di langkah
  setprop supervisor juga dihapus karena parser sudah menolak `ctl.*`. Rantai E7 CI tetap menjalankan keenam
  layanan guest clang sampai exit 0 dengan output dan frame launcher yang sama, dan supervisor belum mem-boot OS;
  total test 340 (15 binary test), binary 3.243.488 byte.

- **E0 — kerangka bisa dibangun.** `cargo test` hijau di CI untuk struktur baru: `emu::memory` (mapping, izin,
  fault), `emu::cpu::aarch64` (register file, PC, SP, NZCV), `emu::elf` (parse header/program header 64-bit
  little-endian), error sentences. Bukti: run CI hijau pada branch.
- **E1 — inti AArch64 pertama.** Subset instruksi integer: MOV/MOVZ/MOVK, ADD/SUB (imm, shifted register),
  AND/ORR/EOR, B/BL/B.cond/RET, LDR/STR (unsigned offset, literal), CMP, NOP, SVC. Fetch-decode-execute loop
  dengan batas langkah. Bukti: test unit per instruksi + program kecil "tulis angka fibonacci ke buffer" yang
  hasil memorinya cocok dengan perhitungan manual.
- **E2 — syscall Linux minimum.** `write`, `exit`, `read`, `openat`, `close`, `brk`, `mmap`/`munmap`, `fstat`,
  `getpid`. ABI: x8 = nomor syscall, x0–x5 = argumen, x0 = hasil (negatif = -errno). Bukti: binary statis kecil
  (hand-assembled) yang `write("hello")` ke fd 1 lalu `exit(42)`; host menangkap output persis dan exit code 42.
- **E3 — program nyata statis.** Mulai dukung instruksi yang dipakai compiler: ADRP/ADD, LDR/STR register
  offset, LDP/STP (pair, pre/post-index), CSEL/CSINC, UBFX/SBFIZ, MUL/SDIV, atomics dasar nanti. Bukti: binary
  musl statis `hello` + `printf` sederhana yang dibangun CI dengan clang --target=aarch64-linux-musl berjalan
  sampai exit dengan output benar.
- **E4 — memori & proses lebih hidup.** `clone` (thread), `futex`, `set_tid_address`, `rt_sigaction`,
  `prlimit64`, `getrandom`, `clock_gettime`; TLS (TPIDR_EL0). Bukti: program dua thread yang berbagi futex
  menyelesaikan perhitungan dengan hasil deterministik.
- **E5 — linker dinamis & VFP/NEON.** Interpret relocasi lewat dynamic linker guest (bukan men-linksendiri):
  jalankan `/lib/ld-musl-aarch64.so.1 --library-path ... ./prog`. NEON sesuai kebutuhan binary nyata (memcpy
  vectorized lebih dulu). Bukti: `hello` dinamis berjalan; test NEON per instruksi.
- **E6 — devices, firmware import & ROM catalog.** Bus device: console/UART virtual, fb0 virtual
  (RGBX/RGB565 -> Framebuffer yang sudah ada), input device, property store, ashmem. Loader firmware/rootfs dari
  image JSON yang sudah dipakai CLI, ditambah impor ZIP, TAR, MD5 dan IMG mentah untuk ROM stock/custom. Katalog ROM
  online harus bisa dicari dan didownload ke cache, divalidasi checksum, lalu langsung diimpor; format mengikuti
  kontrak AEmulator-Plus/CLI lama dan test jaringan memakai host palsu offline. Bukti perangkat: init userspace kecil
  (bukan Android) memakai devices lewat syscall; framebuffer menampilkan pola yang ditulis guest; `aemu console`
  pause/resume/stop bekerja. Bukti import: fixture ZIP/TAR/MD5 dan IMG menghasilkan image yang sama tanpa path
  traversal atau ukuran tak terbatas; pencarian/download fixture menghasilkan arsip terverifikasi yang dapat diimpor.
- **E7 — Android userland (horizon panjang).** Syscall/ABI yang dibutuhkan bionic (bukan musl): `prctl`,
  `sigaltstack`, `mmap` flags Android, `binder` via broker userspace kita sendiri, `ashmem`, `eventfd`,
  `epoll`, `inotify`, `memfd_create`. Broker binder diuji dulu terpisah: dua proses guest register/lookup/
  transaksi/death-notification (gate go/no-go, sama seperti rekomendasi oracle). Lalu supervisor pengganti init
  dengan subset init.rc: servicemanager -> service native -> SurfaceFlinger (fb0 software) -> zygote/
  system_server -> launcher. Kriteria "Android sungguhan": `getprop sys.boot_completed=1` dari framework guest,
  package manager menjawab, dan launcher terlihat di display — semuanya dieksekusi CPU kita, tanpa QEMU.
  Kemajuan bounded (belum memenuhi kriteria E7): rantai layanan yang sama dijalankan guest C freestanding hasil
  kompilasi CI melalui CLI `aemu supervisor`, tetapi guest memakai adapter ioctl binder/properti bounded, bukan
  bionic/ART/libbinder AOSP, dan belum ada boot OS nyata; klaim "Android berjalan" tetap terlarang.

## Pembagian kerja saat ini

- OpenCode bekerja otonom di branch `feat/rust-android-port`: core Rust `src/emu/**`, test, CI, dan dokumentasi.
- Freehand tidak dipakai lagi sesuai instruksi user.
- Arah tetap: CPU/memory/bus/ELF/syscall/device ditulis dari nol dalam Rust; ide, protokol, dan semantik yang
  terbukti dari AEmulator-Plus boleh di-porting dengan atribusi GPL, tanpa binary engine jadi.

## Yang tidak boleh

- QEMU/Unicorn/RSEmu/prebuilt engine sebagai dependensi, alat test, maupun oracle perbandingan.
- Fallback ke pattern guest saat mesin nyata gagal: kegagalan harus terlihat sebagai kegagalan.
- Klaim "Android berjalan" sebelum E7 terpenuhi dengan bukti CI/perangkat.
