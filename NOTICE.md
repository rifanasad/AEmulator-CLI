# NOTICE

The `feat/rust-android-port` branch is a new, independent, from-scratch Rust emulator. It contains no QEMU,
Unicorn, RSEmu, Android firmware, prebuilt engine binary, or proprietary component. The CPU interpreter, memory,
ELF loader, syscall layer, command-line shell and hand-assembled guest tests are written for this project.

AEmulator Plus (https://github.com/rifanasad/AEmulator-Plus) was used only as architectural documentation for the
long-term Android goal; no binary or native engine artifact from that project is loaded or bundled here.

Android is a trademark of Google LLC. This project does not claim that Android currently runs; see
`docs/emu-roadmap.md` for the evidence-based compatibility milestones.
