# AArch64 targets

The compiler and verifier are Rust host tools. The Apple silicon checks used
Rust 1.100.0 and Apple Clang 21.0.0. Both guests ran under QEMU 11.1.4 with
TCG. The [Linux ARM64 CI job](../.github/workflows/check.yml) also ran the
consumer natively on an Ubuntu ARM64 runner.

| Target | Generated here | Execution observed | Object audit | Linked audit |
| --- | --- | --- | --- | --- |
| macOS arm64 | Mach-O | Native Rust caller and sensor | Yes | Zero functions and the requested example tail branch |
| Linux ARM64 musl | ELF64 | Native in CI and emulated in QEMU | Yes | Zero functions and their call sites in the static executable |
| QEMU ARM64 `virt-11.1` | ELF64 | Eight emulated bare metal boots | Yes | Entire executable segment including `_start` |
| Raspberry Pi 5 | Generic ARM64 Linux build only | No board run | Same generic object | No board-specific validation |

The [system](system.md) and [embedded](embedded.md) guides give independent
recipes. A Pi deployment, camera capture, MQTT and a microkernel with
isolation, interrupts and IPC are future work. There is no x86 code
generator. Parsing, interpretation and the portable tests do not require
a guest.
