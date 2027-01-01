# Choose an ARM64 target

Start with the [portable copy](../README.md) to check a rule on your
development machine. The compiler and verifier are Rust host tools.
Parsing and interpretation need no ARM64 CPU. Native code generation
currently targets little-endian AArch64 only.

## Which checks can I run?

Start in the repository root with Rust 1.100.0 via rustup and Cargo's
default `target` directory. The test scripts beyond the README also
use Python 3.11 or newer with assertions enabled.

| Goal | Additional tools | First guide |
| --- | --- | --- |
| Decode a record or check a grant in the interpreter | None | [Views](views.md) or [regions](regions.md), `quick` mode |
| Swap static modules without running a target | Clang with AArch64 support and host `rust-lld` | [Module checks](modules.md), `quick` mode |
| Call native Mach-O code on Apple silicon | Xcode Command Line Tools | [Rust caller](rust.md) |
| Run a static Linux ELF on Apple silicon | Xcode Command Line Tools, QEMU, the musl target and a matching test kernel | [Linux guest](embedded.md) |
| Run the Linux ELF directly | ARM64 Linux, Clang, host `rust-lld` and the musl target | [Native Linux checks](../.github/workflows/check.yml) |
| Boot an ELF without an operating system | Apple silicon, Xcode Command Line Tools and QEMU with `virt-11.1` and TCG | [Bare metal program](system.md) |

Choose a mode explicitly. `embedded.sh`, `views.sh` and `regions.sh`
default to `emulated` and require `KERNEL` in that mode.
`modules.sh` defaults to `quick`. If a script rejects the platform,
use `macos` on Apple silicon or `native` on ARM64 Linux.

## What has been checked?

The [alpha 2](alpha-2.md) local checks used an Apple M5, Rust 1.100.0,
Apple Clang 21.0.0 and QEMU 11.1.4 with TCG. The native Linux job for
alpha 1 passed at `8b33f0ef82348f7ea1c0661123c99fd4f8478ef3` in GitHub
Actions run `53189279786`. Check the workflow for the revision you use.

| Target | Local execution | Scope of the linked audit |
| --- | --- | --- |
| macOS arm64 | Native Rust callers, sensor, record and copy examples | Selected Zero functions and the requested example tail branch |
| Linux ARM64 musl | Static ELF64 executables in a QEMU guest | Zero functions and their call sites |
| QEMU ARM64 `virt-11.1` | 8 original, 11 decoder, 21 inline copy and 21 boots per module provider | Entire executable segment including `_start` |

Each linked check starts with an object audit. The [ELF64 guide](elf.md)
explains how the verifier resolves calls. The Linux build targets generic
ARM64. There has been no physical Raspberry Pi 5 validation. Camera capture,
MQTT and a microkernel with isolation, interrupts and IPC remain future work.
The [historical SIMD measurements](performance.md) describe an earlier
experiment.
