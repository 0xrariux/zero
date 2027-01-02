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
| Run the experimental microkernel | Same Apple and QEMU tools as the timer | [EL0 guide](kernel.md) |
| Run an EL1 timer sensor | Apple silicon, Command Line Tools, QEMU 11.1.4 with TCG | [Timer guide](timer.md) |
| Boot an ELF without an operating system | Apple silicon, Xcode Command Line Tools and QEMU with `virt-11.1` and TCG | [Bare metal program](system.md) |

Choose a mode explicitly. `embedded.sh`, `views.sh` and `regions.sh`
default to `emulated` and require `KERNEL` in that mode.
`modules.sh` defaults to `quick`. If a script rejects the platform,
use `macos` on Apple silicon or `native` on ARM64 Linux.

## What has been checked?

Local [alpha 4](alpha-4.md) checks use an Apple M5, Rust 1.100.0,
Apple Clang 21.0.0 and QEMU 11.1.4 with TCG. Native Linux and remote
workflow results must be checked separately for the revision you use.

| Target | Local execution | Scope of the linked audit |
| --- | --- | --- |
| macOS arm64 | Native Rust callers, sensor, record and copy examples | Selected Zero functions and the requested example tail branch |
| Linux ARM64 musl | Static ELF64 executables in a QEMU guest | Zero functions and their call sites |
| QEMU ARM64 `virt-11.1` | 8 original, 11 decoder, 21 inline copy and 21 boots per module provider | Entire executable segment including `_start` |
| QEMU EL1h with GICv2 | Boot, memory, SVC, timer, nested fault and synthetic sensor | All PT_LOAD bytes, declared effects, conditional stack bound and imported copy |
| QEMU EL0 and EL1h | Two clients, service replacement and revocation | System provenance, vectors and stack use. Page permissions are checked separately in the guest RAM snapshot. |

Each linked check starts with an object audit. The [ELF64 guide](elf.md)
explains how the verifier resolves calls. The Linux build targets generic
ARM64. There has been no physical Raspberry Pi 5 validation. Camera capture,
MQTT and device drivers are outside the [single-core experiments](kernel.md).
The [historical SIMD measurements](performance.md) describe an earlier
experiment.
