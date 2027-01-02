# Boot a bare metal program

Boot an ARM64 ELF written entirely in Zero and check the reply on the
serial port. The first input should produce `ZERO 1 1 1 END`. The same
image handles all eight inputs. This is a boot demonstration on the way
to a microkernel. Isolation, interrupts and interprocess communication
remain future work.

## Run on an Apple silicon Mac

Install Apple Command Line Tools with `xcrun clang` and `xcrun llvm-objdump`,
Rust 1.100.0 via rustup (including its host `rust-lld`), Python 3.11 or newer
with assertions enabled and `qemu-system-aarch64`. The tested versions were
Apple Clang 21.0.0, Python 3.15.2 and QEMU 11.1.4. Use a QEMU build that
offers `virt-11.1` and TCG. Set `QEMU` to its executable if it is outside
your search path. The monitor and trace checks depend on this QEMU profile.

Run from the repository root with Cargo's default build directory.
Once Cargo has the locked dependencies, you can run offline. The guest
needs no separate kernel, firmware image or physical device.

```sh
sh scripts/system.sh
```

The script prints the evidence directory under `target/`. In the reference
run all eight boots used the same ELF, with SHA-256
`e67ff1beeeb342953ef4b9277416c1a1993f54b75f5904039c8fb97aa0bcf7b0`.
The script checks identity across boots. Another linker version can change
file metadata, so inspect the fresh evidence even when comparing digests.

If QEMU rejects the machine type, check `qemu-system-aarch64 -machine help`
for `virt-11.1`. Set `QEMU` to a binary that lists that profile. A different
machine can change the memory map used by the audit.

## Read the evidence

**Code origin.** [The build](../examples/boot/build.sh) compiles
[the entry point](../examples/boot/start.zero) and three Zero functions,
reassembles each unit and compares both copies. The [linker script](../examples/boot/virt.ld)
places the code. Its four input objects supply all 407 instructions
(1,628 bytes) in a single read-only executable load. There are five direct
call sites, no startup stub, libraries, unresolved symbols or target Rust
or C runtime. Rust builds and checks the program on the Mac.
[The cross-check](../examples/boot/evidence.py) matches the map, object
bytes, relocation targets and disassembly to the final segment from
`_start`. See `image/image.map`, `image/image.dump` and `image/manifest.json`.

**Certified functions.** In `image/audit.json`, `range_fits` decides
whether eight bytes fit at the offset and `tile_changed` checks the
score against the threshold and maximum. `sample_event` calls the range
predicate first, then consults the tile predicate only for a valid range.
Both leaf contracts and the caller's two paths are checked again on the
linked words. The entry uses 96 stack bytes and the caller adds 64,
within a reserved 16 KiB.

**Observed boot.** The [runner](../examples/boot/run.py) starts one
Cortex-A72 in QEMU at `0x40200000`. It loads a separate 32-byte record
at `0x40600000` with four little-endian `u64` values in
[fixture order](../tests/data/case.tsv). The guest receives only offset,
capacity, score and threshold. The host checks initial and final memory,
the executed addresses, one complete PL011 line, the success wait and
X0 equal to zero. See `boots/results.json` and `boots/01/uart.out`.

| Boot | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Range, tile, event | 111 | 010 | 010 | 100 | 111 | 100 | 100 | 000 |

Boot 1 emits `ZERO 1 1 1 END` and a line feed. Rechecking that capture
against `1 1 0` must fail with `result differs from host oracle`.
The suite itself fails if this comparison succeeds. See `boots/negative.json`
for this check, malformed output, a stalled guest and a truncated trace.
The suite also rejects 21 altered files and checks that omitting
`tile_changed.o` breaks the link. Corrupt copies never run.

**Assumptions.** The [audit](trust.md) assumes the specified AArch64
semantics, EL1h entry, identity mapping, 128 MiB of RAM starting at
`0x40000000`, stack top `0x40404000` and the 24 MHz PL011 at `0x09000000`.
Each status poll has a limit of 4,096 reads. A failing check takes the error
path. A successful static audit alone cannot demonstrate that a device
responds or that a machine booted.

The [message demo](views.md) uses its own entry and input reservation.
The [copy demo](regions.md) uses a third image with an independent loader
policy, an arena and guards. Each recipe audits the image it boots.
