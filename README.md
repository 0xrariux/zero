# Zero · 0.16.0-alpha.1

Zero is a very low-level language for verifiable native functions. Write an
`export fn`, give it a contract and check the AArch64 instructions that reach
the executable. Call the function from Rust or import it into a standalone
Zero entry point.

This alpha supports scalar functions, direct calls and a small set of boot
operations. It runs on Apple silicon and in two QEMU guests, one running
ARM64 Linux and one booting a bare metal program. The audit covers the
specified Zero functions and, for the bare metal demo, the full executable
segment. The Rust host, Linux and QEMU are outside the proof.

## Try a boundary case

A 16 × 16 tile can score at most 65,280. Should a score exactly at the
threshold count as a change? [This function](examples/rules/tile_changed.zero)
says yes when the threshold is positive.

```zero
// SPDX-License-Identifier: GPL-3.0-only
@no_stack
@max_instructions(20)
export fn tile_changed(score: u64, threshold: u64) -> u64 {
    return if 0 < threshold && threshold <= score && score <= 65280 { 1 } else { 0 }
}
```

From the repository root, use Rust and Cargo 1.100.0. The interpreter prints `1`.

```sh
cargo build --locked --release
target/release/zero run examples/rules/tile_changed.zero 65280 65280
```

For the native test, use an Apple silicon Mac with Xcode Command Line Tools
and Python 3.11 or newer. Keep Cargo's default `target` directory.

```sh
sh scripts/try.sh
```

Rust gets `1`. The script audits the object and the linked code, then changes
`threshold <= score` to `threshold < score` in a copy. The compiler faithfully
translates the edit. The [contract](examples/rules/tile_changed.json) rejects it
at `(65280, 65280)` because the result is now `0`. Inspect `refusal.json` in the
directory printed by the script.

## Run a demo

- [Boot a bare metal program](docs/system.md) and check eight serial replies from one ELF.
- [Run a Linux consumer](docs/embedded.md) and find the two alerts in 13 synthetic frames.

The [target matrix](docs/targets.md) separates native and emulated runs.
A microkernel, deployment on a Raspberry Pi 5, camera input and MQTT are
future work. The earlier SIMD experiments are outside this alpha.

Start with the [language](docs/language.md), [Rust integration](docs/rust.md) or
[ELF64 port](docs/elf.md). Read the [trust model](docs/trust.md) before relying
on a result. [Performance notes](docs/performance.md) and
[contribution guide](CONTRIBUTING.md) cover the project in more detail.

## License

Zero is licensed under the GNU General Public License, version 3 only
(`GPL-3.0-only`). See [COPYING](COPYING).

You can use, modify and sell Zero. If you distribute a modified version,
you must preserve the same freedoms under the GPL. If you distribute
covered binaries, you must also make the corresponding source available
as required by the license.

Using the Zero compiler does not by itself place your own programs under
the GPL. If you include code from Zero, check its license. This matters
when you reuse the examples or the [generated Rust adapter](docs/rust.md).
