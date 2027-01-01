# Zero · 0.16.0-alpha.1

Zero is a very low-level language for writing small ARM64 functions you can
call from Rust or use in a bare metal program. Give a yes-or-no function
a contract and Zero can verify the instructions in the **linked executable**
for every possible input. If you wrote `<` where you meant `<=`, the
verifier can show you the exact inputs that expose the mistake.

## Try a threshold check

Should a sensor flag an image tile when its score **equals** the threshold?
Run the same rule twice, first at the threshold and then one point below it.

### Build the command-line tool once

Start in the repository root with Rust and Cargo 1.100.0. Keep Cargo's
default `target` directory. The interpreter needs no ARM64 hardware or
emulator. The `--locked` flag uses the dependency versions in `Cargo.lock`.

```sh
cargo build --locked --release
```

### Run the rule

Imagine scoring two 16 × 16 tiles by summing the absolute differences
between corresponding 8-bit pixels. The highest possible score is
256 × 255 = 65,280. [`tile_changed`](examples/rules/tile_changed.zero)
takes a precomputed score followed by the threshold.

```sh
target/release/zero run examples/rules/tile_changed.zero 65280 65280
target/release/zero run examples/rules/tile_changed.zero 65279 65280
```

The function returns `1` (changed) at the threshold and `0` (unchanged)
one point below it. The interpreter prints the two values in order.

```text
1
0
```

Both commands exit with status `0`. The status tells you whether the
interpreter ran successfully.

Here is the entire function. It rejects a zero threshold and scores above
the maximum. The two annotations forbid stack use and cap the function at
20 instructions, including the return.

```zero
// SPDX-License-Identifier: GPL-3.0-only
@no_stack
@max_instructions(20)
export fn tile_changed(score: u64, threshold: u64) -> u64 {
    return if 0 < threshold && threshold <= score && score <= 65280 { 1 } else { 0 }
}
```

## Catch an off-by-one error in native code

The [contract](examples/rules/tile_changed.json) states the rule independently.
The answer must be `1` exactly when the threshold is positive and the
score lies between the threshold and 65,280 inclusive. Zero can check
every pair of unsigned 64-bit inputs, including values a sensor should
never produce.

On an Apple silicon Mac with Xcode Command Line Tools and Python 3.11 or
newer, run the native check from the same directory.

```sh
sh scripts/try.sh
```

The script checks the object file, links it into a [Rust caller](examples/rules/call.rs)
and checks the linked instructions. When the caller runs, it prints this line.

```text
Rust called tile_changed(65280, 65280) and got 1
```

Next the script changes `threshold <= score` to `threshold < score` in a
copy. The compiler faithfully translates that edit. The original contract
catches the lost equality case.

```text
Rejected strict comparison at (65280, 65280) · got 0, contract requires 1
```

The failed audit is expected, so the script exits successfully. Open
`refusal.json` in the directory it prints to inspect the counterexample.
The script never runs the altered object as native code.

## Where Zero fits

- **Calling native code from Rust.** Keep application state in Rust and
  [verify a small decision](docs/rust.md), such as whether a byte range
  fits in a buffer even when adding its offset and length would overflow.
- **Booting without an OS.** [Start a bare metal program in QEMU](docs/system.md)
  and check eight serial replies from one ELF written entirely in Zero.
- **Testing an embedded application.** [Run the ARM64 Linux consumer](docs/embedded.md)
  and see how Rust turns Zero's decisions into alerts on synthetic frames.

This alpha supports [scalar expressions and direct calls](docs/language.md)
plus a small set of boot operations. The [audit](docs/trust.md) covers the
selected Zero functions and, in the bare metal demo, the entire executable
segment. Rust, Linux and QEMU remain outside the proof.

See the [tested targets](docs/targets.md) and [ELF64 guide](docs/elf.md).
A full microkernel, a physical Raspberry Pi 5 deployment, camera capture
and MQTT are future work. The [earlier SIMD measurements](docs/performance.md)
describe a separate experiment.

## Contributing

The [contribution guide](CONTRIBUTING.md) explains how to run the tests and
what to include when proposing a change to the verifier.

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
