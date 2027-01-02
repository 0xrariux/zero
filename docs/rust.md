# Call an ARM64 function from Rust

Use a small decision you can check independently. This example calls
`tile_changed` from Rust and checks that the linked instructions keep the
equality case at the threshold.

For the native example, use an Apple silicon Mac with the Xcode Command
Line Tools, Rust 1.100.0 and Python 3.11 or newer. From the repository
root, `sh scripts/try.sh` builds the caller, audits it, runs it and
checks a deliberately wrong edit. Look for `Rust called tile_changed(65280, 65280) and got 1`.
The steps below let you inspect each stage separately.

## Try the threshold in the interpreter

The interpreter only needs Rust and Cargo 1.100.0.

The sensor compares the sum of absolute differences between two 16 × 16
tiles of 8-bit pixels. The largest possible score is 256 × 255 = 65,280.
The [function](../examples/rules/tile_changed.zero) takes the score and
threshold. It uses no stack and has a budget of 20 instructions.

```zero
// SPDX-License-Identifier: GPL-3.0-only
@no_stack
@max_instructions(20)
export fn tile_changed(score: u64, threshold: u64) -> u64 {
    return if 0 < threshold && threshold <= score && score <= 65280 { 1 } else { 0 }
}
```

```sh
cargo build --locked --release
target/release/zero run examples/rules/tile_changed.zero 65280 65280
target/release/zero run examples/rules/tile_changed.zero 65279 65280
```

The first command after the build prints `1` at equality. The next prints
`0` one point below it. Both commands exit successfully. In `scripts/try.sh`
the original [contract](../examples/rules/tile_changed.json) also catches
an edit from `<=` to `<` at `(65280, 65280)`. Inspect `refusal.json` in the
directory printed by the script. The changed object is never executed.

## Link one function on Apple silicon

The compiler emits a Mach-O object and a Rust binding beside it. The
[example caller](../examples/rules/call.rs) includes that binding via
`ZERO_BINDING`. Its Rust wrapper passes two `u64` arguments to the C ABI
symbol `tile_changed` and returns the `u64` result. Mach-O spells the
external symbol `_tile_changed`.

```sh
set -eu
cargo build --locked --release
Z=target/release/zero
D=$(mktemp -d target/rust.XXXXXXXX)
S=examples/rules/tile_changed
"$Z" emit-object "$S.zero" -o "$D/tile.o"
"$Z" audit-rule "$D/tile.o" --spec "$S.zero" --contract "$S.json" --json > "$D/object.json"
export ZERO_BINDING="$PWD/$D/tile.rs"
rustc --edition 2024 -Dwarnings -O examples/rules/call.rs -Clink-arg="$D/tile.o" -o "$D/call"
"$Z" audit-rule "$D/call" --spec "$S.zero" --contract "$S.json" --caller _check_tile --json > "$D/linked.json"
"$D/call"
```

The result at `(65280, 65280)` is `1`. The optional caller check requires the
first instruction of `_check_tile` to branch straight to the audited body,
preserving arguments, LR and SP. If this check fails, verify that
`ZERO_BINDING` and the object both come from the same build directory.
Check the compiler version and optimization flags. A different optimizer
may generate a call sequence the verifier cannot recognize.
Inspect the new branch before running the caller.

## Change the function

Edit a copy in a fresh directory, rebuild the binding and object, and link
exactly that object. The generated wrapper relies on this symbol and
signature matching. Keep the independent contract fixed to check that an
edit preserves intent. Run the linked audit again before execution.

For multiple objects use [the sensor](../examples/rules/sensor.rs) and
[its build script](../scripts/embedded.sh). The script links three exports
and reopens their definitions in the consumer. `macos` selects a native
Mach-O run. The [Linux demo](embedded.md) uses static ELF64 instead. Rust
owns the surrounding application and all interactions with its environment.

## What goes into your program

The assembler builds each object from instructions emitted for the source
function. The compiler does not link a Zero runtime or the verifier into
that object. The bare metal example links four objects built from the
project's own Zero examples, including its entry code. The Linux demo
also links the example Rust consumer and its Rust and musl dependencies.

For a single Mach-O leaf, `emit-object` also writes a separate Rust file.
It copies declarations and wrapper code from the compiler's
[binding template](../src/rule/emit.rs). The example caller includes that
file at compile time. The sensor instead declares the functions directly.

Zero's examples and template are distributed under `GPL-3.0-only`.
Review any covered code you copy or incorporate before distribution.
Zero grants no linking exception. For an independently written microkernel
or firmware, choose a license for your own code and document any shared
code and its terms separately.
