# Calling Zero from Rust

On an Apple silicon Mac, install the Xcode Command Line Tools, Rust 1.100.0
and Python 3.11 or newer. From the repository root, `sh scripts/try.sh`
runs this example and checks a deliberately wrong edit.

## Link one function

The compiler emits a Mach-O object and a Rust binding beside it. The
[example caller](../examples/rules/call.rs) includes that binding via
`ZERO_BINDING`. Its Rust wrapper passes two `u64` arguments to the C ABI
symbol `tile_changed` and returns the `u64` result. Mach-O spells the
external symbol `_tile_changed`.

```sh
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
preserving arguments, LR and SP. A different optimizer may choose a different
sequence and fail this narrow check.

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
