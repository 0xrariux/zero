# Porting a graph to ELF64

Use the same [typed sources](language.md) and JSON predicates across
targets. On the tested Mac the compiler invokes Clang through `xcrun`.
For an ARM64 Linux object, run these commands from the repository root.

```sh
cargo build --locked --release
Z=target/release/zero
D=$(mktemp -d target/elf.XXXXXXXX)
set -- examples/rules/range_fits.zero examples/rules/tile_changed.zero examples/rules/sample_event.zero
"$Z" compose check "$@" > "$D/types.json"
"$Z" compose emit linux "$D/obj" "$@" > "$D/emission.json"
"$Z" compose audit-objects linux "$D/obj" "$@" > "$D/objects.json"
```

## What changes at the boundary

Each little-endian AArch64 `ET_REL` object defines one function. ELF
symbols omit the Mach-O leading underscore. The first four unsigned
arguments travel in X0 through X3, the result in X0. The entry and
every call site require 16-byte stack alignment. A non-leaf saves live
values and the return address. Each direct `BL` in a relocatable object
has an `R_AARCH64_CALL26` record naming its callee.

Link the original objects and preserve symbols. For Linux,
[the build script](../scripts/embedded.sh) selects
`aarch64-unknown-linux-musl`, a static relocation model, static CRT and
the host's `rust-lld`. The resulting `ET_EXEC` has no runtime relocation
step for the Zero calls. `compose audit linux DIR IMAGE UNITS...` checks
the actual branch words, target symbols and body bytes against the
objects, accounting for call relocations. The demo also checks runtime
addresses, entry and program headers against the linked image.

The [bare metal recipe](system.md) uses `aarch64-none-elf` and `boot`.
It requires a closed image with one executable segment. A set of objects
built with `compose emit bare` alone has no boot contract. The reader
supports these narrow layouts. Dynamic linking, stripped images, arbitrary
ELF variants and other architectures are outside the supported profiles.
