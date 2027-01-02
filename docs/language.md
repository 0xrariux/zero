# Zero language reference

In the profiles below a file defines one exported function. Use ASCII identifiers,
decimal integers and `//` comments. Put each declaration or binding on
its own line. The compiler rejects duplicate names and implicit conversions
between `bool` and `u64`.

| Function | Inputs | Interpreter output | Command |
| --- | --- | --- | --- |
| [Scalar](../examples/rules/range_fits.zero) | One to four `u64` values | `u64` | `run` |
| [Caller](../examples/rules/sample_event.zero) | Scalar arguments | `u64` and a call trace | `compose run` |
| [Record decoder](views.md) | `bytes` and an optional `u64` | Decision or `2` for truncation, plus a trace | `compose decode` |
| [Region function](regions.md) | Source or descriptor, grant and any offset and count | Status and final contents of the allocation | `compose transfer` |

All four functions return a single `u64`. The interpreter adds the trace
or final bytes to the displayed result where applicable. A valid refusal
is a successful command. Invalid input makes the command exit with status
1 and a diagnostic on standard error.

## Pure leaves

```zero
// SPDX-License-Identifier: GPL-3.0-only
@no_stack
@max_instructions(16)
export fn range_fits(offset: u64, length: u64, capacity: u64) -> u64 {
    return if offset <= capacity && length <= capacity - offset { 1 } else { 0 }
}
```

The [contract](../examples/rules/range_fits.json) asks whether the
mathematical sum of the offset and length fits. Checking the offset before
subtracting avoids accepting a wrapped sum near the end of the address space.

- Bind intermediate expressions with `let name = expression`. Bindings are
  immutable and evaluated in order. Parentheses group expressions.
- In decreasing precedence, use `<<` with a literal shift from 0 to 63,
  then `+` and `-`, unsigned comparisons (`< <= == != >= >`), then `&&`.
  Arithmetic wraps modulo 2⁶⁴. Comparisons produce booleans.
- `if condition { a } else { b }` needs a boolean condition and arms of the
  same type. The interpreter evaluates only the selected arm and short-circuits
  `&&`. Native code can evaluate both sides of pure, total operations.
- `@no_stack` forbids stack use. `@max_instructions(n)` bounds the static
  instruction count including the return. Neither measures elapsed time.

## Direct calls

[The sample caller](../examples/rules/sample_event.zero) imports signatures,
binds the result of `range_fits(offset, 8, capacity)` and calls `tile_changed`
only if the range fits. Its operands can be parameters, prior bindings or
literals. A caller can bind up to 24 calls and return an operand or a call,
optionally choosing between two arms with `==` or `!=`. Calls use a fixed
frame and exclude `@no_stack`. Supply all definitions to `compose`. Each leaf
needs a JSON file with the same stem for the audit.

```sh
cargo build --locked --release
target/release/zero compose run sample_event 56 64 5120 5120 -- \
  examples/rules/sample_event.zero examples/rules/range_fits.zero examples/rules/tile_changed.zero
```

Read `result` and `trace` in the JSON output. At offset 56 the result is
`1` and the trace ends with `tile_changed`. Change only the offset to `57`.
Eight bytes no longer fit, so the result is `0` and the trace ends with
`range_fits`. If a symbol is unresolved, supply its source after `--`.

## Read-only records

[The message decoder](../examples/views/check_message.zero) declares one
file-local structure. `size` and `align` are bytes. Specify `little` and
one to six fields, one per line. Each field has a unique name, a type
(`u16`, `u32` or `u64`) and an explicit byte offset after `@`. The record
size is in 1..4095 inclusive. Alignment is 2, 4 or 8, divides the size and
covers every field's natural alignment. Offsets must be multiples of the
field widths. Ranges must be disjoint and fit entirely inside the record.
Uncovered intervals are padding. Declaration order can differ from memory
order.

A view function imports one scalar function. Its only binding has the
form `return if let r = read(Type, input) { ... } else { 2 }`. The type
fixes the required length before any read. Only the successful arm can
refer to `r.field`. It loads the fields exactly once, widens them unsigned
to `u64` and returns the imported call's result. The call accepts named
fields and the optional scalar, which must be used if declared. An optional
inner `if` tests distinct fields for equality with constants in 0..4095,
joined with `&&`. Its `else { 0 }` skips the call. There is no aggregate
argument, pointer arithmetic, write operation or escaping reference.

Use `zero inspect FILE.zero` for offsets, widths and holes. `check` validates
the local declaration and body. `compose check` also resolves signatures
and the entire call graph. See [running and auditing views](views.md).

## Checked writes

A `region fn` returns a `u64` and ends in a single
`return copy_checked(source, target, offset, count, limit) else status`.
The fifth operand is a static byte bound in 1..4095. The compiler emits
the same checked byte loop inline for all three forms.

- `(bytes, grant, u64, u64)` takes an offset and count. An optional
  `let band = restrict(target, start, width)` replaces the target. Both
  constants are unsigned and their sum must fit in 12 bits. The entire
  band must fit at run time, even on a zero-length request.
- `(bytes, bytes, grant)` validates the first input with
  `let m = validate(decoder, descriptor, extent(target))`. The payload
  comes from the second input. Both offset and count name validated fields.
- `(bytes, grant)` uses `let s = validate(decoder, descriptor)`.
  `bytes_of(s.field)` selects the exact field and the literal count must
  equal its width. The offset comes from the same record.

Validation imports a view by name. Only a result of 1 enables the binding.
Other results return immediately. The copy refusal status is 0, with 3
also available to the field form. An optional first line `@byte_register(14)`
selects a volatile scratch register in 11..15. The default is 11. Changing
the register leaves the contract unchanged.
There is no grant constructor, coercion from `bytes`, general store or
return of a view. Only the current binding is usable, within this function.
Use `compose check` to resolve field names and validator signatures.

A trusted boot entry can declare `policy fn name(bytes, bytes, grant) -> u64`.
Its zero-argument invocation obtains all three operands from the checked
[loader reservation](regions.md). The policy has a fixed layout independent
of the function name and record contents.

## Static modules

The [module guide](modules.md) describes the manifest and interface.
`return call name(source, grant, offset, count, limit) else status`
delegates to a qualified transfer import. The last operand checks the
declared static limit. Only the four logical arguments cross the ABI.
A direct provider can use `copy_checked_reverse` to visit its bytes
in decreasing order. Both primitives remain local to the function that
uses them. `compose` rejects unresolved module calls.

## Boundaries

The frontend caps each source or contract at 1 MiB, a scalar expression
graph at 512 values, expression nesting at 64 and a closed graph at 64
units. The leaf allocator can run out of volatile registers. There is no
recursion, arbitrary memory access, inline assembly, general loop or SIMD
in the RAM profiles. The separate [system language](system-language.md)
supports multiple functions, register locals and explicit control flow
through the `system` commands. The [entry profile](system.md) adds a small set of bounded
machine operations. The [trust model](trust.md) describes proof limits.
