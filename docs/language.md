# Writing a function

A source file contains one exported function. Use ASCII identifiers,
decimal integers and `//` comments. Put each declaration or binding on its
own line. Parameters and the return value are `u64`. A function takes one
to four arguments. The compiler rejects duplicate names and implicit
conversions between `bool` and `u64`.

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

The result is `1`. Changing the first argument to `57` skips the tile call.

## Boundaries

The frontend caps each source or contract at 1 MiB, a scalar expression
graph at 512 values, expression nesting at 64 and a closed graph at 64
units. The leaf allocator can run out of volatile registers. There is no
recursion, arbitrary memory access, inline assembly, general loop or SIMD
in this alpha. The [entry profile](system.md) adds a small set of bounded
machine operations. The [trust model](trust.md) describes proof limits.
