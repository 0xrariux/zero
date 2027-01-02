<p align="center">
  <img src="assets/brand/zero.png" width="96" alt="">
</p>

# Zero

Zero is a very low-level language for systems programmers who write small
native ARM64 functions and call them from Rust. You describe what a function
may read, write and return, then check the instructions in the linked
executable against that contract. For a copy routine, Zero can catch a
forbidden write even if the routine restores the original byte before returning.

## Copy eight bytes at offset 56

Keep the buffer the same size and reduce the caller's write permission by
one byte. Will the copy still fit?

Here is [`copy_checked.zero`](examples/regions/copy_checked.zero). The `64`
in the function caps the number of bytes per copy. The `grant` tells the
function which bytes the caller allows it to write.

```zero
// SPDX-License-Identifier: GPL-3.0-only
region fn copy_checked(src: bytes, dst: grant, offset: u64, n: u64) -> u64 {
    return copy_checked(src, dst, offset, n, 64) else 0
}
```

### Run the example

Start in the repository root with a POSIX shell and Rust and Cargo 1.100.0.
Keep Cargo's default `target` directory. The [script](scripts/copy.sh)
builds Zero on first use and may download the locked dependencies. The
interpreter runs on your development machine without ARM64 hardware or QEMU.

Pass the eight source bytes as 16 lowercase hex digits. Each destination
byte starts at `a5`.

```sh
sh scripts/copy.sh 0011223380feff00
```

The script prints the write grant, the function's return value and the
eight destination bytes after each call.

```text
64 bytes  1  0011223380feff00
63 bytes  0  a5a5a5a5a5a5a5a5
0 bytes   0  a5a5a5a5a5a5a5a5
absent    0  a5a5a5a5a5a5a5a5
```

The first two calls differ only in the grant's width. The copy needs bytes
56 through 63. A 63-byte grant ends at byte 62, so the function returns
`0` and leaves the whole buffer unchanged. The script checks all 128 bytes
after each call. It exits with status `0` when every result matches,
including the expected refusals.

Try changing the last input byte from `00` to `01`. Only the first row's
destination changes, to `0011223380feff01`.

## What does the audit add?

The interpreter shows the final state. To check **which bytes the ARM64
instructions can touch** on each modeled path, [audit the linked copy](docs/regions.md).
The guide shows how a write followed by a restore fails that check.

Use Zero for small routines with precise rules. For example, a Rust
packet parser can pass a header to a Zero decoder and grant write access
to just one field in an output buffer. The caller must report real
buffer lengths and keep inputs stable. The audit covers the selected
ARM64 code. The surrounding application and operating system remain
outside the [proof](docs/trust.md).

## Run an ARM64 timer

On Apple silicon with QEMU, [boot a sensor written in Zero](docs/timer.md)
with `sh scripts/tick.sh`. A timer interrupt delivers each sample. Change
the threshold in [one function](systems/decision.zero) and run it again.

## Next steps

- [Define a binary record](docs/views.md) and catch a missing final byte.
- [Write a copy routine](docs/regions.md) that can modify only part of a buffer.
- [Swap a copy loop at link time](docs/modules.md) and reuse both caller objects.
- [Call Zero from Rust](docs/rust.md) on Apple silicon.
- [Choose a native or emulated target](docs/targets.md) and check its prerequisites.

See [the language reference](docs/language.md) and
[what changed in 0.22.0-alpha.3](docs/alpha-3.md).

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
