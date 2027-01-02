<p align="center">
  <img src="assets/brand/zero.png" width="96" alt="">
</p>

# Zero

Zero is a low-level language for ARM64. Describe which bytes a function
can read or write, then check the instructions in the linked executable.
You can [call Zero from Rust](docs/rust.md) or
[boot a single-core microkernel in QEMU](docs/kernel.md).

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

[Audit the linked copy](docs/regions.md) to catch a forbidden write even
when the function restores the byte before returning. The caller must
report real buffer lengths and keep the inputs stable.

## Boot the experimental microkernel

With Apple silicon and QEMU, run `sh scripts/lab.sh stage 25`. Two clients
ask a third user task to update separate documents. A loses its right and
restarts. Check that B can still write.

Run `sh scripts/alerts.sh` to see a detector find two alerts while the
journal receives only the first. The [walkthrough](docs/kernel.md) gives
the prerequisites, trace checks and limits. You can also run the earlier
[timer sensor](docs/timer.md) with `sh scripts/tick.sh`.

## Next steps

- [Define a binary record](docs/views.md) and catch a missing final byte.
- [Write a copy routine](docs/regions.md) that can modify only part of a buffer.
- [Swap a copy loop at link time](docs/modules.md) and reuse both caller objects.
- [Call Zero from Rust](docs/rust.md) on Apple silicon.
- [Choose a native or emulated target](docs/targets.md) and check its prerequisites.

See [the language reference](docs/language.md) and
[what changed in 0.25.0-alpha.4](docs/alpha-4.md).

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
