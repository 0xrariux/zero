# Read a bounded ARM64 record

A packet may end one byte early even when a larger buffer still holds
the missing byte. Give the decoder the **available length** so it can
reject a short record before touching the first field.

## Check the layout and decode a record

Start in the repository root with Rust 1.100.0 and Python 3.11 or newer
with assertions enabled. The quick check compares the interpreted decoders
with an [independent byte oracle](../examples/views/oracle.py). It needs
no emulator.

```sh
sh scripts/views.sh quick
target/release/zero inspect examples/views/check_message.zero
```

`inspect` reports byte size, alignment, byte order, field offsets and
widths, plus `[offset, length]` holes. In [MessageV1](../examples/views/check_message.zero),
check that `length` occupies four bytes at offset 8.

`compose decode` takes one input per line. Supply the available byte count
in decimal, the full allocation in hex (`-` for empty) and any scalar
declared by the decoder. The `64` below is the capacity passed to the
message decoder. The sample reads its capacity from the record.

The final byte in each allocation is zero. Keep it in memory and shorten
only the length that the caller passes to the decoder.

```sh
cargo build --locked --release
m=38000000000000000800000001000000
s=3800000000000000400000000000000000140000000000000014000000000000
printf '%s\n' "16 $m 64" "15 $m 64" |
  target/release/zero compose decode check_message -- examples/views/check_message.zero examples/rules/range_fits.zero
printf '%s\n' "32 $s" "31 $s" |
  target/release/zero compose decode check_sample -- examples/views/check_sample.zero examples/rules/sample_event.zero examples/rules/range_fits.zero examples/rules/tile_changed.zero
```

Each line of JSON contains a `result` and a call `trace`. Each pair
returns `1` then `2`. Only the decoder appears in the short trace. The
command exits with status 0 for both results. A `length exceeds allocation`
error means the first number is larger than the supplied byte string.
Keep the full hex string and change just the length to model truncation.

The linked audit checks that the short path has no descriptor reads or
calls. In `audit.json`, look at `linked.check_message.proof.paths[0]`
and `linked.check_sample.proof.paths[0]`. Both should have empty `reads`
and `calls` arrays and a `return` value of 2.

## Reproduce the linked runs

Follow the [Apple and QEMU setup](system.md) and [Linux setup](embedded.md)
for the emulator, pinned kernel and musl target. Each command creates a
fresh directory below `target/` with an audit and execution evidence.

| Run | Command |
| --- | --- |
| Apple silicon, both decoders | `sh scripts/views.sh macos` |
| ARM64 Linux guest on the Mac | `KERNEL="${KERNEL:-$(sh scripts/kernel.sh)}" sh scripts/views.sh emulated` |
| Native ARM64 Linux CI equivalent | `sh scripts/views.sh native` |
| Bare metal messages under QEMU | `sh scripts/messages.sh` |
| Independent layout on the Mac | `sh scripts/padding.sh` |

| Record | Complete | Same bytes, one fewer available |
| --- | --- | --- |
| [MessageV1](../examples/views/check_message.zero), capacity 64 | 16 bytes, `ACCEPTED` | 15 bytes, `TRUNCATED` |
| [SampleV1](../examples/views/check_sample.zero), score and threshold 5,120 | 32 bytes, active | 31 bytes, `TRUNCATED` |

Both final bytes are zero. Supplying a zero for missing data would mask the
error. The [Rust adapter](../examples/views/consumer.rs) matches `0`, `1`
and `2` separately. A truncation is an error and cannot trigger an alert.
The harness supplies the scores. It checks all 53,248 decisions and the
[shared transition](../examples/rules/transition.rs) at every frame.
Only frames 6 and 13 raise alerts. No pixel processing occurs.

## Caller obligations

X0 and X1 carry the base and available byte count. X2 carries the optional
independent scalar. For a nonempty prefix the caller supplies an aligned,
stable, readable interval of ordinary RAM with no address wrap, disjoint
from the writable stack. Empty inputs need no dereferenceable base.
The examples require 8-byte alignment. The adapter checks the slice address
and derives the count from its length. It never forms a full record reference.
Memory-mapped devices are excluded. Capacity fields cannot enlarge the view.

The tests cover every length from 0 to 40, longer suffixes, extreme values,
seeded cases and misaligned subslices. Aligned lengths can end exactly at
a guard page. A guard cannot detect a read past a logical prefix that still
lies in mapped RAM. See the [path proof](trust.md) and the
[unexecuted mutations](../tests/view_faults.py).

## Read the bare metal trace

The [entry](../examples/views/start.zero) reads two little-endian `u64`
metadata words at `0x40600000` (available) and `0x40600008` (capacity).
For an imported `bytes` parameter the entry supplies the length. The
generated entry checks it against 48 before forming a base at `0x40600010`.
The reserved block ends at `0x40600040` exclusive. Oversized metadata
reaches the error wait without a view or serial output.

A complete message requires kind 1, flags 0 and a fitting range, including
an empty range at the end. This checks geometry only. There is no payload
access, identity check, authorization or isolation. `choose8` selects each
status byte by result (0, 1, 2, defaulting to the first choice). The host
checks the entire right-aligned status, ` END` and LF, every traced PC,
the terminal registers and RAM before and after each boot. Truncated traces
must fail. The same ELF is audited again after all eleven trials. The 432
instructions in this build include length checks and serial selection.
The [original image](system.md) retains its separate 407 instructions.

## Add a different layout

Write one [source](../examples/views/check_span.zero) using the
[view grammar](language.md) and a sibling [JSON contract](../examples/views/check_span.json).
List fields in ascending offset order as `[name, offset, width]` in bytes,
the field tests in evaluation order and the callee arguments in ABI order.
`$arg` denotes the external scalar. Pin each reachable scalar source with
`shasum -a 256`. Keep the corresponding leaf contracts beside those sources.
The following command links a closed graph for inspection with no entry
point. Supply all dependencies explicitly.

```sh
cargo build --locked --release
D=$(mktemp -d target/layout.XXXXXXXX)
sh scripts/audit-views.sh "$D/graph" examples/views/check_span.zero examples/rules/range_fits.zero
```

Inspect `$D/graph/audit.json`. The padding experiment varies all three gaps,
then checks that adding an unused read of bytes 2 and 3 fails the access
proof even though the arithmetic still agrees. The [checked copy](regions.md) reuses the message
and sample validators and adds an independent write grant and a proof of
the payload access history.
