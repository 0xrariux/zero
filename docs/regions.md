# Check every byte of a bounded copy

The [README example](../README.md) asks for eight bytes at offset 56.
The caller owns 128 bytes and grants permission to write from byte 32.
That puts the requested write at bytes 88 through 95 of the allocation.

| Grant | Return value | Bytes 88 through 95 | Payload loads / data stores |
| --- | --- | --- | --- |
| 64 bytes | `1` | `00 11 22 33 80 fe ff 00` | 8 / 8 |
| 63 bytes | `0` | `a5 a5 a5 a5 a5 a5 a5 a5` | 0 / 0 |
| 0 bytes or absent | `0` | `a5 a5 a5 a5 a5 a5 a5 a5` | 0 / 0 |

The interpreter lets you inspect the result and final bytes. The linked
audit checks the accesses in the last column. A [message](../examples/regions/copy_message.zero)
can request the same copy. If the descriptor is short, that function
returns `2` before reading any field.

## Try it locally

Use Rust 1.100.0 and Python 3.11+ with assertions enabled. Run from the
repository root with the default Cargo target directory. This first check
uses the interpreter and the [independent oracle](../examples/regions/annex.py).

```sh
sh scripts/regions.sh quick
```

For a smaller example, put the source `11 22` and destination `a5 a5`
in one four-byte allocation. Each line for `compose transfer` contains
the following space-separated fields.

| Field | First line | Meaning |
| --- | --- | --- |
| Arena | `1122a5a5` | Initial bytes, two hex digits each |
| Source start and size | `0 2` | Protect both source bytes |
| Destination start and width | `2 2` | Allow writes to bytes 2 and 3 |
| Presence | `1` | Only 1 enables the grant |
| Offset and count | `0 2` | Copy two bytes at the start of the grant |

```sh
cargo build --locked --release
printf '%s\n' '1122a5a5 0 2 2 2 1 0 2' '1122a5a5 0 2 2 1 1 0 2' |
  target/release/zero compose transfer copy_checked -- examples/regions/copy_checked.zero
```

The first line prints `1 11221122`. Reducing the width to 1 prints
`0 1122a5a5`. The interpreter exits successfully for both. If it reports
`window exceeds real allocation`, check the source and destination against
the number of **bytes** in the hex string. A width of 3 at byte 2 would
claim memory outside this four-byte arena and the command would exit with 1.

For the descriptor forms replace offset and count by one hexadecimal
descriptor. Use `-` for an empty byte string and `0 0` for the separate
source window of a sample. Pass every source in the graph after `--`.
The [driver](../scripts/regions.sh) lists them.

## Reproduce the linked runs

Follow the [Apple and QEMU](system.md) and [ARM64 Linux](embedded.md)
setup, including the musl target and matching kernel. Set `QEMU` and
`KERNEL` if using cached paths. Run these commands on Apple silicon.

```sh
set -e
sh scripts/regions.sh macos
KERNEL="${KERNEL:-$(sh scripts/kernel.sh)}" sh scripts/regions.sh emulated
sh scripts/region-boot.sh
sh scripts/band.sh
```

On native Linux ARM64 with Clang and the musl target use
`sh scripts/regions.sh native`. See the [CI workflow](../.github/workflows/check.yml)
for the earlier suites and [local checks](../CONTRIBUTING.md) for Cargo.

Each run prints a fresh directory under `target/`. Check `counts.json`,
`objects.json`, `audit.json`, `run.log` and `reopened.json` in the linked
consumer runs. The [comparison](../examples/regions/verify.py) checks all
bytes of 190,234 arenas per engine. This includes two enumerations of 94,500
cases each, one through the message and one through the primitive. Both
use all 45 windows of an eight-byte arena for each side, offset 0 through
width + 1 and count 0 through 9. The 20 fixed examples, boundary tests,
seed 180023 and sample injections supplement these cases. A single process
per linked target calls Zero for every case, including overlaps. Repeated
identical observations are compressed losslessly on the serial link.

Look for `BOUNDARY` in `run.log` for eight additional calls outside that
count. The caller resets the same 128-byte arena before each call. The
direct (`D`) and message (`M`) forms each get widths 64, 63 and 0 with
the flag set, then width 64 with the flag cleared. Each row gives the
form, width, flag, result and entire final arena. Only the first pair
changes bytes 88 through 95.

## What the caller provides

In the [region grammar](language.md), `bytes` is a read-only window.
Only the caller provides a `grant`. A record can select an offset and
count but it cannot create, extend or enable a grant. All arguments below
occupy successive 64-bit registers starting at X0. The status returns in X0.

| Function | Registers in order | Maximum stack including callees |
| --- | --- | --- |
| [copy_checked](../examples/regions/copy_checked.zero) | s, r, d, w, present, offset, n | 0 bytes |
| [copy_message](../examples/regions/copy_message.zero) | descriptor, available, s, r, d, w, present | 80 bytes |
| [record_sample](../examples/regions/record_sample.zero) | descriptor, available, d, w, present | 144 bytes |
| [write_band](../examples/regions/write_band.zero) | s, r, d, w, present, offset, n | 0 bytes |

Only `present == 1` authorizes writes. The [Rust adapter](../examples/regions/adapter.rs)
represents `None` by a null destination, zero width and zero flag. A caller
can also clear the flag while retaining the base and width. A present,
empty grant differs from an absent grant. For distinct slices Rust supplies
the extents. For potentially overlapping windows the adapter takes one
mutable arena, checks both coordinate pairs and derives two raw pointers
from its base. It creates no overlapping Rust borrows.

Use ordinary RAM, untagged addresses, real readable source and writable
granted extents, and representable exclusive ends. Different virtual
addresses must not alias the same physical bytes. Byte windows need no
alignment. Keep the whole descriptor separate from payload and destination,
8-byte aligned when nonempty, and stable throughout the call. Supply a
valid return address and a private, 16-byte aligned stack disjoint from
all windows and code. The source must stay stable. Writes are exclusive.
No concurrent changes, interfering DMA or interrupt handlers, MMIO through
these views or mid-call revocation are permitted. Grants can change between
calls. The boot console has its own device model.

The [proof](trust.md) covers architectural effects on normal execution.
For example, a native caller could lie about the length of a 16-byte
allocation by advertising 64 bytes. Zero cannot discover that lie.
There is no MMU isolation, cross-core atomicity, crash recovery or
speculative execution guarantee. A reset during a successful copy could
leave a prefix written.

## What gets copied

The [reference profile](../examples/regions/copy_checked.json) protects
all of `S = [s,s+r)`. A grant covers `[d,d+w)`. First check presence and
any static restriction, then `n <= limit`, `n <= r` and `offset <= w`
before testing `n <= w - offset`. Zero length now succeeds, even at the
end, with no transfer. For positive lengths form `p = d + offset`.
The write interval `W = [p,p+n)` must satisfy `p >= s+r` or `p+n <= s`.
This permits adjacency and overlapping parent windows while protecting
even the unused suffix of S. Failure returns 0 in the direct form.

- [MessageV1](../examples/views/check_message.zero) checks 16 available
  bytes before loading offset (u64 at 0), length (u32 at 8), kind (u16 at
  12) and flags (u16 at 14), all little-endian. The validator requires
  kind 1, flags 0 and a fitting range using the actual granted width.
  Its result 2 or 0 returns immediately. On 1 the caller reloads the same
  stable fields at 0 and 8 with unsigned extension. Copying succeeds only
  with a present grant, a disjoint write interval and at most 64 bytes.
- [SampleV1](../examples/views/check_sample.zero) requires 32 bytes.
  The original validator returns 2 for truncation and 0 for an inactive
  or invalid sample. On 1 the copy uses the eight bytes at descriptor
  offset 16 as its source. The declared capacity cannot enlarge the grant.
  With offset 56, declared capacity 64 and score and threshold 5,120, a
  64-byte grant yields 1 and `00 14 00 00 00 00 00 00`. A 63-byte grant
  yields 3 with no write. The [consumer](../examples/regions/consumer.rs)
  counts each status separately. Only successful records enter the frame
  tracker. Check all 53,248 decisions and slots and alerts on frames 6 and
  13. The injected denials run separately.

## Read the access proof

Inspect `linked.copy_message.proof`. The [checker](../src/rule/chain/region_proof.rs)
matches the separate contract, validator source digest, call relocation or
resolved target, argument saves and reloads, field widths and branch
destinations. It checks every word in the object and again after linking.
The guards dominate the only transfer loop. On rejection and zero length,
any descriptor reads, validator calls and bounded private stack effects
are accounted for separately from the empty payload history.

At index `i` the first `i` destination bytes equal the initial source
prefix. All other data, including the source and remaining suffix, is
unchanged. Exactly `i` ordered load/store pairs have occurred. The decoded
`LDRB` and `STRB` use the same index and value register. No destination
load occurs. The step advances by one, and `B.LO` repeats exactly while
the new index is below `n`. The variant `n - i` decreases to zero. The
checker covers each possible prefix up to the static limit with symbolic
bases and contents. Equal input and destination bytes still require a store.

The [fault suite](../tests/region_faults.py) edits unexecuted copies.
In `mutations/write-restore-copy_message.json` the overlap path saves
the first destination byte, writes zero and restores the byte before
returning 0. `result`, `final_state` and `abi` remain proved. `access`
and provenance are refuted. Unsupported instructions instead leave the
proof incomplete. Both fail certification. Rebuilding with W14 as the
byte register passes with the same contract.

## Check the standalone image

The [entry](../examples/regions/start.zero) and three dependencies account
for all 503 instructions, with 176 bytes of stack including callees.
The trusted loader provides a 240-byte reservation at `0x40600000`.

| Byte range | Contents |
| --- | --- |
| [0,48) | Six little-endian u64 words for available, s, r, d, w, present |
| [48,80) | Descriptor storage |
| [80,96) | Leading guard |
| [96,224) | Arena, with s and d relative to its start |
| [224,240) | Trailing guard |

The entry checks available against 32, the flag against 1 and both
windows against 128 before constructing addresses. Invalid policy reaches
the error wait without serial output. The [host](../examples/regions/boot.py)
compares all 240 bytes before and after each boot, checks the serial
status, executed PCs and terminal state, then reaudits the same ELF.
In `results.json` compare the first three boots. The eight stores at
arena offsets 88 through 95 disappear when width drops to 63 or the
flag clears. Counts come from matching the executed path against the
decoded instructions. RAM snapshots alone cannot rule out a restored write.

## Replace the loop

The examples above emit a local loop in each region function. The
[static module experiment](modules.md) puts the loop in a separate object,
retains the original validators and checks both real calls after linking.

## Try a smaller grant

The [band contract](../examples/regions/write_band.json) changes the limit
to 12 and restricts the parent to `[5,22)`. Offset 5 and count 12 fit
exactly in that 17-byte band. Offset 6 with the same count fails. Even
offset 0 with count 13 fails. A parent shorter than 22 cannot supply the
band. To compile and audit just that source and contract, run the following.

```sh
cargo build --locked --release
D=$(mktemp -d target/region.XXXXXXXX)
sh scripts/audit-views.sh "$D/graph" examples/regions/write_band.zero
```

The resulting ELF is for inspection only. The separate `band.sh` check
also links a Mac caller and compares all bytes of 9,120 cases per engine,
including the neighbors of the restricted window.

## Write your own copy function

Use Rust 1.100.0 via rustup with `rust-lld` and Clang with AArch64 support.
On a Mac install the Xcode Command Line Tools. Start in the repository root.

Suppose a packet carries a four-byte tag. Reserve byte 0 of the caller's
grant and allow the function to write only the next six bytes. A four-byte
tag at offset 2 fits exactly in that band. Offset 3 would cross its end.

The following commands create a new source and a separate contract in a
temporary directory. The function name and both file stems match. In the
contract, `restrict` is `[start, width]` and `limit` is the maximum copy
length. Here the source starts at 0 and the parent grant starts at 4.

```sh
set -eu
cargo build --locked --release
D=$(mktemp -d target/tag.XXXXXXXX)
cat > "$D/write_tag.zero" <<'ZERO'
// SPDX-License-Identifier: GPL-3.0-only
region fn write_tag(src: bytes, dst: grant, offset: u64, n: u64) -> u64 {
    let band = restrict(dst, 1, 6)
    return copy_checked(src, band, offset, n, 4) else 0
}
ZERO
cat > "$D/write_tag.json" <<'JSON'
{
  "profile": "disjoint-prefix/1", "limit": 4, "restrict": [1, 6], "refusal": 0,
  "validate": null, "validator_sha256": null,
  "offset": null, "count": null, "field_source": null
}
JSON
arena=11223344a5a5a5a5a5a5a5a5
printf '%s\n' "$arena 0 4 4 8 1 2 4" "$arena 0 4 4 8 1 3 4" |
  target/release/zero compose transfer write_tag -- "$D/write_tag.zero"
sh scripts/audit-views.sh "$D/graph" "$D/write_tag.zero"
```

The interpreter prints these two lines before the audit reports its directory.

```text
1 11223344a5a5a511223344a5
0 11223344a5a5a5a5a5a5a5a5
```

The first byte written is at `4 + 1 + 2 = 7`. If a valid request is
refused, check that the parent covers the **entire** band and that your
offset is relative to the band. The sum of the start and width must fit
in 12 bits. The limit can range from 1 through 4095.

Open `$D/graph/audit.json`. Look for `certified` set to `true` and
`result`, `final_state`, `access` and `abi` all set to `proved` under
`linked.write_tag.proof`. This ELF is for inspection. Repeat the audit
when you link the function into an application. Compare the larger
[write_band source](../examples/regions/write_band.zero) and its
[contract](../examples/regions/write_band.json) to adapt the layout.
