# Replace a Zero provider at link time

The [message](../examples/modules/messages/copy_message.zero) and
[sample](../examples/modules/samples/record_sample.zero) modules both
call `regions.copy_checked`. Compile each once per target, then link
the same objects with the [forward](../examples/modules/forward/copy_checked.zero)
and [reverse](../examples/modules/reverse/copy_checked.zero) providers.
Each link produces a separate executable. There is no runtime replacement.

## Run the experiment

Start in the repository root with Rust 1.100.0 via rustup, host `rust-lld`,
Clang with AArch64 support, a POSIX shell and Python 3.11+ with assertions
enabled. On macOS install Apple Command Line Tools. The quick check links
two freestanding libraries and a legal permutation, audits them and runs
negative checks without starting a target program.

```sh
sh scripts/modules.sh quick
```

Look for `Both linked images audited`. In the printed directory,
`frozen.json` and `finished.json` should match. Those files record the
hash, inode and modification time of each caller product. The image
hashes in `A/audit.json` and `B/audit.json` should differ.

For the full check on Apple silicon, follow the [QEMU](system.md) and
[Linux](embedded.md) setup, including the musl target and matching Alpine
kernel. Set `KERNEL` and `QEMU` for cached copies. The following command
includes the quick check.

```sh
sh scripts/modules.sh full
```

Use one profile in place of `full` to isolate a failure. The default is
`quick`. Each profile creates a fresh directory under `target/`.

| Profile | What to check |
| --- | --- |
| `quick` | Two providers and an alternate link order pass. Altered copies fail their audits. |
| `macos` | The same Rust host objects link twice on Apple silicon. |
| `emulated` | The ARM64 Linux guest returns the same results for both providers. |
| `boot` | Both bare metal images pass the same 21 boot scenarios. |
| `band` | The slot writer stays inside the delegated 12 bytes. |
| `native` | An ARM64 Linux runner executes both hosts directly. This runs separately from `full`. |

For a native ARM64 Linux host with Clang and the musl target, run
`sh scripts/modules.sh native`. To inspect the proof, compare the
conditional `objects/messages/proof.json` with `linked.copy_message.proof.sites`
in each final audit. The second call must reach that image's `copy_checked`.
Check `linked.copy_checked.proof.induction.order` for `increasing` in A
and `decreasing` in B.

## Build a replacement by hand

A [manifest](../examples/modules/messages/module.json) names an implementation,
one qualified public export and up to one qualified import. A module
directory holds the manifest, exactly the required `.zmi` declarations,
its `.zero` units and their sibling JSON contracts. The example below
stages only the message module and its private helpers before compiling it.
The two provider directories do not yet exist.

```sh
set -eu
cargo build --release --locked
Z=target/release/zero
D=$(mktemp -d target/swap.XXXXXXXX)
M=examples/modules
mkdir "$D/client"
cp "$M/messages/"* "$D/client/"
cp "$M/interfaces/messages.copy_message.zmi" "$M/interfaces/regions.copy_checked.zmi" "$D/client/"
cp examples/regions/copy_message.json examples/views/check_message.* examples/rules/range_fits.* "$D/client/"
"$Z" module describe bare "$D/client/regions.copy_checked.zmi" > "$D/interface.json"
"$Z" module emit bare "$D/caller" "$D/client" > "$D/obligations.json"
"$Z" module check bare "$D/client" "$D/caller" > "$D/replayed.json"
cmp "$D/obligations.json" "$D/replayed.json"
host=$(rustc -vV | sed -n 's/^host: //p')
lld="$(rustc --print sysroot)/lib/rustlib/$host/bin/rust-lld"
for order in forward reverse; do
    mkdir "$D/$order"
    cp "$M/$order/"* "$M/interfaces/regions.copy_checked.zmi" examples/regions/copy_checked.json "$D/$order/"
    "$Z" module emit bare "$D/$order-obj" "$D/$order" > "$D/$order.json"
    "$lld" -flavor gnu -m aarch64elf -T examples/views/library.ld --entry=0 \
        --no-undefined --no-relax --build-id=none -o "$D/$order.elf" \
        "$D/caller/"*.o "$D/$order-obj/"*.o
    "$Z" module audit bare 160 "$D/$order.elf" \
        "$D/client" "$D/caller" "$D/$order" "$D/$order-obj" > "$D/$order-audit.json"
done
echo "$D"
```

In each audit, find `linked.copy_message.proof.sites`. The first call
validates the record. The second reaches the selected provider. Its seven
registers carry `s, r, d, w, present, offset, n`. The fifth source operand
of `return call` is a static limit checked against the import. The
[original inline form](regions.md) remains available.

## What is fixed

- The [interface](../examples/modules/interfaces/regions.copy_checked.zmi)
  uses format 1. Qualified names resolve only through explicit exports.
  Within a module the declared import uses its short name. The public
  symbol is that name with the platform prefix. Multiple providers, two
  declarations for one name, ambiguous ABI names, unbound imports, unused
  bodies and cycles fail. Supply either provider in a given link.
- Other units are private to the module. The compiler prefixes their
  definitions and references with `zp`, the length of the implementation
  name, the name and separators. Both consumer modules own a private
  `range_fits`. These symbols remain visible to the static linker and the
  auditor. Privacy is a Zero resolution rule, with no native isolation.
- The verifier parses typed JSON, rejects unknown keys and unsupported
  effects, drops the optional top-level `comment` and serializes the
  typed values with explicit null options. JSON object keys are sorted,
  fields stay in increasing offset order and whitespace is insignificant.
  The canonical identity includes the target, profile and calling
  convention. The version number alone cannot establish compatibility.
  Source and decision contract pins inside a layout are byte digests.
- The only supported roles are a transfer, a direct delegate, a validated
  payload, a validated field and a boot policy. There is no general
  implication solver. A provider must match the canonical import exactly
  and prove it from its instructions. Unknown words and unmodeled effects
  cannot produce a positive certificate.

## Why the substitution works

The [RAM assumptions and access rules](regions.md) apply unchanged.
A trusted caller supplies real nonwrapping extents, a stable protected
source, exclusive authority, a separate aligned descriptor and a private
stack. No concurrent changes, mid-call revocation, alternate physical
aliases, DMA or device accesses through these views are allowed. The
boot loader and PL011 follow their [separate model](system.md).

The transfer tests presence, the static limit, source length and remaining
destination width before accessing data. Empty requests require a grant
and a valid offset. For nonempty copies `W = [d+offset,d+offset+n)` must
miss all of `S = [s,s+r)`. Refusal returns 0 with no payload access.
Success returns 1, reads exactly the prefix and writes each initial source
byte to the corresponding destination index once, without reading the
destination. All other data is preserved. The increasing loop grows a
copied prefix. The decreasing loop tests zero before subtracting and grows
a copied suffix. Its remaining count falls by one on every iteration.

The raw descriptor validator runs before the transfer. On truncation the
result is 2 without a field load. A format or validation refusal returns 0.
Neither path calls the transfer. On validator success the message reloads
the same stable fields and forwards the full source and original grant.
The sample passes exactly the validated eight-byte score field and maps
transfer refusal to 3. Its declared capacity cannot enlarge the grant.
The [slot consumer](../examples/modules/band/write_slot.zero) checks that
the parent covers `[7,19)` before delegating just those twelve bytes.

The [object verifier](../src/rule/chain/modules.rs) binds objects, relocation
records, source and contract hashes, canonical assumptions, ABI and rule
digest. A new audit invocation independently replays the conditional
proofs, including checking the assembly text against the sources in the
evidence directories. It invokes no assembler. A previous JSON verdict
cannot authorize code. For a linked delegating body the verifier reuses
the checked argument, branch and effect proof, rebases its PCs, checks
every unchanged word and resolves each relocated `BL` and supported relay.
Provider bodies, validator graphs and the boot entry are proved again in
the final image. `--against PRIOR.json` immediately after the image path
also requires an exact match to the independently reconstructed report.

The [build driver](../examples/modules/build.py) links outside the source
directories. Its [host linker helper](../examples/modules/capture.py)
preserves even the Rust objects for the second host link. See
`commands.jsonl` for UTC timestamps and arguments, `changed-words.json`
for per-symbol differences and `measurements.json` for wall-clock
nanoseconds. Compilation includes assembly and object proof. Link times
cover the external linker. Audit times include replay and image checking.
These single observations measure offline costs only.

The transfer has a zero-byte stack budget. For the message, 64 live bytes
plus the larger of the validator's 16 bytes and the transfer's zero bytes
give 80 bytes. The field path peaks at 144 bytes. Hosted checks reserve
160 bytes in the contract. The entry uses 96 bytes and peaks at 176 bytes
against a 16 KiB reservation. See `modules.critical_path` and
`modules.stack_paths`. The native caller is responsible for making its
promised stack available.

## Diagnose a refusal

If the link reports a duplicate definition, include **one** provider
object per image. Keep the two link commands separate. If `--against`
rejects an old report after a swap, audit the replacement from its objects
and inspect the new report before running it.

For examples of invalid implementations, open `faults/results.json` in
the quick check directory. A prefix-only provider fails with
`must protect the whole source [s,s+r), including unread bytes`.
With S at [8,16) and a four-byte write at [12,16), it would return 1
instead of 0. A parent-only check rejects a valid write at [16,20).
Changing both width arguments in the caller from 63 to 64 exposes arena
byte 95 even though the provider is correct on its received arguments.

The [independent model](../examples/modules/model.py) follows the changed
words as data and records concrete counterexamples. An unknown encoding
remains unproved. No altered executable runs. Of 94,500 inputs, 10,699
are legal, 2,286 would be falsely accepted by the prefix check and 6,326
falsely refused by the parent check, including 4,272 empty copies.

Each hosted provider receives the same 190,234-row corpus. It already
includes one 94,500-row enumeration through the message and another
through the direct call. The [13 frames](embedded.md) add 53,248 decisions
per linked host, with alerts only at 6 and 13. Each standalone image gets
21 boots with full RAM, guard, serial and PC comparisons. The slot check
compares 6,272 complete arenas per provider on macOS. The earlier 9,120
`write_band` checks exercise a separate inline example.
