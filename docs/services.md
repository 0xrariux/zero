# Change a user service

Start with the [QEMU prerequisites](kernel.md). The service has its own
EL0 page, two local data pages and a stack. The kernel copies requests.
Only the service implements the application operation.

## Replace a synchronous service

```sh
sh scripts/service.sh all
```

Compare [records](../systems/records.zero) and
[counters](../systems/counters.zero) with their common
[callers](../systems/callers.zero) and [transport](../systems/rpc.zero).
The runner supplies requests after linking and observes replies and local
storage. Try changing a counter's configured ceiling in
[the test](../tests/service_counters.py). Compare a sum exactly at the
ceiling with one above it. The oracle uses arbitrary precision, so a
64-bit overflow cannot turn a refusal into a small successful sum.

To implement another operation, copy the [manifest](../systems/records.json)
and service unit under a new stem. Change the service entry, its unit in
`order`, function ownership in `domains` and the exact effects in
`imports`. Document the request fields, permitted caller, response codes,
limits and commitments. Keep the existing transport and the four checked
transfer inputs. Only the server should update its storage. Save incoming
arguments before invoking another operation.

```sh
cargo build --locked --release
out=$(mktemp -d)
target/release/zero system check systems/records.json
target/release/zero system build systems/records.json "$out/build"
target/release/zero system audit systems/records.json "$out/build"
```

Substitute the new manifest in all three commands. A stale effect list
reports the required direct set. Review it before granting each effect.
Use a new directory for the next build. Add `tests/service_NAME.py` based
on [the records test](../tests/service_records.py) and run
`sh scripts/service.sh NAME`. Include an offline case, a refusal that
preserves the previous value and a check of the actual service bytes.
Call `finish` only after successful checks.

[The replacement check](../tests/replacement.py) compares kernel and
client objects, the checked provider, linker script and loaded sections.
The linker resolves the kernel's BL to the fixed provider and places
vectors at a 2,048-byte alignment. No call relocation targets user code.
SVC crosses the boundary. Relinking can change the service length, ELF
metadata and whole-file digest. Even with identical kernel bytes, audit
the entire new executable.

## Use a snapshot channel

Start with [the order manifest](../systems/orders.json) for the other
[message contract](ipc.md). Keep the first six units including the
mailbox. Supply the user entry for each role and any ordinary local
unit. The input page is loaded separately. Its first word sets the timer.
Words 8 through 23 become A's local words 32 through 47. Words 2 and 3
initialize B and the receiver respectively. Use SVC 50 to submit and
51 to await processing. The receiver uses 52 and 53. Inspect status,
payload and service writes separately. B can retire A's channel, even
if A is still computing. This profile is static. Adding a fourth role,
a new syscall or an arbitrary physical mapping needs a new review.
