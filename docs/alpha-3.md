# Zero 0.22.0-alpha.3

A single Zero CLI builds and audits a freestanding AArch64 ELF. A physical
timer in QEMU interrupts a calculation and drives a second program that
reads thirteen synthetic measurements. Start with the [timer guide](timer.md).

## Moving from alpha 2

Rebuild with `cargo build --locked --release`. Keep the existing scalar,
view, grant, module and `boot` commands. The [first bare metal demo](system.md)
and [Linux sensor](embedded.md) have their own entry points and tests.
Existing RAM interfaces cannot import a device. Use a separate
[system manifest](system-language.md) for privileged code. The optional
`copy` import reuses the bounded [module contract](modules.md).

Build into an unused directory. Keep the inputs and entire output together.
After changing a source, contract, compiler or linker, rebuild and audit again.
Even a byte-identical ELF can have a different binding to its sources.
The JSON format is experimental. See the [previous release notes](alpha-2.md).

## What a successful check means

| Evidence | Established for this profile | Boundary |
| --- | --- | --- |
| Provenance | Rebuilt objects, decoded direct branches, segments, vector padding, static data and imported leaf match the linked image | Trust the Zero frontend, lowering, Clang, rust-lld, host and file handling |
| Conditional proof | The imported copy has the existing RAM proof. Its text matches the audited leaf. The stack walk bounds live frames on modeled paths | Valid, disjoint, stable windows, correct machine semantics and the [exception assumptions](timer.md) |
| Static checks | Exact unit imports, propagated effects, supported port widths and directions, barriers after register writes, stack setup, save and return slots | No general proof of device ordering, all data flows or termination |
| QEMU | Readback of loaded RAM and device tree, dirty BSS, actual timer IRQs, exact return PCs, register comparisons and a nested synchronous stop | Observations on one emulated CPU. Debugger stops change timing |
| Decision comparison | A shared Zero function matches the window oracle for every one of 8,192 sequences of thirteen 7s or 8s | This finite comparison covers neither other alphabets and lengths nor interrupt delivery |
| Outside the model | Hardware failures, hostile EL1 code, unexpected exception classes, device liveness and concurrency | No physical board qualification or real-time guarantee |

The system image uses the integer subset at EL1. This alpha ships no full
kernel, address translation, user processes, scheduler, IPC, revocation,
SIMD or multicore support. Extending the stack argument requires accounting
for every additional live frame, stack switch and fault path. A new board
also needs its own loader, memory map, device checks and interrupt tests.

## Local checks

With the [prerequisites](timer.md) and a verified [Linux test kernel](embedded.md)
in `KERNEL`, run the Apple silicon and QEMU suites from the repository root.

```sh
sh scripts/alpha3.sh
```

The [workflow](../.github/workflows/check.yml) separates portable checks,
native Linux ARM64 and Apple silicon with QEMU. The Apple job runs the timer
and debugger tests. Native Linux results and remote CI are separate from
the local candidate checks.
