# Interrupt a calculation and drive a sensor

Run on Apple silicon with Rust 1.100.0 via rustup, Command Line Tools
(Clang and llvm-objdump), Python 3.11+ with assertions, a POSIX shell and
QEMU 11.1.4 with TCG. Keep Cargo's default target directory. Put
`qemu-system-aarch64` on PATH or set `QEMU` to its absolute path.
Run at the repository root. Cargo may need the locked dependencies on
first use. The standalone programs need no Linux image, disk or network.

```sh
sh scripts/tick.sh
sh scripts/tick.sh audit
sh scripts/irq.sh
sh scripts/tick.sh test
```

The first command links one ELF and boots it with different input bytes.
The second builds and reopens a fresh image without running QEMU. To audit
a particular run, pass its printed build directory, for example
`sh scripts/tick.sh audit target/tick-ABC/tick_alert` with the actual name.
The third command checks the three mechanisms independently. The fourth
varies the cadence, delays consumption, shortens the output and compares
the decision logic in a separate guest. For the entire local suite,
including earlier demonstrations, see [alpha 3](alpha-3.md).

## Read the result

Here are two host summaries from one run. The PL011 itself emits the
observed exception level `1` followed by a newline on normal completion.

```text
history period=2500 IRQs=13 samples=13 alerts=[6, 13] armed=False refused=0
disabled period=0 IRQs=0 samples=0 alerts=[] armed=True refused=0
```

The [input](../tests/tick_alert.py) starts with 0, 7, 0, 8, 8, 8, 8.
Three values of at least eight produce an alert on sample six, counting
from one. Staying high produces no duplicate. The next 7, 0, 0 rearm
the sensor. The last three eights produce the second alert.

This is the high part of [the decision](../systems/decision.zero).
Word 1 holds the sample, 5 the armed bit, 6 and 7 the two run lengths,
and 8 the one-sample pulse.

```zero
    if get(state, 1) < 8 goto low
    put(state, 7, 0)
    put(state, 6, get(state, 6) + 1)
    if get(state, 5) == 0 goto decided
    if get(state, 6) < 3 goto decided
    put(state, 5, 0)
    put(state, 8, 1)
```

Change `< 8` to `< 9` in that file and run `sh scripts/tick.sh custom`.
The history now ends armed with no alerts. This mode checks delivery
and journal structure. For a permanent change, update your independent
oracle and cases as well. Restore the original rule for the supplied
suite. The startup, vectors, handler and compiler stay unchanged.

## From an IRQ to a measurement

The raw input contains 17 little-endian u64 words. They are the period,
SVC selector (zero), journal capacity in bytes, initial delay iterations
and thirteen synthetic active-tile counts. The host supplies no answers.
One observed timer IRQ publishes one event. The [handler](../systems/timer.zero)
logs the interrupted X19, PC, SPSR and number of samples already consumed.
It issues DSB SY before publishing a monotonically increasing count in
state word 2. A 384-entry log bounds this experiment. Overflow stops it.

The [main loop](../systems/tick_alert.zero) waits with IRQs enabled, then
masks IRQs and uses DSB SY before consuming the next pending event. Only
this loop advances the sample index. Each step records the sequence
number, observed count and sample. A backlog consumes the same ordered
prefix. On a single CPU there is one writer per counter and no competing
reader during a handler. Extending this to several CPUs would need a new
protocol. The timer is rearmed relative to each service, so interrupt
counts measure deliveries, not elapsed periods. After thirteen samples
the loop disables the timer and ignores excess notifications. The
100,000-poll watchdog makes a missing timer observable. It cannot supply
a sample. A full journal records a refusal and keeps earlier bytes. Each
successful append copies one byte to the arena through the checked RAM
provider. The harness compares the entire arena including both sentinels.

The [batch driver](../systems/decision_batch.zero) uses the identical
decision source and a different producer and sink. It runs once without
IRQs and stores a 13-bit alert mask and a final armed bit for each sequence.
The host checks the source digest in both image bindings and compares every
ordered alert list and final bit with a sliding-window oracle. Among all
length-13 sequences over {7, 8}, 3,136 have zero alerts, 4,867 have one and
189 have two. This tests logic separately from the real delivery tests.

## Guest and memory map

The [driver](../tools/system/machine.py) uses a versioned [QEMU virt][virt]
machine, `virt-11.1,secure=off,virtualization=off,gic-version=2,dtb-randomness=off`,
one Cortex-A72, TCG, 128 MiB and `-icount shift=3,align=off,sleep=off`.
Debugger runs enable sleep to allow host pauses. The [generic loader][loader]
selects CPU 0 and the ELF entry. A second loader places the input at
`0x40600000`. Before execution, QMP checks EL1h with DAIF masked, ROM
ranges, bytes, CPU, DTB, devices and clock. Addresses are physical. ELF
permissions describe segments. There is no MMU enforcing isolation.

| Base | Size | Purpose |
| --- | --- | --- |
| `0x08000000`, `0x08010000` | 64 KiB each | GICv2 distributor and CPU interface |
| `0x09000000` | 4 KiB | PL011 at 24 MHz |
| `0x40000000` | 1 MiB | DTB reservation at the start of RAM |
| `0x40200000` | 64 KiB | RX code, entry and optional copy |
| `0x40210000` | 4 KiB | 2 KiB of aligned vectors in a separate RX page |
| `0x40211000`, `0x40212000`, `0x40213000` | 4 KiB each | Constant, initialized word and BSS in the memory exercise |
| `0x40400000` | 16 KiB | EL1h stack descending from `0x40404000` |
| `0x40500000` | 64 KiB | State and event log |
| `0x40511000` | 4 KiB | Writable arena |
| `0x40600000` | 4 KiB | Read-only input contract |

The linker declares 2,048-byte alignment once for the entire `.vectors`
output section at `0x40210000`, the address written to VBAR_EL1. The
sixteen slots stay 128 bytes apart. The loadable segment retains its
4 KiB alignment. The [offline check](../tests/vector_alignment.py)
varies input alignment between 1 and 4 and compares the entire linked
files. A change to a section header alone invalidates the old audit.

The `audited` lines in the two test suites print the full ELF SHA-256
for each named image. Compare the same sources and profile across hosts.
Object files and audit bindings can still depend on the toolchain.

## Inspect the three experiments

1. [Boot](../systems/boot.zero) sets SP before the first call, reads
   CurrentEL, configures [PL011][uart] with bounded polls and branches
   to [the context check](../systems/context.zero). This first image
   reads VBAR back with IRQs masked. It installs no handlers.
2. [Reservation](../systems/reservation.zero) verifies constants and data.
   After loader zero fill, Zero poisons all 512 BSS words. The debugger
   reads the dirty page before the clear loop and again afterwards.
   The final aligned grant reaches the end of the arena. A second request
   or a cursor that would wrap on rounding leaves the grant intact.
3. [Exception setup](../systems/interrupt.zero) writes VBAR and disables
   FP/SIMD access with CPACR, synchronizing each change. SVC 7 returns
   through slot 4. An unexpected SVC 8 records the cause and exits.
   The distributor enables INTID 30, the CPU interface admits it and
   the nonsecure physical timer uses PPI 14. The IRQ enters slot 5.
   The handler reads IAR, checks the token and timer status, publishes,
   reloads TVAL, synchronizes, writes the token to EOIR and restores
   context. See [GICv2][gic] and [Generic Timer][timer].

[The computation](../systems/compute.zero) executes 12,000 recurrence
steps with and without the timer. Periods 2,500 and 4,201 at 62.5 MHz
yielded 33 and 20 IRQs in one run. Service time and relative rearming
affect the counts. The checks compare distinct interrupted PCs, progress,
results and complete QEMU exception records. An [observer](../tools/system/observe.py)
uses an inherited socket pair to sample vector entry, frame completion,
ERET and the resumed instruction. It compares X0–X30, active SP, PC,
NZCV, DAIF and mode. No debugger port is opened.

## Stack and fault boundary

The [linked walk](../src/system/flow.rs) follows actual branches and
tracks mask state and simultaneous frames. Startup sets the 16-byte
aligned top. Tail jumps consume no stack. The only ordinary call is
a masked BL to the independently audited zero-stack copy. No IRQ can
land in a live call frame. J20, J21 and the logic batch use zero frame
bytes. In J22 and the sensor an IRQ or SVC adds 36 eight-byte slots.
X0–X30 occupy the first 31, then SP_EL0, ELR_EL1, SPSR_EL1, ESR_EL1 and
FAR_EL1. The last two are diagnostic. SP_EL0 is saved and restored but
never selected. No alternate stack is used. Maximum modeled usage is
288 bytes, bottom `0x40403ee0`. The 16 KiB reservation leaves 16,096 bytes.
The J22 test accepts a contract granting the top 288 and rejects 272.

IRQ masking leaves synchronous exceptions possible. [The guard](../systems/guard.zero)
borrows TPIDR_EL1 to preserve X9. On this fixed stack, a live frame
makes SP nonzero modulo 16 KiB. A synchronous exception then branches
directly to the stackless terminal loop. A source-built probe raises
SVC 9 after timer acknowledgement. The debugger checks that the IRQ frame
remains byte-identical up to the terminal WFI. There is no recovery.

The bound assumes working vector fetch, scratch register, guard and stop,
no synchronous fault before SP subtraction or between SP release and ERET,
and no FIQ, SError, debug exception or external corruption. A fault during
partial capture can terminate with an incomplete frame. A fault in the
unprotected windows may destroy return state. General nested recovery
and device progress remain open. See [AArch64 Exception Model 1.3][exc],
[Arm ARM DDI 0487 M.c][arm] and [AAPCS64 2025Q1][abi].

Each build records `binding.json`, `units.json`, `origins.json`, `layout.ld`,
`flow.json` and the ELF. The [CLI](system-language.md) drives Clang's A64
assembler and rust-lld with relaxation disabled. No target library or
handwritten assembly is linked. The harness adds disassembly, RAM snapshots,
launch arguments and interrupt logs in `target/`. Test mutations stay offline.

[virt]: https://www.qemu.org/docs/master/system/arm/virt.html
[loader]: https://www.qemu.org/docs/master/system/generic-loader.html
[uart]: https://documentation-service.arm.com/static/5e8e36c2fd977155116a90b5
[gic]: https://documentation-service.arm.com/static/5f8ff21df86e16515cdbfafe
[timer]: https://documentation-service.arm.com/static/651fbd69bc48b0381ce0e06c
[exc]: https://documentation-service.arm.com/static/67ac57fb091bfc3e0a9479cc
[arm]: https://developer.arm.com/documentation/ddi0487/mc
[abi]: https://github.com/ARM-software/abi-aa/blob/2025Q1/aapcs64/aapcs64.rst
