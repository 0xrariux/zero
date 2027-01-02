# Run three user tasks in QEMU

Use Apple silicon, Rust 1.100.0 via rustup with host `rust-lld`, Xcode
Command Line Tools, Python 3.11 or newer with assertions and
`qemu-system-aarch64` 11.1.4 with TCG. Keep the default Cargo target
directory. Start at the repository root. These two examples need no
Linux image.

```sh
sh scripts/lab.sh stage 25
sh scripts/alerts.sh
```

Read the two hex strings in the first run. A cannot claim B's document
by changing the first byte of a request. B writes again after A faults
and restarts. A second boot of the **same ELF** disables the endpoint.
Both documents remain zero. In the sensor run compare the detected
sample numbers with the journal entries. See `docs/alerts.md` for the
event format and test cases. A successful send means the
kernel has accepted a copy. The service still has to write it and reply.

Each script prints `Boot` and a directory. Keep its parent directory
with the objects, manifest binding and full ELF. For example, set
`BOOT` to the printed path ending in `/25/7101` and run

```sh
sh scripts/lab.sh audit "$BOOT"
```

This reopens that run without compiling or rebooting. It checks hashes,
linked bytes against objects, initial and final executable memory, input,
installed tables, exception records and live snapshots where recorded.
The receipt covers the original test evidence. Keep the same sources,
checker scripts and `target/release/zero`. It detects mixed or stale
files. It is unsigned and assumes an honest host. For a fresh static
audit use [the system CLI](system-language.md). Use the [timer
guide](timer.md) to reopen an alpha 3 run.

## Reproduce the checks

| Command | What to inspect |
| --- | --- |
| `sh scripts/lab.sh stage 23` | Expected access, descriptor addresses and flags, observed effects |
| `sh scripts/lab.sh stage 24` | A with and without preemption, B's first progress, return PC and final results |
| `sh scripts/lab.sh quick` | All three stages including the disabled server |
| `sh scripts/lab.sh full` | Four timer settings, the 96 historical responses and a fourth B-first document run |
| `sh scripts/lab.sh orders` | One live case per revocation class, receiver loss and removal of a waiting client |
| `sh scripts/lab.sh orders full` | All 60 orders in the VM, with live register checks for three representatives |
| `sh scripts/service.sh all` | Compare two replacement services and their unchanged callers |
| `sh scripts/alpha4.sh` | Full suite including the previous releases, negative tests and Linux guest |

The last command also requires rustfmt, Clippy, the musl target and
`KERNEL` set as in the [Linux guide](embedded.md). Native Linux tests run
separately. Missing tools, failed audits and incomplete boots stop the run.
Use a fresh output directory for each attempt. A console byte alone is
insufficient. The lab bounds the unobserved wait for a completed boot at
eight seconds and has separate bounds on debugger operations.

## Machine and ownership

The loader enters `_start` at `0x40200000` in EL1h. The code checks
CurrentEL. QEMU loads the ELF and a separate raw input at `0x40600000`
with the CPUs stopped. The harness checks the device tree and reads
memory over QMP. The optional GDB channel uses an inherited local socket
pair for hardware breakpoints, register reads and stepping. There is no
network device. See [the launch arguments](../tools/system/machine.py).

The model is `virt-11.1`, one Cortex-A72, TCG, 128 MiB at `0x40000000`,
GICv2, physical timer PPI 30, no secure state or virtualization and no DTB
randomness. As in the [timer profile](timer.md), normal runs use
`-icount shift=3,align=off,sleep=off`. The observer uses `sleep=on`
during debugger pauses. Check `args.json` for the actual options of each
boot. Breakpoints can change the number and timing of interrupts.

The [EL0 timer](../systems/user_timer.zero) reserves 640 four-word IRQ
records in state words 128 through 2687. This includes room for interrupts
during the live check of 260 service stores. The two mailbox copies end
before word 80 and the document trace starts at word 2700. Each IRQ must
match the QEMU trace and each interrupted context must be restored in the
live check. An extra IRQ after the last slot stops the guest with an error.
The earlier [EL1 timer](../systems/timer.zero) retains its 384-entry log.

On a timer IRQ the kernel checks PPI 30 and the timer status, disables
the timer and signals end of interrupt. The first dispatch and each
dispatch after a tick start the requested period once the next context
and its translations are in place. Saving registers and switching page
tables no longer consume that new period. A voluntary handoff keeps the
running countdown. A zero period leaves the timer disabled.

| Role | Entry and RX page | TTBR0 root | Private RW physical base | Stack physical page | Channels |
| --- | --- | --- | --- | --- | --- |
| A | `41000000` | `40700000` | `42000000` | `42002000` | slot 0, peer B |
| B | `41001000` | `40710000` | `42010000` | `42012000` | slot 1, derived slot in J25, peer A |
| Server | `41002000` | `40720000` | `42020000` | `42022000` | receive and reply |

Addresses in the tables are hexadecimal. Each task has 8 KiB at VA
`41010000` and a separate 4 KiB stack at `41020000`, initial SP
`41021000`. Only B has `41030000` at PA `42013000`. User data is XN.
Only the task's own code page is executable from EL0. There are no
shared user pages. Two roots are used in J23 and J24, three in J25.
Each root owns a 64 KiB table window. The kernel maps the backing
windows for copying, clearing and observation.

| VA or range | Expected | Observed by the table walk | Guest effect |
| --- | --- | --- | --- |
| `41010000` | Private RW, XN | Two different physical pages, same VA | A ends at 44 and B at 92. A cannot execute data |
| `41030000` | B only | Absent in A | B stores 100. A takes a translation fault |
| `41000000` | A RX | Read-only and PXN | A's store faults |
| `40200000–40210fff` | Kernel and vectors RX | EL1 only, UXN | A's kernel read faults |
| `42000000–4202ffff` | Backing alias RW, XN | EL1 only | A's reads of its physical base and B's base fault |
| `40700000–4072ffff` | Tables RW, XN | EL1 only | A's read faults |
| `09000000` | PL011 device | EL1 only, XN | A's read faults |

Also mapped for EL1 only are the GIC pages at `08000000` and `08010000`,
RO constants at `40211000`, data and BSS in the next two pages, the
stack at `40400000`, 18 pages of state, contexts and arena at `40500000`,
and the RO input page. All are XN. Code, vectors, kernel data, stack,
devices and tables retain the same address during root changes.

[The independent walker](../tools/system/mmu.py) visits every reachable
descriptor of each installed root. Only plain next-level descriptors
are allowed. Blocks and extra parent permissions are rejected. The walk
compares every mapping, including AP, AF, PXN, UXN, shareability and
attribute index, rejects a user alias across roles and checks W^X by
physical page across all aliases. MAIR is `0x4ff` and TCR is
`0x200803519`. The profile uses 4 KiB pages, one ASID (zero), TTBR0
and no TTBR1 walks. The kernel sets SCTLR.M after populating the tables.
At activation and reuse it executes DSB SY, writes TTBR0, ISB, TLBI
VMALLE1, DSB SY and ISB. EL0 resumes only after synchronization.
Live runs recheck tables on selections and compare them with final RAM.
These observations do not cover other descriptor formats, concurrent
updates, speculative behavior or a physical MMU.

J23 checks four rounds of six exceptions including the FP trap, then
repeats with three additional denials per round. Each round observes B's
progress. The checker joins the EL0 exception class, syndrome, valid FAR,
linked PC, stack and saved flags to TCG's trace and private memory.
IPC status codes are ordinary results of SVC, not memory faults.

## Follow a preemption

In `24/9001` compare `interrupts.log`, `events.json`, `switches.json`,
`instructions.json` in the parent and the two private counters in
`backing`. A loops 12,000 times without a syscall in the measured window.
At the first IRQ its count is positive and incomplete. B then advances
while A's word stays unchanged. A resumes at its original ELR with the
same integer context and completes with `0x0c2a08d24b2373df`. B blocks
at 3,000 and reaches 24,000 after wakeup. In `24/0` A finishes the first
calculation before B writes. Compare progress and ordering across periods
4,000, 6,713 and 9,001. Ignore the exact IRQ count.

[Rotation](../systems/rotation.zero) has one status per task. The current
ready slot is active. An IRQ saves it, then the search advances cyclically
over ready slots, skipping blocked, ended and faulted ones. A handoff or
reply wakes a blocked peer. With no ready slot the guest checks for a
completed protocol, otherwise it takes the failure halt. Restart clears
A's context, two data pages and stack, sets an entry flag and increments
its incarnation. B keeps its state. The [channel](ipc.md) checks pending
replies or requires an empty queue.

The observer compares every live choice with an independent next-ready
function. `python3 -B tools/system/switches.py` separately explores seven
steps of a finite status model. The two-slot model visits 32 states and
418 expanded transitions, the three-slot model 192 and 2,448. Counts
include transitions revisited at different depths. The 5,548 and 25,504
length-seven paths are model paths. Only selected schedules run under TCG.
No fairness or response time follows.

## Stack and fault boundary

EL0 synchronous and IRQ entries use vector slots 8 and 9 at offsets
`0x400` and `0x480`. The sequential profile sends the unused IRQ to
failure. EL1 slots 4 and 5 and all other unexpected entries go directly
to a stackless terminal loop. This replaces the timer-only SP guard for
these compositions. A second frame is never allocated on these paths.

| Stack | Physical reserve | Observed | Linked bound and witness |
| --- | --- | --- | --- |
| EL1h | 16 KiB | SP `40404000` at entry and before ERET, `40403ee0` after capture | 288 bytes. One 36-word initial or exception frame, tail transfers and a masked stackless copy leaf |
| Each EL0 task | 4 KiB | SP `41021000` at capture and return | Zero SP movement. J24 writes an explicit eight-byte sentinel at the top of each user bank |

The linked control-flow check tracks allocation, calls, release and
terminal paths. A 272-byte declared budget fails while the physical
reserve stays fixed. Saved contexts use separate RAM. The observer
checks X0–X30, SP, PC, NZCV, mode, DAIF and root selection. SVC and
fault handlers can change the specified return values or restart.
IRQ restoration preserves the interrupted state. CPACR is zero. Only
the denial test issues an FP instruction. No SIMD state is saved.
The analysis assumes working entry and return windows, valid mappings,
an integer-only lowering, no other stack users, no debug exceptions,
FIQ or SError and a working halt path. There is no general recovery
from a kernel fault or a proof of arbitrary handler semantics.

## Architecture references

The scope follows Arm's AArch64 Exception Model 1.3
<https://documentation-service.arm.com/static/67ac57fb091bfc3e0a9479cc>,
AArch64 Memory Management Guide 1.6
<https://documentation-service.arm.com/static/6ac508d3f59e042617c76666>,
AArch64 Memory Management Examples 1.0
<https://documentation-service.arm.com/static/64d5f38f4a92140bb31d7f03>,
the Arm Architecture Reference Manual DDI 0487 M.c
<https://developer.arm.com/documentation/ddi0487/mc> and the versioned
QEMU virt machine <https://www.qemu.org/docs/master/system/arm/virt.html>.
Use the versioned machine and the checked device tree when reproducing
the examples.
