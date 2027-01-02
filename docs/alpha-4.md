# Zero 0.25.0-alpha.4

An experimental single-core microkernel runs two clients and a service
in EL0. Follow the [walkthrough](kernel.md), [message contracts](ipc.md)
and [service replacement guide](services.md). The same Rust CLI builds
and audits each image. Boot, translation, dispatch, scheduling, transport
and all user programs in these images are written in Zero. The checked
copy leaf is a static Zero module. No guest C runtime or host scheduler
is linked into them.

## What to check

| Area and origin | Finite model | Linked check | QEMU observation | First limit |
| --- | --- | --- | --- | --- |
| Existing J17–J22 profiles | Prior RAM proofs and 8,192 decision inputs | Existing provider, ELF and aligned vectors | Timer, sensor, expected nested failure | [Earlier assumptions](alpha-3.md) |
| J23 adapted translation and isolated tasks | Independent page policy | Privileged effects, section placement and root sequence | Active tables, 24 original exceptions and 12 extra denials | Trusted setup and emulated translations |
| J24 adapted cyclic scheduler and new live checks | Ready choice through depth seven | Vector destinations, stack effects and return sequences | Preemption and no-timer control, GPRs, flags, SP and PC | No arbitrary nesting, latency or fairness claim |
| J25 adapted document channels | Byte oracle for each reply and refusal | Checked transfer and server stores in a separate object | Three roots, disabled service, fault and restart | Fixed capacities, cooperative endpoint |
| New mailbox and replay | 60 orders in three classes | SVC and argument sites, linked user sections | Full VM replay and three live representatives | One CPU, bounded queue and generations |
| Replacement and sensor | Counter arithmetic and event order | Separate service object and common kernel | Same sensor ELF with channel retained or revoked | Synthetic inputs, static link |

The new examples reuse the public compiler and audit paths. The
EL0 extensions adapt an earlier prototype to those paths. The table
walker, scheduler checks and observers run on the host. A transport
refusal, a service refusal and an architectural exception have separate
evidence. The first unmodeled dependencies are the trusted host tools,
loader, instruction semantics and the selected QEMU machine. There is
no general isolation proof, production OS, real-time claim or hardware
qualification. There is no physical sensor, networking, camera or broker.

Use `sh scripts/alpha4.sh` for long runs. The [workflow](../.github/workflows/check.yml)
keeps frontend checks on portable and native ARM64 Linux jobs, and short
guest scenarios on Apple silicon. A local macOS run does not establish
the result of those hosted jobs.
