# Writing a system unit

Use the same `zero` binary as for the [RAM profiles](language.md).
A [manifest](../systems/22.json) lists adjacent Zero units in `order`,
function names and their domain in `domains`, the exact direct
effects of each unit in `imports`, and usable `stack_bytes` below a fixed
top. The optional `ordinary` list restricts named units to RAM operations
and tails whose transitive effects also fit that subset. This is a static
restriction on trusted EL1 code unless the unit is explicitly localized
as described below.
`stage` is a label. The compiler does not dispatch on it.

```sh
cargo build --locked --release
out=$(mktemp -d)
target/release/zero system check systems/22.json
target/release/zero system build systems/22.json "$out/build"
target/release/zero system audit systems/22.json "$out/build"
```

`check` resolves syntax, names, storage and declared effects. `build` adds
provider checks, assembly, linking, final byte checks and stack analysis.
`audit` rebuilds independently in a new directory and compares the required
artifacts and binding, including the CLI digest. Require a zero exit status.
A failed build can leave partial files. Never execute them. The system
profile has no scalar interpreter or raw instruction escape.

## Source form

```text
unit      = (function | storage | vectors)+
function  = "system fn" name domain "{" ["locals" names] statement+ "}"
domain    = "kernel" | "a" | "b" | "service"
storage   = "storage" ("rodata" | "data" | "bss") integer
vectors   = "vectors" name{16}
statement = name "=" expr | name ":" | ["if" expr relation expr] "goto" name
          | effect "(" arguments ")"
relation  = "==" | "!=" | "<" | "<=" | ">" | ">="
```

Use one statement per line, ASCII identifiers, `//` comments, decimal or
`0x` hexadecimal u64 literals and comma-separated arguments. Expressions
use parentheses, reads and locals. In increasing precedence, operators
are `|`, `^`, `&`, shifts `<< >>`, addition and subtraction, then `*`.
Arithmetic wraps at 64 bits, comparisons are unsigned, shifts use the low
six bits and right shift is logical. Operands evaluate left to right.
Functions end in an unconditional tail jump, `halt()` or `resume()`.
Local labels take precedence over external names.

Locals name registers X19–X27, X15 and X0–X8 in declaration order.
Initialize them before reading. A tail jump leaves machine state in place.
X9–X14 and X16–X17 are scratch. The checker limits expression nesting and
register pressure. Definite assignment and termination are left to the author.

## Operations and effects

| Source | Meaning and checks |
| --- | --- |
| `storage data n`, `storage rodata n`, `storage bss 4096` | One little-endian word each for data and constants, one 4 KiB NOBITS area. Declare each at most once and import its reserve effect. |
| `get(bank,i)`, `put(bank,i,v)` | Aligned 64-bit load or store by word index. Banks are state, arena, input, data, rodata, bss and frame. Input and rodata are read-only. Frame access requires a live frame. Only a kernel with EL0 tasks can write a captured frame. |
| `get8(bank,i)`, `put8(bank,i,v)` | Byte indexing, zero extension on read and low byte on store. All banks check literal bounds statically. Out-of-range dynamic indices branch to `failed` in EL1 or a local BRK in EL0 before scaling. |
| `copy(src,a,dst,b,n)`, `argument(i)` | Read and write separate banks at byte offsets a and b. Present both clamped remainders to the 64-byte grant provider. Read X0–X7 by literal index, including status in X0. |
| `stack()`, `halt()` | Set SP_EL1 to the aligned top at entry. A masked terminal loop waits with WFI and branches back. |
| `sys(k)`, `set_sys(k,v)` | MRS or MSR of the listed fields. Every explicit setter must be immediately followed by `isb()`. |
| `read32(port)`, `device32(port,v)` | One volatile 32-bit device access, ordered with DSB SY. Direction, address, alignment and masks come from the fixed [platform](../systems/platform.json). Reserved literal bits fail. Dynamic values are masked. |
| `wait_clear(uart_flags,bit,n)` | Poll PL011 BUSY (8) or TXFF (32) at most n times, literal 1 through 65535. Timeout takes `failed`. |
| `dsb()`, `isb()` | Full-system data synchronization barrier or instruction synchronization barrier. |
| `vectors`, `guard_frame()` | Sixteen slots of 128 bytes. The synchronous guard uses TPIDR_EL1 as reserved scratch and changes NZCV. A live frame selects the terminal path. |
| `svc(n)`, `mask()`, `unmask()` | Synchronous exception with a 16-bit immediate or set and clear DAIF.I. Enabling IRQs requires installed, protected vectors and integer mode. |
| `capture()`, `resume()` | Allocate and save the integer context, or restore it, release the frame and execute ERET. See [the layout](timer.md). |

Read CurrentEL, VBAR_EL1, CNTFRQ_EL0 or CNTP_CTL_EL0. Write VBAR_EL1
only at `0x40210000`, CPACR_EL1 only as zero, CNTP_CTL_EL0 as 0 or 1,
and CNTP_TVAL_EL0 in 1 through 2³¹−1. An invalid dynamic period stops.
The [timer module](../systems/timer.zero) handles the zero-period request
by skipping timer setup.

For a copy, supply the four `transfer` inputs shown in the
[reservation manifest](../systems/21.json). Offsets past the bank stop.
The call uses X0–X6, presence 1 and destination offset zero within the
slice. Save volatile operands in locals first. The transfer requires at
most nine locals and masked IRQs. Treat X0–X17, LR and NZCV as clobbered.
The imported leaf has no stack frame.

A missing effect gives `stale authority or undeclared effect`. An absent
synchronization gives `missing ISB`. Invalid port direction, storage extent,
argument count, vector sequence, transitive privilege and stack reserve
produce separate errors. Run the [frontend checks](../tests/system_profile.py)
and [linked challenges](../tests/system_stages.py) for examples. Other domains, arbitrary MMU formats and general SIMD instructions
are outside this profile.

## User compositions

Use the [two-client example](../systems/25.json) or the
[service guide](services.md). The domain is a property of the checked
function. Cross-domain tails fail, including a tail through a helper.
A declared import never grants access to a forbidden bank or instruction.
The checker compares direct effects with the manifest and follows tail
calls for transitive authority. The compiler emits separate relocatable
objects for the kernel, A, B and optional service. Entry is the first
function in each user section. Labels and branches stay within a role.
Only EL1 has access to `tables`, `contexts` and `backing`.

| Form | Scope, effect and lowering |
| --- | --- |
| `get(local,i)` and `put(private_stack,i,v)` | User loads and stores, including the byte variants. Local has 1,024 words, private_stack 512 and B alone has 512 words in extra. Imports record bank and direction. |
| `invoke(n,a,b,c,d,e)` | EL0 evaluates five saved operands into X0–X4 and emits SVC with literal n. Import `svc`. Save volatile incoming arguments in locals first. At most nine locals here. See [the ABI](ipc.md). |
| `probe(address,read)`, `write` or `execute` and `fp_probe()` | EL0 fault fixtures. Only listed literal targets are accepted. Generate a load, store of zero, indirect branch or a single trapped FMOV. Declare the probe effect. These operations need the tested page and CPACR settings. |
| `new_frame()` and `release_frame()` | EL1 adjusts SP by one context. A second allocation or unmatched release fails flow analysis. Capture and resume use SP_EL0, ELR, SPSR, ESR and FAR plus X0–X30. |
| `set_sys(TTBR0_EL1,root)` and `invalidate()` | EL1 checks a 64 KiB-aligned root in the table window, writes TTBR0 and uses TLBI VMALLE1. The synchronization sequence is checked. |
| `enable_mmu()` | EL1 sets SCTLR_EL1.M with MRS, ORR and MSR. The MAIR and TCR setters allow only the constants of the [page policy](kernel.md). Explicit `mrs:` and `msr:` imports describe register access. |

An optional `local_units` map binds an ordinary RAM unit to a user role.
For example, mapping `decision` to `a` rebinds its `state` bank to
`local` before checking the effects and its domain. Its continuation
may use SVC. This never grants kernel privileges. Use
`python3 -B tests/domains.py` to see refusals for indirect tails,
privileged operations, bank bounds, probes and register arguments.

The linked audit checks section placement, full image binding, instruction
provenance and call relocation, vector targets, control flow and stack
accounting. The host checks installed tables, exception records, observed
choices and service effects separately. Matching instructions alone
cannot establish the meaning of arbitrary register values, page tables
or handler policies.
