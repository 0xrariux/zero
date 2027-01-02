# Writing an EL1 system unit

Use the same `zero` binary as for the [RAM profiles](language.md).
A [manifest](../systems/22.json) lists adjacent Zero units in `order`,
function names and their `kernel` domain in `domains`, the exact direct
effects of each unit in `imports`, and usable `stack_bytes` below a fixed
top. The optional `ordinary` list restricts named units to RAM operations
and tails whose transitive effects also fit that subset. This is a static
restriction on trusted EL1 code. Hardware privilege stays the same.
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
function  = "system fn" name "kernel" "{" ["locals" names] statement+ "}"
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
| `get(bank,i)`, `put(bank,i,v)` | Aligned 64-bit load or store by word index. Banks are state, arena, input, data, rodata, bss and frame. Input, rodata and frame are read-only. Frame reads require live capture. |
| `get8(bank,i)`, `put8(bank,i,v)` | Byte indexing, zero extension on read and low byte on store. All banks check literal bounds statically. Dynamic indices branch to `failed` on overflow of the window before scaling. |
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
and [linked challenges](../tests/system_stages.py) for examples. Unsupported
domains, MMU operations and SIMD instructions are outside this profile.
