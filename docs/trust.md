# What an audit establishes

Suppose a copy returns `0` and leaves the destination unchanged.
Could it have written to a byte outside the grant and then restored it?
The [bounded copy experiment](regions.md) makes that change in an unexecuted
copy of the binary. The result and final bytes still agree with the
contract. The access proof fails.

For the EL1 timer example, start with the [system guarantee matrix](alpha-3.md).
Its linked provenance and stack analysis have different assumptions from a
decision diagram proof of a RAM function.

The [EL0 matrix](alpha-4.md) separates linked checks from finite models,
installed page-table walks and observations of specific executions.

## Read the report

Check the command's exit status and the fresh JSON report for the exact
image you plan to use. The fields below describe the bounded copy.

| Field | Question answered |
| --- | --- |
| `certified` | Did the complete audit succeed for this input? |
| `linked.copy_message.proof.result` | Does the function return the required status? |
| `final_state` | Are the bytes correct on return? |
| `access` | Are the reads and writes permitted, including temporary ones? |
| `abi` | Does the function respect its calling convention? |

The last four fields belong to the same `proof` object. A refuted property
has a contradiction the verifier can identify. An unproved property can
mean that the verifier encountered an unsupported instruction or exhausted
its budget. Both prevent certification. The narrow set of accepted
instruction patterns makes these checks possible and also means that a
correct alternative implementation can fail the audit.

## A leaf

Start with [range_fits](../examples/rules/range_fits.zero). Its
[contract](../examples/rules/range_fits.json) is a separate description
of the intended answer. `inputs` names the arguments by position. `all`
combines 1 to 64 comparisons. Each side sums 1 to 64 unsigned literals or
inputs as natural numbers. The sum fits in 70 bits. Optional `probes`
(up to 64 tuples) give readable examples when the proof finds a mismatch.

The verifier constructs reduced ordered binary decision diagrams for the
typed source, the contract and the decoded instruction words. It interleaves
the bits of independent 64-bit inputs. Equal roots under a common ordering
establish equality for every input in the model. A difference yields a
witness that is checked against the interpreter. Probes never limit the
input domain. The verifier stops at 600,000 nodes or 6,000,000 steps.

- `translation_certified` covers machine agreement with the source and
  the required code properties. A correct translation can still implement
  the wrong policy.
- Full predicate certification also requires a normalized 0 or 1 in X0
  and agreement of both source and machine with the contract. Leaves may
  write X0 through X15 and flags. No stack, memory access or call is allowed.
- When a predicate is refuted, look for `witnesses`. Replay the input
  against the source before deciding whether the rule or the contract
  should change.

## A graph and an entry point

The verifier processes callees before callers, first in each object and
again in the final image. It checks direct call destinations, arguments,
call order, conditional paths, return values, frame use and restoration.
A proved callee supplies the summary used at that site. In `sample_event`
the range check always runs. Only the successful path tests the tile.
The caller proof relates machine traces to the source under these summaries.

The [ELF64 reader](elf.md) also checks where bytes came from. For
[the bare metal program](system.md), the entry verifier matches the typed
steps to decoded words through the terminal waits. Host checks separately
validate this application's sequence and the actual boot traces.

## Read-only byte views

A view has an [independent reference](../examples/views/check_message.json).
The verifier checks it against the typed source and pins all reachable
scalar sources by hash. Each scalar still needs its own proof. For both
objects and linked symbols, a separate [decoder](../src/rule/chain/view_proof.rs)
tracks the incoming base, unsigned length, scalar and load terms through
register moves. A load term records the byte offset, width and extension
decoded from the instruction. A validated base plus the scaled immediate
gives the effective address. The proof assumes a little-endian CPU.

| Path | Architectural obligations |
| --- | --- |
| Unsigned X1 below the required size | A forward `B.LO` reaches `MOVZ X0, 2` and `RET`. No data read, stack change or call. |
| Complete, first failed field test | Read exactly the fields, branch to a zero return, no call or stack use. |
| Complete, all tests passed | Same reads, required scalar arguments in order, actual `BL` target and verified summary, X0 returned unchanged. |

All comparisons and branch destinations must decode, including every
rejection edge. Independent loads may commute. The successful call path
saves and restores FP/LR in a private 16-byte frame. Only volatile scratch
registers may change outside the result. Forward edges, the acyclic call
graph and verified callee returns establish termination for the decoder.
The boot entry has deliberate terminal waits. Metadata reads and UART
operations belong to that separate proof.

Read `linked.<symbol>.proof` in `audit.json`. Each path inherits its
function's assumptions. `calculation` checks the decision and values
assuming memory operations return. `access` checks actual reads, including
dead loads, and `abi` covers the frame and return discipline. An unexpected
word leaves the proof incomplete. A refuted or unsupported unit cannot
supply a positive summary. `provenance` separately relates the generated
assembly, supplied objects and allowed relocations to the linked image.
A modified image can preserve all computations while failing provenance.
Check the overall `certified` value and the image digest. The boot recipe
also independently reassembles every object. The runtime examples and
guard pages are tests. The proof concerns architectural effects and makes
no claim about speculation.

## Bounded writes

The [region profile](regions.md) adds `result`, `final_state`, `access`
and `abi` verdicts. The [instruction checker](../src/rule/chain/region_proof.rs)
recognizes a restricted control flow, verifies effective addresses and
summarizes the only backward edge. The forward loop grows a copied prefix.
The [reverse provider](modules.md) grows a copied suffix. Both must account
for every load and store.

At the native boundary the caller owns the truth of every grant, the
physical extents and the stable memory assumptions. See the [adapter](../examples/regions/adapter.rs)
and [caller obligations](regions.md). Machine proofs cover architectural
effects on normal return. They do not establish atomicity or isolation.

## Conditional module proofs

The [module verifier](../src/rule/chain/modules.rs) replays each object
proof with canonical import assumptions. After linkage it transfers the
consumer argument and effect proof only across [checked call relocations](../src/rule/chain/audit.rs).
It verifies every actual provider body and every resolved destination.
A standalone invocation checks the evidence again. The [replacement
guide](modules.md) separates this proof from concrete negative witnesses.

## What must be trusted

Review the contract, language semantics, parsers, instruction model,
decision diagram code and verifier. Shared components can have common bugs.
The toolchain, host, file handling, loader and machine must behave as assumed.
The model assumes the specified ABI, memory map and device effects. It gives
no guarantee about side channels, fault tolerance or progress of a device.
There is no independent proof checker. The Rust consumer, Linux kernel
and QEMU implementation are outside the proof.

Reports identify input bytes and verification rules by SHA-256. These
digests support replay and do not authenticate a publisher. Rerun after
compiling or linking. For a single leaf, `--against prior.json` compares a
fresh report with an earlier one, ignoring only the top-level audit duration.
