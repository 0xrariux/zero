# What an audit establishes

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
- Read the exit status and `certified` on a fresh audit. A refutation can
  include `witnesses`. Unsupported encodings or exhausted resources leave
  the property unproved. An old JSON file alone establishes nothing.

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
