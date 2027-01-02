# Zero 0.19.0-alpha.2

If you already call Zero from Rust, you can now pass a binary record,
limit which bytes the function may change and replace its copy loop
when you relink. Try the [eight-byte copy](../README.md) first.

## Changes since 0.16.0-alpha.1

- [Binary views](views.md) describe little-endian records. A short record
  returns 2 before the first field load, even if the missing byte is zero.
- [Bounded writes](regions.md) let a caller grant a writable window.
  The audit checks the access history as well as the result and final
  bytes. Writing and then restoring a byte can still violate the contract.
- [Static modules](modules.md) let two callers use a different copy loop
  without recompilation. Each new executable needs its own audit of the
  provider, callers and resolved call sites.

## Updating a project

The scalar examples and the original [bare metal program](system.md)
still use the alpha 1 commands. Rebuild with `cargo build --locked --release`.
The verification rules have changed. Regenerate objects and reports from
source, relink and audit the new image before running it. An old certificate
cannot establish that the new image meets its contract.

You can keep inline copies. To split one out, give the caller and provider
the same `.zmi` interface, declare the import and export, then follow the
[module guide](modules.md). A change to that interface requires checking
the callers again.

## Scope

The [proof](trust.md) covers the modeled instructions and contracts under
the caller's preconditions. In particular, the caller must supply real
extents, stable inputs and exclusive write access. The compiler as a whole,
the Rust application and the execution environment remain outside the
proof. The [examples](targets.md) include emulated systems. This alpha
ships no kernel and makes no claim of validation on a physical board.
