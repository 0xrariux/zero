# Contributing to Zero

Start with the [example](README.md) and the [trust model](docs/trust.md).
Describe the behavior you want, give the smallest input that shows it and
include a test that would catch a regression. If a new instruction changes
the proof boundary, explain how the decoder, semantics and rejection tests
cover it. Keep raw logs, machine details and generated binaries out of Git.

## Local checks

Use Rust 1.100.0 with rustfmt and Clippy, Python 3.11 or newer and a POSIX
shell. Run these commands from the repository root.

```sh
python3 -B scripts/check.py
cargo fmt --all -- --check
rustfmt --edition 2024 --check examples/rules/call.rs examples/rules/sensor.rs
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo test --locked --release --all-targets
```

Run the [native example](docs/rust.md) on Apple silicon. For changes to
the compiler or verifier, also follow the [system](docs/system.md) and
[Linux](docs/embedded.md) guides. The [CI workflow](.github/workflows/check.yml)
separates portable tests, Apple silicon with QEMU and native Linux ARM64.
A configured job still needs a successful run. Timings are outside CI.

## Dependencies and licensing

Zero's original code, including its examples, is licensed under the
GNU General Public License, version 3 only (`GPL-3.0-only`). See [COPYING](COPYING).
Only contribute material you have the right to distribute under these terms.
Preserve third-party notices and identify any additional dependencies.

The source distribution includes the Cargo lockfile.
It references Serde, serde_json and RustCrypto's sha2, each available under
MIT or Apache-2.0. Use `cargo metadata --locked --format-version 1` to inspect
the versions and license expressions for the full dependency graph. No crate
sources, guest kernel, emulator or toolchain are bundled.
