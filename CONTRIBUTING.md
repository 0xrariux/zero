# Contributing to Zero

Start with the [example](README.md) and the [trust model](docs/trust.md).
Describe the behavior you want, give the smallest input that shows it and
include a test that would catch a regression. If a new instruction changes
the proof boundary, explain how the decoder, semantics and rejection tests
cover it. Keep raw logs, machine details and generated binaries out of Git.

## Local checks

Use Rust 1.100.0 via rustup with rustfmt and Clippy, Python 3.11 or
newer with assertions enabled and a POSIX shell. For the module check
you also need Clang with AArch64 support and rustup's host `rust-lld`.
Run these commands from the repository root. The first command builds
the tool and compares the README output with the example.

```sh
python3 -B scripts/check.py --readme
cargo fmt --all -- --check
rustfmt --edition 2024 --check examples/rules/call.rs examples/rules/sensor.rs examples/views/consumer.rs tests/fixtures/span.rs examples/regions/consumer.rs tests/fixtures/band.rs examples/modules/band/driver.rs
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo test --locked --release --all-targets
sh scripts/views.sh quick
sh scripts/regions.sh quick
sh scripts/modules.sh quick
python3 -B tests/system_profile.py
python3 -B tests/domains.py
```

Run the [native example](docs/rust.md) on Apple silicon. For changes to
the compiler or verifier, also follow the [system](docs/system.md) and
[Linux](docs/embedded.md) guides. Test [bounded views](docs/views.md) and [checked writes](docs/regions.md).
Run `sh scripts/modules.sh full` on a configured Apple silicon Mac for
[provider replacement](docs/modules.md). The [CI workflow](.github/workflows/check.yml)
separates portable tests, Apple silicon with QEMU and native Linux ARM64.
If the README check fails, compare the code block with its source and
run the example before updating the expected output. CI checks correctness.
See the [timing notes](docs/performance.md) for the earlier SIMD experiment.

For the [timer](docs/timer.md), run `sh scripts/irq.sh` and
`sh scripts/tick.sh test`. On Apple silicon with the Linux test kernel
configured, `sh scripts/alpha4.sh` includes the earlier suites and the full
[EL0 checks](docs/kernel.md). For a service change, follow the
[replacement procedure](docs/services.md).
Include the ELF digest and distinguish observations from static claims.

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
