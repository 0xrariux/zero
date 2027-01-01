# Run the ARM64 Linux consumer

The Raspberry Pi 5 is the intended deployment target. This test runs a real
static Linux executable on an **emulated** ARM64 CPU. It uses synthetic
scores and needs no camera, board or broker.

## Prepare an Apple silicon Mac

Use Rust 1.100.0 via rustup with host `rust-lld`, Apple Command Line Tools
(Clang 21.0.0 tested), Python 3.11 or newer with assertions enabled,
`curl`, `shasum` and `qemu-system-aarch64` (11.1.4 tested). Set `QEMU` to the
executable if needed. Run from the repository root with the default Cargo
build directory. For the one-time setup, run `rustup target add aarch64-unknown-linux-musl`.

[The kernel helper](../scripts/kernel.sh) fetches Alpine 3.23's public
ARM64 virt kernel over HTTPS and checks the exact file used in this test.
Alternatively, set `KERNEL` to an existing copy. Once the dependencies
are cached the demo works offline.

```sh
set -e
if test -z "${KERNEL:-}"; then
    KERNEL=$(sh scripts/kernel.sh)
fi
export KERNEL
sh scripts/embedded.sh emulated
```

The tested kernel is `6.18.60-0-virt`. Its SHA-256 is
`4ac63d06e6cf5820905ffa7741292cfbe90fb0cf1edba4c42e871f6daf699437`.
This is the digest of the tested download. The distribution can rotate
the file. If the digest differs, the test stops. Use a matching cached
copy or review and retest a new kernel before updating the reference.

## Follow one frame

1. [Rust](../examples/rules/sensor.rs) first runs 4,913 range cases
   (17³, with a wider integer sum as the oracle) and 225 tile cases
   (15²). It also checks [eight shared records](../tests/data/case.tsv).
2. For each of [13 synthetic frames](../tests/data/grid.tsv), Rust fills
   a 4,096-element array of `u64` scores. The first `N` scores are
   `256 × delta` and the others are zero. No pixels are read.
3. For each score, [Zero](../examples/rules/sample_event.zero) checks that
   the eight-byte position fits the 32,768-byte buffer and, if it does,
   tests the score against 5,120 and the 65,280 upper bound. Rust checks
   each of the 53,248 answers and counts active tiles.
4. Rust raises an alert after three consecutive frames with at least
   eight active tiles. Three consecutive quieter frames rearm the sensor.
   The first alert fires on frame 6, the sensor rearms on frame 10 and
   the next alert fires on frame 13.

## Check the result

Look for `5,138 scalar cases · 13 frames · alerts 6 and 13`. The script
prints the directory holding `objects.json`, `audit.json`, `run.log`,
`results.json` and the two tables. It checks the [ELF64](elf.md) digest,
the audited function addresses against the running process, the child's
exit status and every reference row. The [guest runner](../examples/rules/linux_guest.py)
creates a temporary initramfs containing the consumer as `/init`. The VM
uses TCG, 256 MiB of RAM, no disk and no network adapter.

| Check | Result |
| --- | --- |
| Linux ARM64 under QEMU | Reproduced |
| Physical Raspberry Pi 5 | Untested |
| Camera and processing live pixels | Untested |
| Network and MQTT | Disabled and untested |

Rust could manage capture and MQTT in a future application. The current
consumer contains neither. A separate native Apple silicon check is
`sh scripts/embedded.sh macos`. The `native` mode targets an ARM64 Linux
runner with Clang and the musl Rust target.
