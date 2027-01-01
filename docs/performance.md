# What did one call per tile save on an Apple M5?

In Zero 0.10.0-dev, a single native function computed the sum of absolute
differences for a 16 × 16 tile. Replacing sixteen Zero row calls with that
function saved **3.063 ns per tile** on the test Mac. The compact function
contained 96 instructions. The 95% interval for the relative saving was
36.87% to 37.40%.

## What the timer included

The driver processed two 1,024 × 1,024 grayscale images in row-major tile
order. Row strides were 1,040 and 1,056 bytes. Each pass produced 4,096
scores. The first two comparisons used the same table of pointers and
strides, prepared before timing. Each driver made one call per tile.
The row-based implementation then made sixteen calls inside that function.

| Work timed | Baseline | Time saved per tile by Zero | Relative saving |
| --- | --- | ---: | ---: |
| Prepared views | Sixteen Zero row calls | 3.063 ns | 37.16% |
| Prepared views | Rust with inlined NEON | 0.092 ns | 1.76% |
| Full traversal including view setup and checks | Fastest Rust traversal from calibration | −0.017 ns | −0.32% |

With setup included, the Zero API took slightly longer. Both comparisons
against Rust fell inside the experiment's ±3% equivalence band. The two
prepared-view rows isolate the implementations under the same calling
convention. The full traversal lets Rust optimize across tiles.

## How to interpret or repeat the comparison

The test used an Apple M5 running macOS 27.3.1, Rust 1.100.0 targeting the
native CPU at optimization level 3, LLVM 23.1.5 and Apple Clang 21.0.0.
The driver checked every output against an independent calculation outside
the timed windows.

1. Warm up both variants. Time 256 full passes per window and divide by
   1,048,576 to get nanoseconds per tile. Process startup, compilation,
   linking and verification are outside the timer.
2. Balance the order of the variants across four-window blocks (`ABBA`
   and `BAAB`). Include controls that compare an implementation with itself.
3. For each comparison, collect 12 paired blocks per process across 25
   processes. Average paired time differences and log ratios within each
   process. Convert log ratios back to ratios and take medians across the
   25 processes. Use the 8th and 18th ordered estimates for the 95% interval.

The current alpha uses [synthetic scores](embedded.md). The historical
SIMD driver and raw timings are outside this distribution. Repeating
the original experiment requires the 0.10.0-dev benchmark and toolchain. The
[static module experiment](modules.md) records compilation, linking and
audit durations separately. Those measurements cannot predict throughput,
command startup time or performance on a Raspberry Pi.
