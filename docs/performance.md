# What the M5 timing measured

A previous 16 × 16 sum-of-absolute-differences experiment on an Apple M5
compared two ways to organize **Zero** code. Each comparison used 300 paired blocks
across 25 processes. One version called a Zero row function sixteen times.
The other used one compact Zero tile function with 96 instructions.

| Baseline | Work per call | Time saved per tile by compact Zero | Relative saving |
| --- | --- | --- | --- |
| Zero row calls | 16 rows | 3.063 ns | 37.16% |
| Inlined Rust NEON | 1 tile | 0.092 ns | 1.76% |

The **37.16%** saving is relative to the sixteen Zero calls. The 95% interval
for that comparison was 36.87% to 37.40%. The Rust comparison fell within
the experiment's ±3% equivalence band. There is no general speed claim
against Rust or prediction for a Pi.

These are historical results from the 0.10 development series. The scalar
alpha uses synthetic scores. It includes neither the earlier SIMD benchmark
nor its timing archive. CI checks correctness and makes no timing assertion.
