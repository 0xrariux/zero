# Alert journal contract

Run `sh scripts/alerts.sh` with the [microkernel tools](kernel.md).
The [composition](../systems/alerts.json) keeps the six kernel units of
the order experiment. The [detector](../systems/detector.zero) runs at
EL0 in A. The original [decision function](../systems/decision.zero)
uses local words 1 and 5–8 in this composition. Three consecutive values
at least eight trigger one pulse. Three lower values arm it again.
The timer version uses the same source with the EL1 state bank.

The host loads thirteen synthetic counts of active tiles **after**
linking. A keeps the current reading in its first private word and sends
one little-endian 64-bit, one-based sample number at local byte 384 per
pulse. No measurement is part of the message. The
[journal](../systems/journal.zero) checks object 0, authenticated caller
A and length eight before looking at its inbox. It echoes the event
number and appends accepted events in order. Capacity is at most two.

After the first successful reply, A asks the [supervisor](../systems/supervisor.zero)
in B to apply its policy and sleeps until the return handoff. The
supervisor has no sample number. In the revoking case it retires the
channel before replying. The observable sequence is service SVC 53,
A 54, B 55, B 54, A 50. A's next submission returns 2 from the kernel.
No second receive occurs. An absent reply is displayed as `None`.
See [snapshot channels](ipc.md) for all transport statuses.

| Series or change | Detector | Journal | Result |
| --- | --- | --- | --- |
| `0 7 0 8 8 8 8 7 0 0 8 8 8` | 6, 13 | 6, 13 | Both accepted |
| Same series, retire after first reply | 6, 13 | 6 | Transport refuses 13 |
| `8 8 8 7 7 8 7 7 7 8 8 8 7` | 3, 12 | 3, 12 | Both accepted |
| Second series, retire after first reply | 3, 12 | 3 | Transport refuses 12 |
| First series, submit 6 twice | 6, 13 | 6, 13 | Journal returns 16 on the duplicate |
| First series, one slot | 6, 13 | 6 | Journal returns 17 for 13 |

With `2 11 10 9 0 1 1 6 9 9 11 0 0` the detector fires at 4 and 11.
Retiring after the first confirmation blocks 11. With a one-slot journal,
resubmitting 4 returns 16 even though the journal is full. The distinct
event 11 returns 17. With no slots there is no confirmation, no handoff
to B and no store.

In a separate fault fixture, the journal attempts a load from
`0x42000000` while A's live reading is there. A permission fault at EL0
closes this endpoint. The waiter receives 8 and there are no journal
stores. This test exercises one concrete mapping.

The [test](../tests/alerts.py) checks caller and server RAM, channel words,
exception order and single-stepped stores. Inspect `alerts.json` and
`switches.json` in the printed boot directories. The test also builds
and audits a separate threshold-nine variant in a temporary directory.
Only A's object changes among the role and kernel objects. The regular
ten boots all use one threshold-eight ELF.
