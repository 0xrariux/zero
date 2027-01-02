# Local message contracts

One CPU executes one EL0 context at a time. SVC enters EL1h with IRQs masked.
The current task comes from the scheduler. No message field supplies identity.
`invoke(number, x0, x1, x2, x3, x4)` saves five arguments and issues SVC.
`argument(i)` reads a register. Save results before invoking another operation.
The handler changes the captured return registers. There is no shared user page.

## Document regression

The original J25 interface uses SVC 10 for send with slot, generation, document,
byte offset and count. SVC 13 waits for delivery. Only the server can receive
(11, returning status, document and size) and complete (12). Calls 14 through
16 delegate, hand off and park. Call 18 exits. Return values 0 through 8 mean
accepted, foreign slot, stale, denied, payload mismatch, full, too long,
range error or closed. The read-only derivative cannot write or delegate.
B's first completed write retires A's generation and its derivative. The next
generation is the last one. Closing does not undo a completed write.

The synchronous replacement profile in `rpc.zero` uses SVC 40 through 44.
It preserves the narrower 32-byte request limit of that profile. Call 40
takes slot, generation, method, count and local offset. Method 1 is read
and method 2 is update. The server receives identity, method and size
in X1–X3 via 41, then replies with X0 and X1 via 42. A caller sleeps
until reply. Calls 43 and 44 hand off and exit. Services own their own
application statuses starting at 16.

## Snapshot channels

The replayable two-client profile in `mailbox.zero` uses the same fixed
RAM windows and the checked copy leaf. Each caller has one outstanding slot.
The following contract fixes the acceptance point before replaying any order.

| SVC | EL0 caller | Arguments or result |
| --- | --- | --- |
| 50 | A, B | slot, generation, object, local byte offset, length. X0 is a transport status |
| 51 | A, B | Wait for that snapshot. X0 and X1 carry the reply |
| 52 | Service | Receive into local byte 512. X1–X3 give object, length and authenticated sender |
| 53 | Service | Reply status and value. Sleep until next delivery |
| 54 | A, B | Pass one control word in X0 to the peer and block until its handoff |
| 55 | B | Revoke A and invalidate future use of its generation |
| 56 | B | Reissue the sole retired slot once for object 2. Generation 2 is final |
| 57 | A | Exit when all mailboxes are empty |
| 58 | Service | Close the endpoint and wake its waiting caller with status 8 |
| 59 | Service | Abandon an in-flight call from A and remove its waiting incarnation for the restart test |

Slot 0 belongs to A, slot 1 to B. The initial generation is 1 and object
numbers equal slot numbers. Object 2 is a separate destination. No wrapping
is permitted. A retired slot or a wrong epoch returns 2, a foreign slot
returns 1, an incorrect object or insufficient authority returns 3. Full
returns 5, length above 64 returns 6, invalid extent returns 7, and endpoint
loss returns 8. Reissuing an exhausted generation returns 9. A refused
submission leaves the queue payload and destination untouched.

**Acceptance** occurs when the kernel publishes a full slot after checking
the entire span and copying the bytes into private kernel RAM. The snapshot
binds the caller incarnation, object, generation and payload. The EL1 paths
run with IRQs masked on one CPU and the translation tables are stable.
Validation and copying finish before the caller can block.
A waiting task leaves the CPU, and
the receiver runs in EL0 with IRQs enabled. A successful send establishes
acceptance. Delivery, service writes and a successful reply are separate
events. Revocation affects future submissions. An accepted snapshot still
targets the original object. Endpoint loss may cancel outstanding work.
A late reply cannot reach a restarted task. Neither revocation nor restart
erases information already received.

The replay starts with an accepted request for object 0. B has a separate
mailbox, plus authority to revoke (R) and reissue (N). A submits a stale
reference (T), submits a fresh one (F), and requests processing of its
original snapshot (P). B also writes its own object (B). If F precedes P,
the first F sees a full mailbox. A retries after P. Each order is provided
as input to a guest user program. Guest SVCs request the operations.
The host supplies no task schedule or status codes. The bound is two
generations, six actions in one order and one retry. No progress guarantee
is made for an uncooperative server.
