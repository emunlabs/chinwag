# Did the command run?

A receiver records a one-use grant and then loses contact. Someone proposes sending it again. What can you actually prove?

## 1. Read the evidence offline

Run [the field example](README.md#follow-a-field-request-from-proposal-to-receipt) through the second delivery. Stay in the same shell. Set aside the first receipt and inspect only the retry.

```sh
"$app" inspect kit/auditor request.json refused.json
"$app" inspect-json kit/auditor request.json refused.json
```

Expect **CONSUMED**, **physical outcome UNKNOWN** and **retry_allowed false**. The signed replay report tells you the receiver had already recorded that ID. It cannot distinguish a crash immediately before the effect from one immediately after it.

Now give the auditor both reports and a duplicate.

```sh
"$app" inspect kit/auditor request.json accepted.json refused.json accepted.json
```

Expect **SIMULATED**, two verified reports, one repeated copy and one replay. The auditor reads up to 64 report files. It verifies the pinned receiver key, target and exact request digest before interpreting a decision. The displayed action and Unix expiry come from the supplied request. Treat those fields as untrusted claims. Inspection neither validates the grant nor checks current time. Keep the original bytes and the independently enrolled auditor directory.

| Finding | Operator response |
|---|---|
| MISSING | Locate the original signed report. Loss of contact leaves the result unknown. |
| CONSUMED | Stop retries. Obtain an independent observation from the device or operator. |
| REFUSED | Read the refusal for that delivery. Earlier attempts may have different outcomes. |
| HOST_OBSERVATION | A write or acknowledgment alone cannot establish a physical effect. |
| SIMULATED | Retain the report as evidence of a simulated action. |
| HELD or CONFLICT | Preserve the journal, all distinct reports and the original request. Escalate to the operator. |
| INVALID | Check the pinned key, device identity and request bytes before relying on any report. |

The text view fits 32 columns. JSON retains the full digest and counts. An invalid input suppresses the partial summary. Missing, held, conflicting or invalid evidence exits 4. Exit 0 indicates a recognized finding, including refusal. No result authorizes another operation. Advice is a local lookup. Even a suggestion to “retry just to confirm” has no path to dispatch.

## 2. Reproduce the uncertainty

From `examples/permission-to-act` run the following checks with Rust 1.97.1.

```sh
cargo test --locked --bin room-light spent_does_not_mean_acted -- --nocapture
cargo test --locked --test concurrent_delivery -- --nocapture
cargo run --locked --example contain
cargo test --locked --all-targets
```

The first test exits a child process on either side of a simulated effect. The observer counts zero and one respectively. Both retries produce the same decision. The second races sixteen fresh processes, checks one admission and verifies all sixteen signed reports. Crash injection exists only in the test harness. These are process exits, with no power cut or physical actuation.

## 3. Contain new work

Suppose an operator leaves while a receiver is offline. Stop issuing new grants. An authorized policy administrator must distribute a newer authenticated issuer epoch to each receiver. Track which receivers have installed it. An unreachable receiver may still accept an old grant until local expiry. Treat missing or regressed trusted time as a reason to hold. Preserve original records, including late reports. A delayed report cannot restore authority.

The `contain` rehearsal checks two distinct pinned ML-DSA reviewer keys over a static artifact, admits one synthetic worker, raises the issuer epoch and refuses the old grant. A replacement cannot be reserved until the simulation supplies a separate observation that the first worker is idle. If that observation never arrives, keep holding. A replacement needs its own authorization.

These controls are **separate simulations**. The reviewer signatures bind a digest and fixed context. They have no expiry and prove neither reviewer independence as people nor build provenance. The policy store expects already authenticated updates and a trusted clock. The lease covers one controller in one process. The rehearsal supplies the idle observation. None of those controls is wired into the Pi receiver. An attacker who restores every copy of state together or controls the operating system is outside this example.
