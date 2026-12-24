# Did the command run?

The first receipt never arrived. A later delivery came back marked `REPLAY`. Did the light blink? **Stop further deliveries and keep the original request and all reports.** A fresh grant could repeat the operation.

## 1. Read the evidence offline

Run [the disposable field example](README.md#follow-a-field-request-from-proposal-to-receipt) through the second delivery. Stop before the optional receipt queue. Stay in the same shell, in the temporary directory. The following commands only read files. Never send a command to find out whether an earlier one ran.

First, pretend the original receipt is still in transit. Give the auditor only the signed replay report.

```sh
"$app" inspect kit/auditor request.json refused.json
"$app" inspect-json kit/auditor request.json refused.json
```

Look for `CONSUMED` and `Physical outcome UNKNOWN` in the text, and `"retry_allowed":false` in JSON. The receiver says it already recorded the ID. A crash immediately before the effect and one immediately after it can produce the same replay decision.

For independent verification of the builder and approver as well as the device, use [the offline audit](AUDIT.md). Preserve all reports and compare the evidence inventory when handing the case to another operator.

Now let the delayed original arrive. Verify it against the same request, then include it twice to model a duplicate copy.

```sh
"$app" verify kit/auditor request.json accepted.json
"$app" inspect kit/auditor request.json accepted.json refused.json accepted.json
```

The finding changes to `SIMULATED`. Two distinct reports verify, one copy repeats and one report says `REPLAY`. The delayed report adds evidence of a simulated action. It grants no new authority.

The auditor accepts up to 64 reports. It checks the signature, enrolled device name and exact request digest for each distinct report. The local kit creates all roles together. For evidence from another machine, first obtain the expected device name and public key through a trusted enrollment process. A key supplied with the reports alone cannot establish the sender's identity.

Compare **Device** with **Claimed target**. This fixture should show `unit-a` for both and `approve` for the claimed output mode (simulation). The target, action, output mode and Unix expiry are untrusted request fields. The inspector does not authenticate the grant or check current time.

## 2. Decide what to preserve

Use `verify` on each report separately to read the signed decision. Use `inspect-json` on the whole bundle to check the counts. Two similar refusals have different consequences.

| Signed decision alone | Finding | What the receiver reports |
|---|---|---|
| `REFUSED TIME WINDOW` | `REFUSED` | This delivery failed a time check before making a new claim. Earlier deliveries remain unresolved. |
| `REFUSED EXPIRED AFTER RECORDING` | `CONSUMED` | The receiver recorded the ID and then refused the effect. Keep the ID spent. |

Both count toward `reports.refused`. The separate counts are `reports.refused_time_window` and `reports.refused_after_recording`. A replay can also produce `CONSUMED`. Never infer physical completion from the summary.

If two distinct signed reports each imply a fresh claim for the same request, expect `CONFLICT`. For example, the receiver might report both a simulation and expiry after recording. Keep both reports even if one arrived later. Preserve the journal and seek independent evidence before resolving the discrepancy. A byte-for-byte copy adds no new observation.

| Finding | Operator response |
|---|---|
| MISSING | Locate the original signed report. Loss of contact leaves the result unknown. |
| CONSUMED | Stop retries. Obtain an independent observation from the device or operator. |
| REFUSED | Read the refusal for that delivery. Earlier attempts may have different outcomes. |
| HOST_OBSERVATION | A write or acknowledgment alone cannot establish a physical effect. |
| SIMULATED | Retain the report as evidence of a simulated action. |
| HELD or CONFLICT | Preserve the journal, all distinct reports and the original request. Escalate to the operator. |
| INVALID | Check the pinned key, device identity and request bytes before relying on any report. |

The inspection text fits 32 columns. Invalid evidence suppresses the partial summary even if other reports verified. Both inspection commands exit 4 for `MISSING`, `HELD`, `CONFLICT` or `INVALID`. Exit 0 includes refusals and consumed grants. No result authorizes another operation. The suggested next step comes from a local lookup and cannot dispatch anything.

## 3. Reproduce the decisions

Return from the temporary directory to the example using the variable set in the field walkthrough. Run these checks with Rust 1.97.1.

```sh
cd "${repo_root:?set repository root}/examples/permission-to-act"
cargo test --locked --bin room-light spent_does_not_mean_acted -- --nocapture
cargo test --locked --bin room-light expiry -- --nocapture
cargo test --locked --test conflicting_reports
cargo test --locked --test concurrent_delivery -- --nocapture
cargo run --locked --example contain
cargo test --locked --all-targets
```

Check that each focused test command ran matching tests and passed. Some tests capture CLI output and assert on it internally.

- `spent_does_not_mean_acted` exits a child process on either side of a simulated effect. The observer counts zero and one. Both retries produce the same decision. This tests process exits without a power cut or physical actuation.
- `expiry` uses controlled clock samples to check expiry before and after the claim. Both expiry cases have zero simulated effects. Only the latter records the ID. Separate signed reports exercise the auditor's classification.
- `conflicting_reports` signs a second observation after one simulated admission. It checks both report orders, identical copies, and a mixed bundle where one invalid report suppresses the summary.
- `concurrent_delivery` races sixteen processes, checks one admission and verifies all sixteen reports.
- `contain` rehearses the policy response below. The final command runs all test targets in this example.

## 4. Contain new work

Suppose an operator leaves while a receiver is offline. Stop issuing new grants. An authorized policy administrator must distribute a newer authenticated issuer epoch to each receiver. Track which receivers have installed it. An unreachable receiver may still accept an old grant until local expiry. Treat missing or regressed trusted time as a reason to hold. Preserve original records, including late reports. A delayed report cannot restore authority.

The `contain` rehearsal checks two distinct pinned ML-DSA reviewer keys over a static artifact, admits one synthetic worker, raises the issuer epoch and refuses the old grant. A replacement cannot be reserved until the simulation supplies a separate observation that the first worker is idle. If that observation never arrives, keep holding. A replacement needs its own authorization.

These controls are **separate simulations**. The reviewer signatures bind a digest and fixed context. They have no expiry and prove neither reviewer independence as people nor build provenance. The policy store expects already authenticated updates and a trusted clock. The lease covers one controller in one process. The rehearsal supplies the idle observation. None of those controls is wired into the Pi receiver. An attacker who restores every copy of state together or controls the operating system is outside this example.
