# Did both reviewers see the same evidence?

The Pi says `REPLAY`. You have the request and the signed refusal. An engineer later finds the first receipt. You can now answer two different questions.

- **Who signed what?** Check the package, approval and receiver reports using the public keys you enrolled earlier.
- **Did we review the same set?** Compare a fingerprint of those inputs with a second reviewer. A missing receipt can change the evidence even when the summary stays the same.

Neither check can tell you whether the light blinked. Keep delivery on hold until you have independent evidence.

For a review machine with no device controls, use the [standalone verifier](../../tools/chinwag-audit/) instead of the simulator. Run `chinwag-audit trust REQUEST REPORT...` with the same files as `room-light audit-json trust REQUEST REPORT...`. Both call the same library.

## Prepare a public-only review

Complete [the field simulation](README.md#follow-a-field-request-from-proposal-to-receipt) through the replay refusal. Stay in that shell. The simulation puts all three test roles on one machine. For this exercise, copy the public files you trust from that kit.

```sh
(
    set -eu
    umask 077
    cd "$work"
    mkdir trust evidence
    cp kit/pins/target kit/pins/builder.pub kit/pins/approver.pub kit/auditor/device.pub trust/
    cp request.json accepted.json refused.json evidence/
)
```

On a separate review machine use a trusted build of `room-light`. Authenticate the expected target and all three public keys independently of the evidence. Anyone can generate their own matching keys and reports. Keep the original kit private. Public keys contain no signing secrets, but the request and reports can disclose operational details. Use a private handoff.

## Verify the original request and each delivery

Run from the directory containing `trust/` and `evidence/`. The simulation sets `app` to an absolute path. On another machine place the trusted binary on your PATH. The following commands only read files.

```sh
app=${app:-room-light}
"$app" inspect-json trust evidence/request.json evidence/refused.json
"$app" audit-json trust evidence/request.json evidence/refused.json
"$app" audit-json trust evidence/request.json evidence/refused.json evidence/accepted.json
```

| Command | What the reviewer learns |
| --- | --- |
| `inspect-json` with the replay | The receiver signed a report bound to these exact request bytes and this device name. A refusal can be authentic even when the underlying request was invalid. Request fields remain claims. |
| `audit-json` with the replay | The builder signed this package, the approver signed a grant for its digest and target, and the receiver signed the replay finding. The ID was consumed. The original result is still missing. |
| `audit-json` with both reports | The same receiver also reported a simulation. The finding becomes `SIMULATED`. A simulation says nothing about a physical effect. |

**Exit 0 from `audit-json` means the supplied chain verified.** A refusal or replay can pass that check. Read `device_finding` separately. Every result has `physical_outcome: "UNKNOWN"` and `retry_allowed: false`.

**Exit 4 from `audit-json` means stop.** Missing, malformed or mismatched inputs give `INVALID` with no partial findings. Authenticated reports can also produce `HELD` or `CONFLICT`. Preserve those reports for review. No exit-4 result produces an inventory. Treat any other failure, missing output or malformed JSON as inconclusive.

## Compare a fingerprint offline

This optional step uses `jq` and the [field receipt queue](../field-receipts/). It creates a new private directory and queues one SHA-256 fingerprint locally. Nothing is uploaded. On the original machine the queue source is next to the field example. Its locked dependencies must already be cached. To prepare in advance, run `cargo fetch --locked --manifest-path examples/field-receipts/Cargo.toml` from the repository root while online. On another machine set `queue` to a trusted field-receipts executable first.

```sh
(
    set -eu
    umask 077
    if [ -z "${queue:-}" ]; then
        src=$(dirname "$app")/../../../field-receipts
        cargo build --offline --locked --manifest-path "$src/Cargo.toml"
        queue="$src/target/debug/field-receipts"
    fi
    review=$(mktemp -d "${TMPDIR:-/tmp}/review.XXXXXX")
    "$app" audit-json trust evidence/request.json evidence/accepted.json evidence/refused.json >"$review/audit.json"
    jq -ceS 'select(.provenance_verified == true) | .evidence_inventory |
      select(.schema == "chinwag.field-evidence.v1")' "$review/audit.json" >"$review/inventory.json"
    "$queue" queue "$review/inventory.json" "$review/outbox"
    printf 'Private review files in %s\n' "$review"
)
```

Compare the printed digest through an authenticated channel. Use the same encoding at both ends, compact JSON with sorted object keys and one trailing LF as written by `jq -ceS`. Hash only the inventory. The full summary also counts duplicate deliveries.

The inventory covers the logical target, SHA-256 of each public key file, SHA-256 of the exact request containing the signed package and grant, and the sorted unique SHA-256 digests of the signed reports. Reorder the two reports or add a copy and the fingerprint stays the same. Omit one and it changes. An inventory is a comparison aid. It cannot prove that nobody withheld a report, which is why `global_completeness_proved` is false.

## Trust boundary

- Use a stable trusted parent directory and explicit paths. The auditor accepts 1–64 reports. Each input must be a regular file of at most 65,536 bytes. It refuses a symlink at the final path component. It does not snapshot the filesystem.
- The example requires three distinct decoded ML-DSA-65 keys, separate typed JSON structures, exact canonical encodings and matching targets. A grant names a logical target. It does not attest the hardware, the software running on it or the receiver's historical key configuration.
- The audit checks the signed grant ID, action, output, package digest and a positive lifetime of at most 600 seconds. It reads neither the live ledger nor the current clock. The device may legitimately refuse a late delivery after expiry. The audit makes no assertion about current permission, freshness, revocation or clock accuracy.
- A replay and a refusal after durable recording both establish consumption under the example's receiver policy. A time-window refusal alone establishes only what happened to that delivery. See [the incident walkthrough](INCIDENT.md) for interrupted operations and escalation.
