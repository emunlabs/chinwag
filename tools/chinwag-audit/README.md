# Chinwag Audit

An operator sends a command and loses the reply. The receiver later reports a replay. What can an incident responder verify without touching the device?

`chinwag-audit` checks the builder, approver and receiver evidence offline. It has no command to create a key, approve a request, contact a device or send another instruction. The [field simulator](../../examples/permission-to-act/) uses this same Rust library.

## Try the recorded case

Use Rust 1.97.1 on macOS or Linux. From the repository root, run the following commands. The initial build can fetch locked dependencies. No account, provider token, hardware or private key is needed.

```sh
cd tools/chinwag-audit
cargo build --locked --release
bin="$PWD/target/release/chinwag-audit"
cd tests/case
"$bin" trust request.json replay.json
```

Look for `"provenance_verified":true`, `"device_finding":"CONSUMED"` and `"physical_outcome":"UNKNOWN"`. The device says it recorded the approval ID. It could have stopped either before or after attempting the effect. Sending another command could repeat it.

Now add the original report. Compare the output with the recorded answer.

```sh
(
    set -eu
    actual=$(mktemp "${TMPDIR:-/tmp}/chinwag-audit.XXXXXXXXXX")
    trap 'rm -f "$actual"' EXIT
    "$bin" trust request.json first.json replay.json >"$actual"
    cmp "$actual" complete.json
    echo "Matched the recorded simulation"
)
```

The new finding is `SIMULATED`. The receiver reported a simulation. Physical outcome stays unknown and `retry_allowed` remains false. The repository fixture contains synthetic public material generated for this test. Its timestamps are historical. Never use these example keys as a trust root.

## Use it on a review machine

From the repository root, install the command with `cargo install --locked --path tools/chinwag-audit`. To build offline after preparing the cache, add `--offline`. Only the resulting executable, trusted public enrollment and case files are required on the review machine. Run it with an explicit enrollment directory and the original files.

```text
chinwag-audit TRUST REQUEST REPORT [REPORT ...]
```

- `TRUST` is an explicit directory with `target` (logical name, no newline) and three distinct ML-DSA-65 DER public keys, `builder.pub`, `approver.pub` and `device.pub`. Independently establish the expected name and keys. A matching bundle supplied by an untrusted source can prove consistency with its own keys.
- `REQUEST` contains the signed action and the approval bound to the signed package by SHA-256. Each report names the logical target and includes the digest of the exact request bytes. Use the original, unedited files, including their JSON encoding.
- Supply 1–64 reports. Keep files in a stable directory you control. Inputs are bounded to 65,536 bytes each. A final symlink is rejected. Parent directories must be trusted. No atomic snapshot across files is implied.
- Keep case data private. Names, report contents and fingerprints can identify an incident. Neither this command nor the library contacts a provider.

## Field evidence v1

Read the exit code **and** the JSON. A successful verification of a refusal is still a refusal.

| Exit | `device_finding` | Interpretation |
| --- | --- | --- |
| 0 | `REFUSED` | This delivery was refused. Earlier deliveries are separate. |
| 0 | `CONSUMED` | The grant was recorded. Seek independent evidence of the effect. |
| 0 | `SIMULATED` | A simulation was reported. |
| 0 | `HOST_OBSERVATION` | Host software reported a write or an acknowledgement. |
| 4 | `HELD`, `CONFLICT` | The evidence authenticates, but further review is required. Preserve all reports. |
| 4 | `INVALID` | At least one input is missing, malformed or inconsistent. No partial findings. |

Treat malformed output, missing output or any unexpected status as inconclusive. No result asserts freshness, authorization now, the identity of the physical machine, current enrollment, secure boot, or completeness of the supplied history.

Exit 0 includes an `evidence_inventory` with schema `chinwag.field-evidence.v1`. Two reviewers can [compare the inventory fingerprint](../../examples/permission-to-act/AUDIT.md#compare-a-fingerprint-offline) over an authenticated channel. Reordering or repeating a report does not change this set. Omitting a distinct report does. A matching set does not prove that both reviewers received every report.

## Embed the reader in Rust

Use the local package as a path dependency named `chinwag-audit`. The [library](src/lib.rs) returns a typed `Finding` and the same JSON as the CLI. The lower-level `device` inspection checks only receiver evidence. Use `audit` for the three-role check.

Run `cargo test --locked --offline --manifest-path tools/chinwag-audit/Cargo.toml` from the repository root after caching dependencies. The tests compare the API and CLI to the saved output, change report order, omit and duplicate reports, and check that invalid evidence returns no partial results.

For a handoff, branch on the finding even when the audit succeeds. A verified refusal can exit 0. A supervisor should never turn that exit code into a new command.

```rust
use chinwag_audit::{audit, Finding};
use std::path::Path;

let case = Path::new("tests/case");
let result = audit(&case.join("trust"), &case.join("request.json"),
                   &[&case.join("replay.json")]);
if result.finding() == Finding::Consumed {
    println!("The approval was recorded. Check the device before any further action.");
}
if let Some(digest) = result.inventory_sha256() {
    println!("Compare this inventory with the other reviewer: {digest}");
}
```

`inventory_sha256()` sorts object keys and includes the final newline even if your application enables `serde_json/preserve_order`. Use that fingerprint for comparisons. The serialized summary also counts duplicate reports. A hold or conflict can have verified signatures while still returning no fingerprint.
