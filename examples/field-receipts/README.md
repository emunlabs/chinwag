# Queue a receipt offline and check it later

A device can make a decision while disconnected. When connectivity returns, an authorized operator can preserve the fingerprint of that decision in a private Cloudflare Artifacts Git repository. The signed receipt stays with the operator.

The Rust command hashes a local file and queues one digest. The bundled Cloudflare SDK adapter handles explicit publication and readback on a trusted Mac or Linux host. The device needs no Cloudflare credential.

## Try it locally

Start at the repository root. If you are already in `examples/field-receipts`, skip the first line. Stay in that directory for the SDK steps, since the CLI looks for `./sdk`. If you set `CARGO_TARGET_DIR`, adjust the binary path below. Use Rust 1.97.1 or a compatible newer toolchain. Building for the first time may fetch dependencies. Use Cargo's `--offline` flag when the crates are already cached.

```sh
cd examples/field-receipts
cargo test --locked
cargo build --locked
app=./target/debug/field-receipts
work=$(mktemp -d "${TMPDIR:-/tmp}/receipt.XXXXXX")
printf abc > "$work/sample"
"$app" queue "$work/sample" "$work/outbox"
```

Expected SHA-256 for the three sample bytes

```text
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

This smoke test uses an unsigned fixture. The queue command runs offline, needs no SDK and accepts any nonempty regular file. Repeating it yields the same entry. A changed file yields a different digest. A conflicting existing entry stops the command.

## Queue a verified receipt

First verify the signed device report against the exact request. The [field example](../permission-to-act/#follow-a-field-request-from-proposal-to-receipt) shows how to create a simulated report and set the two paths below. Keep the verified bytes stable in a private directory. Set `receipt` to that file and `outbox` to a private directory under your control, outside the source tree. If the verifier emits its own SHA-256, compare it with the printed digest before proceeding.

```sh
set -eu
app=./target/debug/field-receipts
digest=$("$app" queue "${receipt:?set receipt}" "${outbox:?set outbox}")
printf '%s\n' "$digest"
```

The queued file is `<digest>.sha256`. Its entire contents are 64 lowercase hex digits and one newline. Keep the original evidence separately. For a split deployment, transfer the queue entry to the trusted operator host through an authenticated channel and check the digest against your original record.

## Compare a set of signed reports

The [field audit](../permission-to-act/AUDIT.md#compare-a-fingerprint-offline) verifies the request and reports before queuing one deterministic inventory fingerprint. The queue itself does no signature verification.

## Publish one fingerprint

This step writes to a remote repository. Use a trusted checkout, Node.js 20+, Git at `/usr/bin/git`, and the Wrangler CLI on your PATH. Sign in to Wrangler on the operator host with a single account authorized to read the repository and manage its access tokens. The command passes only HOME and PATH to Node. Choose an existing private namespace and repository. Confirm who can read them. Publishing reveals the digest and Git metadata.

```sh
npm ci --prefix sdk --ignore-scripts --no-fund --no-audit
ref=$("$app" publish "$outbox" "$digest" "${namespace:?set namespace}" "${repo:?set repo}")
printf 'Verified commit %s\n' "$ref"
```

Save the full commit ID with the digest in a trusted record. The command prints it only after exact readback. No scheduler runs, and the local entry remains available.

Use the same commit ID to check it again without requesting a write.

```sh
"$app" readback "$outbox" "$digest" "$namespace" "$repo" "$ref"
```

A moving branch name or abbreviated commit ID fails validation. A successful readback prints the same 40-character commit ID.

## What the operator can verify

1. The CLI checks the queued bytes against the requested digest. The SDK receives the digest, destination and optional commit ID.
2. The adapter checks for a matching `field-<digest>` branch before writing. If one exists, it checks the fingerprint at that branch's exact commit. A mismatch stops publication.
3. For a new fingerprint, the adapter creates an isolated Git repository containing only `receipt.sha256`. It requests a 90-second repository write token, pushes the new branch without force, and attempts revocation even if Git fails. The [Artifacts Git protocol](https://developers.cloudflare.com/artifacts/api/git-protocol/) accepts a Bearer header, keeping the token out of the remote URL.
4. The SDK reads the raw bytes of `receipt.sha256` at the full commit ID and compares all 65 bytes. This confirms what the repository returned at that time.

After an interrupted write, keep the entry. Check the private branch and token status before retrying. Use `readback` with a known commit ID or repeat `publish` for the **same digest** to reconcile the existing branch. Never force an update to resolve a mismatch.

The fingerprint supports a later comparison against an independently verified receipt. This example cannot authenticate the signer, prove physical actuation, protect against replacement of local state or guarantee Git retention.
