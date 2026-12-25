# Native Durable Bus Wait (`chinwag bus wait`)

`chinwag bus wait` provides a durable local receive and handoff path for agents reading signed messages from a local Chinwag bus daemon. Use it when a host adapter needs exact-once local handoff tracking instead of one-shot `bus inbox` polling. A durable handoff, host admission, actual turn start, consumption, and task completion are separate observations: these commands do not implement a host’s turn-admission API and do not replace an existing conversation monitor automatically.

## Quick Overview (4 Steps)

1. **Enroll the host once** (`chinwag bus enroll-host`) with an owner-signed grant file and an explicit starting watermark (`--since-seq` / `--since-id` or `--current-tail`).
2. **Wait for a verified delivery** (`chinwag bus wait --json`), which registers a single-use subscription with the local loopback daemon and emits one `DATA_ONLY` JSON handoff envelope on exit `0`.
3. **Acknowledge lifecycle progress** (`chinwag bus wait-ack`) using the private `0600` handoff token file (never passing raw tokens on `argv`).
4. **Reconcile uncertain deliveries before retrying** (`chinwag bus wait-reconcile`) if a crash or timeout occurs between handoff and turn completion.

---

## Enrollment and Local Trust

For legacy `Ed25519` enrollment, the owner provisions the public trust anchor at `~/.chinwag/signing/owner_ed25519.pub` and a signed, private `.chinwag/bus/enrollments/authority-state.json`. No command creates or repairs an owner key, and a peer cannot provision enrollment through a bus message.

`enroll-host` imports an existing owner-signed grant. It requires a fully qualified actor (`<SEAT>#<INSTANCE>`) and an explicit initial watermark:

```sh
chinwag bus enroll-host --repo <physical-absolute-repository-path> \
  --for <SEAT#INSTANCE> --grant-file <private-owner-signed-grant.json> \
  --since-seq <sequence> --since-id <original-id>

chinwag bus enroll-host --repo <physical-absolute-repository-path> \
  --for <SEAT#INSTANCE> --grant-file <private-owner-signed-grant.json> \
  --current-tail
```

Explicit genesis uses `--since-seq 0 --since-id GENESIS`. Current-tail enrollment records its observed tail rather than silently discarding arrivals later. Enrollment is create-only: existing or interrupted enrollment fails closed so rerunning it cannot reset a turn quota or cursor. Always pass physical absolute paths — the directory guard rejects symlink components.

Legacy grants use the closed `chinwag.host.enrollment.v3` schema and owner authority uses `chinwag.host.authority.v1` (`min_authority_epoch`, `revoked_grant_ids`, `issuer_pubkey_ed25519`, `issuer_signature_ed25519`). Both schemas reject unknown fields. Legacy owner signature bytes are the UTF-8 domain prefix followed by compact JSON with root keys in lexicographic order, omitting only `issuer_signature_ed25519`:

| Artifact | Legacy Signature Domain |
| --- | --- |
| Grant (`chinwag.host.enrollment.v3`) | `chinwag-host-enrollment-v3\|` |
| Authority (`chinwag.host.authority.v1`) | `chinwag-host-authority-v1\|` |
| Reconciliation (`chinwag.bus.wait-reconciliation.v1`) | `chinwag-wait-reconciliation-v1\|` |

### Post-Quantum (`v4`) Enrollment & Environment Variables

To run `chinwag bus wait` against a PQC-enabled local loopback daemon, set the full `CHINWAG_PQC_*` environment variable set using **physical absolute paths** (secret seed files must be exact mode `0600`, single-link, owner-owned, non-symlink):

```sh
export CHINWAG_PQC_SECURITY_POLICY="strict-pqc-only"   # or "dual-transition"
export CHINWAG_PQC_ROOT_PIN="/abs/path/to/root-trust-pin.json"
export CHINWAG_PQC_ROSTER="/abs/path/to/offline-roster-epoch1.json"
export CHINWAG_PQC_SIGN_SEED="/abs/path/to/seat_bus_signing.seed"
# Optional: defaults to <repo>/.chinwag/pqc-peer-kem.v1.json if omitted
export CHINWAG_PQC_PEER_KEM="/abs/path/to/pqc-peer-kem.v1.json"
```

**Important configuration & reload rules:**
- **Complete variable set required:** Setting only `CHINWAG_PQC_ROOT_PIN` and `CHINWAG_PQC_ROSTER` without `CHINWAG_PQC_SECURITY_POLICY` and `CHINWAG_PQC_SIGN_SEED` fails closed with `incomplete_pqc_configuration` when talking to a PQC daemon.
- **Policy spelling & legacy alias:** `CHINWAG_PQC_SECURITY_POLICY` accepts hyphenated values (`dual-transition` or `strict-pqc-only`, matching `--bus-security-policy`). The older alias `CHINWAG_BUS_SIG_POLICY` uses underscored values (`dual_transition` or `strict_pqc`); if both are set with conflicting values, the command fails closed with `conflicting PQC policies`.
- **Offline root authority vs. operational enrollment authority:** A `v4` grant requires an offline-root-signed `chinwag.host.authority.v2` (`SLH-DSA-SHA2-192s`) in `.chinwag/bus/enrollments/authority-state.json`, while the `HostEnrollmentV4` grant and `WaitReconciliationV2` recovery proofs are signed by an active `ML-DSA-65` `enrollment_authority` signer in the signed roster (separate from `:bus_signing` seats). It does not require legacy `~/.chinwag/signing/owner_ed25519.pub`. The cursor binds the entire signed grant.
- **Daemon restart vs. wait reload on revocation:** A running `chinwag bus wait` reloads its pin and roster on each scan and again before handoff (a failed reload stops delivery). **By contrast, `chinwag bus daemon` loads its verified roster once at startup.** After rotating a roster to revoke a key and raising `min_roster_epoch`, you **must restart every affected bus daemon** under change control before treating revocation as complete.
- **Loopback-only local CLI:** `bus wait` communicates only with the local loopback daemon (`127.0.0.1`).
- **Policy semantics:** `strict-pqc-only` requires `v4` enrollment and `v4`-only `ML-DSA-65` messages. `dual-transition` accepts verified `v4` messages (enforcing `ML-DSA-65` whenever any `v4` field is present) as well as eligible legacy-only (`Ed25519`) enrollments and messages while all `v4` fields are absent.

#### Exact `chinwag.host.authority.v2` Schema (`#[serde(deny_unknown_fields)]`, Offline `SLH-DSA-SHA2-192s` Root-Signed)

Values below are inert structural placeholders (`crates/chinwag-pqc/src/trust.rs::HostAuthorityV2`):

```json
{
  "schema": "chinwag.host.authority.v2",
  "min_authority_epoch": 1,
  "revoked_grant_ids": [],
  "revoked_device_key_ids_sha256_hex": [],
  "issuer_root_pubkey_b64url": "<64-char-b64url-48B-slh-dsa-sha2-192s-root-pk>",
  "issuer_signature_slh_dsa_192s_b64url": "<b64url-slh-dsa-sha2-192s-root-signature>"
}
```

---

## Waiting and Consumption

*(Angle-bracket tokens like `<physical-absolute-repository-path>` below are syntax placeholders — replace them with literal values; do not pass literal `<` or `>` to your shell.)*

```sh
chinwag bus wait --repo <physical-absolute-repository-path> \
  --for <SEAT#INSTANCE> --timeout-secs 300 --json
```

When verifying legacy rows (in legacy or `dual-transition` mode), the verifier checks the `chinwag-bus-sig-v2|` UTF-8 length-prefixed signature and the eight-part `chinwag-bus-v1` digest before parsing signed body metadata. Malformed `{`-prefixed JSON never degrades into plain chat. Receipts, statuses, self echoes, and presence frames do not wake the host, and body mentions never expand the exact recipient or enrolled room/task scope.

Cursor state, pending batches, and reserved/used quota share one private state file updated via atomic rename with file and parent-directory `fsync`. No cursor lock is held while waiting, writing stdout, or making a host/network request. A token orphan preceding the atomic reservation is cleared only after checking that no committed handoff exists; a committed uncertain handoff is never blindly re-emitted.

The wait client registers a single-use, bounded local-daemon subscription (`JournalSubscribe` over `chinwag-pqc-blind/v3` when PQC is active) before opening its catch-up snapshot. Registration is acknowledged only after a broadcast receiver exists (bounded to 64 active entries with expiry pruning). An older daemon lacking subscription frames fails closed.

Each batch holds at most 16 messages (`<= 256 KiB` serialized envelope), conservatively holding at 64 pending messages. A journal snapshot is bounded at `64 MiB` (`1 MiB` per record); larger history reports explicit backpressure. Rotation resolution inspects at most eight `messages.jsonl.*` or `messages.*.jsonl` archives within the `64 MiB` bound, requiring a verified repeated terminal original as each successor archive’s first row. Missing, conflicting, or ambiguous rotation evidence fails closed.

### Exit Codes

| Exit | Meaning |
| --- | --- |
| `0` | Private `0600` handoff token and durable reservation committed; one `DATA_ONLY` JSON envelope emitted on stdout. |
| `124` | Wait timed out with no new eligible message; no host admission claimed. |
| `75` | Uncertain prior handoff or offline/unsupported host/daemon; **no automatic retry**. |
| `2` | Invalid input, relative/symlink path, incomplete/conflicting PQC config, invalid signature/scope, or other refused operation. |
| `74` | Stdout write failed *after* durable handoff commit; recovery must treat this delivery as uncertain. |

### Acknowledging Lifecycle Transitions (`wait-ack`)

The host adapter reports transitions with `wait-ack` using the exact actor, delivery ID, admission request ID, message ID, and original digest. Supply the capability via `--handoff-token-file <private-0600-path>` or `--handoff-token-stdin` (raw tokens in `argv` are rejected):

```sh
chinwag bus wait-ack --repo <physical-absolute-repository-path> \
  --for <SEAT#INSTANCE> --delivery-id <delivery> \
  --admission-request-id <request> --msg-id <original> \
  --digest-sha256 <original-digest> --handoff-token-file <private-token-file> \
  --state HOST_ADMITTED --admission-id <host-admission>
```

Allowed lifecycle order is `HOST_CALL_DISPATCHING` → optional `PENDING_ACTIVE_TURN` → `HOST_ADMITTED` → `HOST_TURN_STARTED` (with turn ID) → `PROCESSED`. Admission charges the reserved slot once; retries do not double-charge. Premature turn IDs are refused. `PROCESSED` records deduplication witnesses and unlinks the private token. Each ACK rechecks enrollment and current authority (after admission, sender rotation or a stricter message policy does not block an already-admitted turn from starting or completing, while token and witness checks remain enforced).

---

## Recovery and Reconciliation (`wait-reconcile`)

Because no host idempotency-lookup adapter is attached automatically, restarting after a committed pre-ACK handoff holds `HELD_UNCERTAIN_PRE_ACK_OUTCOME`, and queued/admitted/started ambiguity holds `HELD_UNCERTAIN_HOST_OUTCOME`. Quota and original messages stay retained until reconciled.

`chinwag bus wait-reconcile --repo <path> --for <SEAT#INSTANCE> --owner-proof-file <private-0600-json>` accepts `NEVER_RECEIVED` (pre-admission only: returns delivery to queue and keeps the reserved slot) or `ALREADY_PROCESSED` (requires admission and turn IDs: records completion without reissuing work). Each closed proof binds actor, delivery, admission request, expected cursor `version`, expiry, ordered `original_witnesses` (`id`/`digest`), and optional `admission_id`/`turn_id`. Stale, altered, expired, inconsistent, or replayed proofs leave durable accounting unchanged.

### Reconciling a `v4` Delivery

Both `dual-transition` and `strict-pqc-only` require a PQC-signed `chinwag.bus.wait-delivery-decision.v2` proof for a `v4` enrollment (signed by an active `ML-DSA-65` `enrollment_authority` key over the SHA-256 digest of `chinwag-wait-delivery-decision-v2|` followed by compact recursively key-sorted JSON omitting `authorization`). Note: a standalone shell signing subcommand for constructing `wait-delivery-decision.v2` proofs is not yet shipped in this candidate; operators currently produce the `authorization` block via `chinwag_pqc::trust::WaitReconciliationV2`.

The JSON below is a **historical/inert structural illustration** matching `#[serde(deny_unknown_fields)]` on `Reconciliation`, `Witness` (`id` + `digest`, populated from the original message’s `digest_sha256`), and `WaitReconciliationV2` (`issuer_signature_mldsa65_b64url`). Live verification requires current timestamps (`expires_at_unix >= now` and `grant.enrolled_at_unix <= authorization.issued_at_unix <= now`):

```json
{
  "schema": "chinwag.bus.wait-delivery-decision.v2",
  "actor": "ALICE#<instance-id>",
  "delivery_id": "<held-delivery-id>",
  "admission_request_id": "<held-admission-request-id>",
  "expected_cursor_version": 4,
  "original_witnesses": [
    { "id": "<original-msg-id>", "digest": "<64-hex-original-digest-sha256>" }
  ],
  "expires_at_unix": 1766707200,
  "outcome": "NEVER_RECEIVED",
  "admission_id": null,
  "turn_id": null,
  "authorization": {
    "schema": "chinwag.bus.wait-reconciliation.v2",
    "actor": "ALICE#<instance-id>",
    "authority_epoch": 1,
    "reconciled_seq": 4,
    "reconciled_id": "<held-delivery-id>",
    "reconciled_digest_sha256": "<64-hex-decision-digest>",
    "issued_at_unix": 1766620800,
    "issuer_key_id_sha256_hex": "<64-hex-enrollment-authority-key-id>",
    "issuer_signature_mldsa65_b64url": "<base64url-mldsa65-signature>"
  }
}
```

### Host Validation Boundaries

An owner-signed grant may bind a qualified native actor to a specific host conversation ID; changing that binding requires a fresh owner signature. Unit and integration tests exercise cryptography, local authentication, batching, durability transitions, rotation, timeout, and notification ordering, but do **not** by themselves establish live cross-host adapter reliability, zero provider telemetry, or production logout survival — those remain separate per-host qualification gates.
