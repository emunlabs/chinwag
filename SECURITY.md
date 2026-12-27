# Security Policy

## Preview Status and Release Cutover Gate

Chinwag `v0.2.0` is currently a **pre-cutover preview candidate** (`chinwag` code `a9481127`; technical gates `R1`–`R6` PASS on their scoped revisions). Verified scoped checks: `aarch64-apple-darwin` single-host firewall-open (`State = 0`) macOS `27.3` guest (`a9481127`, all `23` workspace crates: `2,096` passed, `0` failed, no timeouts reported in the retained execution transcript, `7` documented ignored — covering `12` standalone crates `849/2`, `chinwag-history-archive` `12`, `9` Tier 2 crates `248/1`, `19/19` CLI integration suites `118/118`, and `869/4` `chinwag-cli --lib`), `aarch64-unknown-linux-musl` (`a9481127`, `musl libc 1.2.6`, `810` passed across `11` Linux-active Tier 1 standalone crates incl. `13/13` `chinwag-pqc --release` and safe `SLH-DSA-SHA2-192s` invocation from a `128 KiB` caller thread via a guarded `2 MiB` worker stack), `aarch64-unknown-linux-gnu` (`11/11` on `525acf5d`), `ADR-014` `0/0/0` across all `4` repos (`18826a5c` public docs) and all `6` shipping binaries/WASMs (`a9481127` / `03d7f874` / `5fdd6cd8`) against the approved `129`-key inventory, and hosted Cloudflare staging Workers (`14/14` on `5fdd6cd8`, including org-scoped device approval and signed Slack team binding; account inventory confirms `chinwag-hosted-relay` does not exist in production). **Gate `R7` release authorization is required before any release tag (`-rc.*` or stable); physical two-host macOS room-coordinator pairing, locked-screen and reboot macOS Secure Enclave persistence, production edge readiness, and clean-machine `v0.2.0-rc.*` smoke (§ 4.1) remain open before any stable GA tag (`v0.2.0`) or production promotion.** No production switch has occurred. Do not deploy untagged branch builds in production or treat preview builds as signed releases. See [docs/RELEASE-ACCEPTANCE-CRITERIA.md](docs/RELEASE-ACCEPTANCE-CRITERIA.md) and [docs/TEST-PLAN.md](docs/TEST-PLAN.md) for the blocking qualification gates and executable test plan.

For post-quantum transition context, see [RFC 9794](https://www.rfc-editor.org/rfc/rfc9794.html) (used here for terminology only, without implying external certification), the [IANA HPKE Registry](https://www.iana.org/assignments/hpke/hpke.xhtml), and the [NSA advisory on transitioning to post-quantum cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/).

---

## Post-Quantum Cryptographic Architecture (`RFC 9794` Terminology)

| Layer | RFC 9794 Category | Algorithm / Suite | Key / Wire Sizes | Scope & Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Offline Root Authority** | **PQ-only authentication** | `SLH-DSA-SHA2-192s` (NIST FIPS 205) | `48 B` pk / `96 B` sk / `16,224 B` sig | Offline root key signs `OfflineRosterBundleV2` (`<= 2 MiB`). Heap-boxed signatures on a guarded `2 MiB` worker stack in `chinwag-pqc` (`#![forbid(unsafe_code)]`). |
| **Operational Signing** | **PQ-only authentication** | `ML-DSA-65` (NIST FIPS 204) | `32 B` seed / `1,952 B` pk / `3,309 B` sig | Used across `chinwag-bus-sig-v4` (`chinwag-cli/src/bus_v4.rs`), `chinwag-claim` v2, `CHWGCE02`/`CWCARD02`, `chinwag-slack-contract` v2, Git commit attestations v2 (`chinwag-signing`), `chinwag-acu` receipt chains, and explicit `k`-of-`n` quorum in `chinwag-omp` (`bls12_381_aggregate_sig` removed). |
| **Default Envelope KEM** | **PQ/T hybrid confidentiality** | `X-Wing` (`X25519-MLKEM768`, IANA `0x647a`) + `HKDF-SHA256` (`0x0001`) + `ChaCha20Poly1305` (`0x0003`) | `1,216 B` pk / `1,120 B` enc (`7,898 B` fixed header) | Default suite for `CHWGHPKE` v3 (`<= 8,192 B` fixed header cap), `EMUNVLT2` Git-note seed capsules, `CHWGCE02`, `CWCARD02`, and `chinwag-acu` envelopes. |
| **Strict Pure-PQ Envelope KEM** | **Pure PQ confidentiality** | `ML-KEM-768` (NIST FIPS 203, IANA `0x0041`) + `HKDF-SHA256` (`0x0001`) + `ChaCha20Poly1305` (`0x0003`) | `1,184 B` pk / `1,088 B` enc (`7,866 B` fixed header) | Pure-PQ option for `CHWGHPKE` v3 (`<= 8,192 B` fixed header cap), `CHWGCE02`, `CWCARD02`, and the pure-PQ non-ACU companion sidecar in `chinwag-acu`. |
| **Outer Transport Carrier** | **PQ/T hybrid confidentiality (defense-in-depth)** | QUIC/TLS 1.3 `X25519MLKEM768` (`0x11ec`) | Negotiated per connection | `iroh 1.4.1` (`tls-aws-lc-rs`) + `noq-proto 1.4.0` (`rustls-aws-lc-rs`) backed by `aws-lc-rs 1.20.0`. Negotiated `X25519MLKEM768` is verified directly on live PQC connections before accepting streams or sealing payloads (`ring` removed from default workspace builds). |
| **Offline Successor Backup** | **PQ/T hybrid confidentiality** | `age1pq1...` (`mlkem768x25519`) | Standard `age` format | Compatible with native post-quantum `age v1.4.0` for customer-controlled offline root key backups. |

### Verify-Before-Decrypt (`CHWGHPKE` v3) & Conditional `K2`
For a configured `CHWGHPKE` v3 frame, the receiver validates magic bytes, version/suite IDs, `CRC-32C`, timestamp freshness, monotonic `ReplayWindow`, recipient key ID, and origin `ML-DSA-65` signature (`K1`) **before** invoking key encapsulation mechanism (KEM) decapsulation or AEAD opening. The `K2` slot reserves `3,309 B` in the fixed header and is verified when countersigned relay mode (`FLAG_CLOUD_RELAY_K2_SIGNED`) is selected; ordinary `iroh` relay transit does not attach a `K2` signature. Forged, tampered, replayed, or unsealed frames fail closed with `0` HPKE decapsulations.

### Transition Modes (`dual-transition` vs. `strict-pqc-only`)
Bus signature policy, transport carrier policy, envelope KEM suite (`xwing-0x647a` vs. `ml-kem-768`), and historical archive compatibility are independent choices:
- **`dual-transition`** (CLI `--bus-security-policy dual-transition`, legacy env `CHINWAG_BUS_SIG_POLICY=dual_transition`): Enforces valid `ML-DSA-65` (`chinwag-bus-sig-v4`) verification whenever **any** `v4` field is present on a message. Eligible legacy-only (`Ed25519`) messages with all `v4` fields absent remain accepted during rollout, so **`dual-transition` is NOT downgrade-proof against stripped legacy-only frames**. Historical `EMUNVLT1` capsules remain read-only restorable while new `X25519Legacy` sealing is refused.
- **`strict-pqc-only`** (CLI `--bus-security-policy strict-pqc-only`, legacy env `CHINWAG_BUS_SIG_POLICY=strict_pqc`): Accepts only `chinwag-bus-sig-v4` (`ML-DSA-65`) and `CHWGHPKE` v3 (both hybrid `xwing-0x647a` and pure `ml-kem-768` are permitted in strict mode); rejects classical `Ed25519`-only bus authority and legacy `BUS_ALPN` connections before reading streams. Do not enable `strict-pqc-only` until every required host and seat has verified PQC installation receipts.

### Access Control Unit (`chinwag-acu`) Policy Evolution Continuity
`chinwag-acu` enforces access requiring **ACU approval plus either the recipient or the archive** (recipient + archive without the ACU is refused). Dynamic ciphertext-only policy evolution (`CHWGACU3` + `CHWGAEA2` — seat insertion, warm-fork sibling attachment, threshold escalation, revocation with rerandomization, and emergency lock — tested across epochs `1→6` while preserving `immutable_aead_blake3`) **retains its classical inner policy-evolution construction** in `v0.2.0`. Post-quantum cryptography covers policy/evolution receipt chains (`ML-DSA-65`), the pure `ML-KEM-768` (`0x0041`) non-ACU companion sidecar, and `CHWGHPKE` v3 share RPC transport. Any profile migration that would drop dynamic policy evolution is refused before mutating persisted state.

---

## Offline Verification & Exact Verifier Scope

Verification belongs to the user and does not require Emun Labs availability:

1. **What `chinwag-pqc-ceremony verify-roster` proves (and does not prove):** Obtain the trusted `root-trust-pin.json` (~420 B JSON holding the `48 B` `SLH-DSA-SHA2-192s` root public key) independently. Authenticate the release manifest and select the SHA-256 of the exact application binary bound to the roster. Running `verify-roster` confirms **only** that this roster is signed by that root pin, matches the expected binary digest (when bound), and satisfies your minimum epoch floor. **It does not inspect bus messages, commit attestations, or ACU policy history** — verify each signed record and access-policy history separately with its own verifier and trusted inputs.
2. **Pinned-key discipline:** A new public key supplied by an evidence producer is an unauthenticated claim to investigate until verified against an independently trusted pin.
3. **Non-downgrading epoch floor:** `verify-roster` enforces the pin’s `min_roster_epoch` by default and refuses any `--min-epoch` below it. Never lower a floor to make a check pass; stop, preserve the evidence, and inspect the inputs.

---

## Configuration boundaries

Keep trust pins and operational data outside the checkout. Example files
grant no permissions. Verify the exact approved account, bucket, service
reference and plan digest before any history pull. Use an operator-managed
CI policy to pin the admission, relay and ACU origins separately. A matching
domain suffix alone cannot authorize another endpoint. Treat example devices
as optional. A successful trial on one target establishes no support for a
different operating system, CPU or private native library.

## Mandatory Operational Security Rules

Operators configuring a provisioned PQC bus must follow all five rules:

1. **Use explicit `--seat <NAME>:bus_signing` roles:** Pass `--seat <NAME>:bus_signing` to `chinwag-pqc-ceremony init-root` for every bus signer. Passing `:bus` fails daemon startup (`pqc_roster_has_no_bus_signers`), and omitting `--seat` exits `2` before creating any file or key. Keep `enrollment_authority` and `root_custodian_approver` seats separate.
2. **Revocation requires distributing the new roster + bumped floor AND restarting every affected daemon:** `chinwag-pqc-ceremony rotate-roster` revokes keys from the retained set and signs a higher epoch (it has no add-seat option; provisioning replacement or overlap seats is a separate prerequisite). Running `chinwag bus daemon` processes load their verified roster **once at startup** (unlike `chinwag bus wait`, which reloads pin and roster on each scan). To revoke a seat: distribute the higher-epoch roster and raised `min_roster_epoch` pin together to all affected hosts, **restart every affected daemon under change control**, and verify the new epoch and refusal of the revoked identity. Until daemons are restarted and tested, report revocation as unconfirmed.
3. **Assign one distinct origin signing identity per host and sending repository root:** Sender sequence counters are tracked per repository root while receivers enforce a single 128-slot replay window per origin key ID. Copying one signing seed onto two hosts or two sending roots causes legitimate messages from the lagging counter to fail closed as replays.
4. **Keep local CLI traffic on loopback & expect direct-IP outbound peer routing:** Local PQC commands (`bus send`, `bus receipt`, `bus network-status`, `bus wait`) talk strictly to the local loopback daemon (`127.0.0.1`). Cross-host delivery flows daemon-to-daemon via an admitted room using verified peer descriptors and direct IP candidates (relay-only outbound PQC forwarding is refused in this candidate).
5. **Enforce `0600` permissions on secret files:** Store all seed and secret files mode `0600` (owner read/write only) and never pass raw seeds or handoff tokens on `argv`. Enforced checks by loader: bus signing seed loading (`crates/chinwag-cli/src/bus_pqc_ingress.rs`) enforces `O_NOFOLLOW`, regular file, single hard link, owner UID, and exact `mode & 0o7777 == 0o600` (refusing `0400`, special mode bits, group/world bits, and symlinks); `chinwag-pqc-ceremony` (`crates/chinwag-pqc/src/bin/chinwag-pqc-ceremony.rs`) enforces `O_NOFOLLOW`, regular file, single hard link, owner UID, and ordinary permission bits `mode & 0o777 == 0o600` (refusing `0400`, group/world bits, and symlinks); KEM seed ingestion via `MlDsa65Seed::load_from_0600_file_nofollow` (`crates/chinwag-pqc/src/mldsa.rs`, called directly by `bus_pqc_ingress.rs`) enforces `O_NOFOLLOW`, regular file, single hard link, owner UID, and rejects any group/world permission bits (`mode & 0o077 != 0`, permitting owner-only `0400`).

---

## Data Visibility Matrix

| Party | Visible Data | Not Visible / Protected | Custody & Retention |
| :--- | :--- | :--- | :--- |
| **Client / Enrolled Peer** | Plaintext payloads for authorized roles, sender/recipient addresses, signed receipts, local `OfflineRosterBundleV2` (`<= 2 MiB`). | Other seats' private seeds, offline root secret, non-addressed `CHWGHPKE` v3 payloads. | Local stores under customer control; non-downgrading epoch floor prevents rewind. |
| **Blind `iroh` Relay** | Outer QUIC/TLS 1.3 transport metadata: **endpoint identifiers, message timing, packet sizes, ALPN identifiers**. | Inner `CHWGHPKE` v3 plaintext payloads (`X-Wing` `0x647a` or pure `ML-KEM-768` `0x0041`) and AEAD-sealed bus/claim/ACU bodies. Outer QUIC stream carries verified `X25519MLKEM768` (`0x11ec`). | Ephemeral packet forwarding only. **Relay can correlate endpoints and timing.** |
| **Managed Coordinator** | Signed claim request/receipt metadata, `ML-DSA-65` public keys, pruned nonces, signed Slack contract metadata, and WebSocket/TURN session setup metadata. | Offline root secret, customer `CHWGHPKE` v3 sealed bus/ACU ciphertexts, ACU data payloads. | Bounded nonce pruning in durable coordinator state. |
| **Offline Reviewer** | Signed bundles, `root-trust-pin.json` (`48 B` root pk), `OfflineRosterBundleV2`, `PolicyEvolutionReceiptV2` chain, KAT fixtures. | Zero secrets required for offline verification. | Customer-controlled offline export. |

---

## Explicit Security Non-Claims & Classical Boundaries

Chinwag explicitly does **not** claim any of the following:

1. **No timing or endpoint-correlation anonymity:** A blind relay or network observer can observe endpoint identifiers, connection timing, packet sizes, and repeated routing tags. Do not rely on Chinwag for mixnet anonymity or traffic-analysis resistance.
2. **No hardware TEE or physical guarantee from signatures alone:** Valid signatures prove key-authenticated origin over signed bytes, not execution inside a hardware trusted execution environment (TEE) or physical/clinical measurement integrity.
3. **Explicit classical boundaries still present in `v0.2.0`:**
   - Outer `iroh` endpoint identities and transport ACKs still rest on `iroh`’s classical identity.
   - `chinwag-acu`’s dynamic policy-evolution core (`CHWGACU3` + `CHWGAEA2`) retains its classical inner construction beneath `v0.2.0`’s PQ receipts, pure-PQ sidecar, and `CHWGHPKE` v3 share RPC.
   - On the hosted coordinator, claim routes use `ML-DSA-65` while WebSocket attach and TURN minting remain `Ed25519`.
   - Four non-bus operations in `bus_run.rs` (room advertisement, claim dispatch, ACU share, review handoff) are authenticated receipt-only handlers.
   - `dual-transition` accepts eligible legacy-only (`Ed25519`) frames until operators advance to `strict-pqc-only`.
4. **Key custody status on macOS:** Foreground and unattended LaunchAgent Secure Enclave checks passed on Apple Silicon, but locked-screen use and persistence across reboot remain unproven; unattended cutover hosts use explicit `0600` zeroized FIPS 204 software seeds with zero silent fallback.
5. **No completed production cutover yet:** Physical two-host macOS room pairing, live key issuance, Cloudflare production deployment, and signed `v0.2.0` release tags remain held pending final authorization.
6. **Refusals and uncertainty are preserved:** A valid signature or receipt may record a refusal, `PUBLISH_ONLY`, or an unknown processing outcome. A missing report never authorizes retrying a consequential action automatically.

---

## Troubleshooting & Error Semantics

| Observed Error / Exit Code | Cause | Resolution |
| :--- | :--- | :--- |
| `pqc_roster_has_no_bus_signers` | Roster was minted with `:bus` (or no `:bus_signing` entries). | Re-mint with `--seat <NAME>:bus_signing`. |
| `incomplete_pqc_configuration` | Only a subset of PQC flags/env vars was set (for example, `CHINWAG_PQC_ROOT_PIN` + `CHINWAG_PQC_ROSTER` without `CHINWAG_PQC_SECURITY_POLICY` and `CHINWAG_PQC_SIGN_SEED`). | Supply the complete PQC variable/flag set (`cli` `--help` or `native-wait.md`). |
| `conflicting PQC policies` | `CHINWAG_PQC_SECURITY_POLICY` (`dual-transition` / `strict-pqc-only`) conflicts with legacy `CHINWAG_BUS_SIG_POLICY` (`dual_transition` / `strict_pqc`). | Set only `CHINWAG_PQC_SECURITY_POLICY` (or align both values). |
| `pqc_paths_must_be_absolute` | Relative path or symlink passed for pin, roster, seed, or peer KEM file. | Pass physical absolute paths with no symlink components. |
| `local query requires loopback daemon route` | Local PQC CLI (`send`, `receipt`, `network-status`) targeted a non-loopback address. | Point CLI at the local loopback daemon (`127.0.0.1`); federate cross-host via daemons. |
| `pqc_origin_not_enrolled` / `pqc_roster_expired` | Sender key is missing/revoked in the daemon’s loaded roster, or the roster expired (`now > expires_at`). | Rotate/distribute a fresh valid roster + pin and **restart affected daemons**. |
| `chwg_hpke_v3_rejected` | The receiver rejected this frame during receive, pre-decrypt verification (`CRC-32C`, freshness, replay window, `K1`, or conditional `K2`), or subsequent envelope open/decode. *(This generic error does not pinpoint which step failed or count decapsulations.)* | Review the route, trust inputs, clock sync (transport default `DEFAULT_MAX_CLOCK_SKEW_MICROS = 300_000_000`, i.e., `±5 minutes / 300s`; keep hosts NTP-synced well within that bound), distinct `K1` per host/root, peer KEM descriptor, and recorded diagnostics. |
| `OfflineRosterBundleV2 verification failed` (exit `2`) / `REFUSED:` policy guard (exit `3`) | Exit `2`: pin/roster mismatch, binary digest mismatch, tampered bytes, or roster epoch below `--min-epoch`/pin floor. Exit `3`: `chinwag-pqc-ceremony` policy refusal (e.g., attempting `--min-epoch < pin.min_roster_epoch` or accessing live `~/.chinwag/signing` without `--allow-live-cutover`). | Stop and inspect inputs; **never lower `min_roster_epoch`**. |
| `bus wait` exits `0` / `2` / `74` / `75` / `124` | `0`: durable `DATA_ONLY` handoff committed; `2`: invalid/refused input; `74`: stdout write failed after durable handoff (treat as uncertain); `75`: uncertain/offline/unsupported (no automatic retry); `124`: timeout. | Reconcile `74`/`75` before any retry (`crates/chinwag-cli/docs/native-wait.md`). |

---

## Reporting a Vulnerability

Please do not report security vulnerabilities through public GitHub issues.

Send vulnerability reports directly to **security@emunlabs.com** or via [emunlabs.com/contact](https://emunlabs.com/contact). Include a clear description of the issue, affected crate or component, reproduction steps or proof of concept, and any suggested mitigation.

We aim to acknowledge reports within 48 hours and coordinate disclosure once a fix is verified.
