# Security Policy

## Preview Status and Release Cutover Gate

Chinwag `v0.2.0` is currently a **pre-cutover preview candidate** (`chinwag` code `4e3fe41f`; technical gates `R1`–`R6` PASS on their scoped revisions). Verified scoped checks: `aarch64-apple-darwin` single-host firewall-open (`State = 0`) macOS `27.3` guest (`4e3fe41f`, all `23` workspace crates: `2,110` passed, `0` failed, `0` timeouts, `7` documented ignored — covering `12` standalone crates `854/2`, `chinwag-history-archive` `12`, `9` Tier 2 crates `248/1`, `19/19` CLI integration suites `118/118`, and `878/4` `chinwag-cli --lib`), `aarch64-unknown-linux-musl` (`fbe0b1a0`, all `12` Tier 1 crates byte-identical in `4e3fe41f`, `musl libc 1.2.6`, `815` passed across `11` Linux-active Tier 1 standalone crates incl. `13/13` `chinwag-pqc --release`, `158/158` `chinwag-swarm`, and safe `SLH-DSA-SHA2-192s` invocation from a `128 KiB` caller thread via a guarded `2 MiB` worker stack), `aarch64-unknown-linux-gnu` (`11/11` on `525acf5d`), `ADR-014` `0/0/0` across all `4` repos and all `6` shipping binaries/WASMs (`4e3fe41f` / `03d7f874` / `5f06c459`) against the approved `129`-key inventory, Cloudflare Workers (`5f06c459`, `67/67` unit/Miniflare tests + byte-for-byte reproducible WASMs + `14/14` live staging edge checks on `5fdd6cd8`; account inventory confirms `chinwag-hosted-relay` does not exist in production), and **§ 4.1 #1 physical two-host `aarch64-apple-darwin` pairing (`fbe0b1a0`, prior to the `chinwag-cli`-only `4e3fe41f` hardening commit)** verifying `--relay-only` blind-relay delivery with automatic in-band KEM discovery (zero manual KEM descriptor copy), default-mode direct-P2P delivery, and Epoch `3→4` revocation plus daemon restart refusal (default-mode relay-URL retention and `direct ↔ pinned-relay` migration policy are unit-tested only; live blocked-UDP fallback from default mode was not separately exercised on the physical hosts). **Gate `R7` release authorization is required before any release tag (`-rc.*` or stable); locked-screen and reboot macOS Secure Enclave persistence, production edge readiness, and clean-machine `v0.2.0-rc.*` smoke (§ 4.1 #2–#4) remain open before any stable GA tag (`v0.2.0`) or production promotion.** No production switch has occurred. Do not deploy untagged branch builds in production or treat preview builds as signed releases. See [docs/RELEASE-ACCEPTANCE-CRITERIA.md](docs/RELEASE-ACCEPTANCE-CRITERIA.md) and [docs/TEST-PLAN.md](docs/TEST-PLAN.md) for the blocking qualification gates and executable test plan.

For post-quantum transition context, see [RFC 9794](https://www.rfc-editor.org/rfc/rfc9794.html) (used here for terminology only, without implying external certification), the [IANA HPKE Registry](https://www.iana.org/assignments/hpke/hpke.xhtml), and the [NSA advisory on transitioning to post-quantum cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/).

---

## Post-Quantum Cryptographic Architecture (`RFC 9794` Terminology)

| Layer | RFC 9794 Category | Algorithm / Suite | Key / Wire Sizes | Scope & Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Offline Root Authority** | **PQ-only authentication** | `SLH-DSA-SHA2-192s` (NIST FIPS 205) | `48 B` pk / `96 B` sk / `16,224 B` sig | Offline root key signs `OfflineRosterBundleV2` (`<= 2 MiB`). Heap-boxed signatures on a guarded `2 MiB` worker stack in `chinwag-pqc` (`#![forbid(unsafe_code)]`). |
| **Operational Signing** | **PQ-only authentication** | `ML-DSA-65` (NIST FIPS 204) | `32 B` seed / `1,952 B` pk / `3,309 B` sig | Used across `chinwag-bus-sig-v4` (`chinwag-cli/src/bus_v4.rs`), `/room/genesis/v2/*` room discovery & in-band `chinwag.pqc-peer-kem.v1` descriptors, `chinwag-claim` v2, `CHWGCE02`/`CWCARD02`, `chinwag-slack-contract` v2, Git commit attestations v2 (`chinwag-signing`), `chinwag-acu` receipt chains, and explicit `k`-of-`n` quorum in `chinwag-omp` (`bls12_381_aggregate_sig` removed). |
| **Default Envelope KEM** | **PQ/T hybrid confidentiality** | `X-Wing` (`X25519-MLKEM768`, IANA `0x647a`) + `HKDF-SHA256` (`0x0001`) + `ChaCha20Poly1305` (`0x0003`) | `1,216 B` pk / `1,120 B` enc (`7,898 B` fixed header) | Default suite for `CHWGHPKE` v3 (`<= 8,192 B` fixed header cap), `EMUNVLT2` Git-note seed capsules, `CHWGCE02`, `CWCARD02`, and `chinwag-acu` envelopes. |
| **Strict Pure-PQ Envelope KEM** | **Pure PQ confidentiality** | `ML-KEM-768` (NIST FIPS 203, IANA `0x0041`) + `HKDF-SHA256` (`0x0001`) + `ChaCha20Poly1305` (`0x0003`) | `1,184 B` pk / `1,088 B` enc (`7,866 B` fixed header) | Pure-PQ option for `CHWGHPKE` v3 (`<= 8,192 B` fixed header cap), `CHWGCE02`, `CWCARD02`, and the pure-PQ non-ACU companion sidecar in `chinwag-acu`. |
| **Outer Transport Carrier** | **PQ/T hybrid confidentiality (defense-in-depth)** | QUIC/TLS 1.3 `X25519MLKEM768` (`0x11ec`) | Negotiated per connection | `iroh 1.4.1` (`tls-aws-lc-rs`) + `noq-proto 1.4.0` (`rustls-aws-lc-rs`) backed by `aws-lc-rs 1.20.0`. Negotiated `X25519MLKEM768` is verified directly on live PQC connections before accepting streams or sealing payloads (`ring` removed from default workspace builds). |
| **Offline Successor Backup** | **PQ/T hybrid confidentiality** | `age1pq1...` (`mlkem768x25519`) | Standard `age` format | Compatible with native post-quantum `age v1.4.0` for customer-controlled offline root key backups. |

### Verify-Before-Decrypt (`CHWGHPKE` v3) & Conditional `K2`
For a configured `CHWGHPKE` v3 frame, the receiver validates magic bytes, version/suite IDs, `CRC-32C`, timestamp freshness, monotonic `ReplayWindow`, recipient key ID, and origin `ML-DSA-65` signature (`K1`) **before** invoking key encapsulation mechanism (KEM) decapsulation or AEAD opening. The `K2` slot reserves `3,309 B` in the fixed header and is verified when countersigned relay mode (`--pqc-relay-k2-pub` / `FLAG_CLOUD_RELAY_K2_SIGNED`) is configured. Ordinary `iroh` blind relays cannot attach a `K2` countersignature inside an encrypted QUIC stream; when `--pqc-relay-k2-pub` is not set, Room Discovery v2 daemons accept relayed `K1`-only frames strictly from the admitted Room v2 peer (`--network-peer-pqc-key-id`, verified before decapsulation). Forged, tampered, replayed, wrong-peer, or unsealed frames fail closed with `0` HPKE decapsulations.

### `ML-DSA-65` Room Discovery v2 & Automatic In-Band Peer KEM Exchange
Networked daemons under `--bus-security-policy strict-pqc-only` authenticate exclusively with `ML-DSA-65` over `/room/genesis/v2/{challenge,ws,peer}` (`<= 24 KiB` frame cap, reusing `COORDINATOR_SIGNING_KEY_V2` and `ACTOR_*_PUBLIC_KEY_V2` within Cloudflare's `5,120 B` env cap) and refuse legacy v1 Ed25519 `--network-coordinator` flags before any network request (`strict_pqc_requires_room_v2`, exit `2`). Each daemon signs its `chinwag.pqc-peer-kem.v1` descriptor (`X-Wing 0x647a` or `ML-KEM-768 0x0041`) with `--pqc-sign-seed` and embeds it inside `AdvertisementV2`; receiving peers verify coordinator `ReceiptV2` (via `--network-coordinator-pqc-pub`, `coordinator_key_id = sha256_hex(pk_bytes)`), `AdvertisementV2`, and `pqc_peer_kem_json` locally against `OfflineRosterBundleV2` (looking up `--network-peer-pqc-key-id`, copied directly from the verified roster's `key_id_sha256_hex` — computed as `SHA-256("chinwag-key-id/v1\0" || "ml-dsa-65" || "\0" || pk_bytes)`) with **zero coordinator trust** and **zero manual KEM descriptor copying** (`--pqc-peer-kem-dir` remains an optional explicit local override; without `--pqc-peer-kem-dir`, freshly verified in-band KEM discovery takes precedence over any stale `.chinwag/pqc-peer-kems/` file).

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
4. **Keep local CLI traffic on loopback & pair cross-host via Room Discovery v2:** Local PQC commands (`bus send`, `bus receipt`, `bus network-status`, `bus wait`) talk strictly to the local loopback daemon (`127.0.0.1`). Cross-host `strict-pqc-only` daemons pair over `/room/genesis/v2/*` with automatic roster-verified in-band `chinwag.pqc-peer-kem.v1` discovery (zero manual descriptor copying; `--pqc-peer-kem-dir` remains optional), supporting both `--relay-only` blind-relay and default mode (direct-P2P fast path with automatic pinned blind-relay fallback behind NATs or firewalls).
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
   - On the hosted coordinator, `/room/genesis/v2/{challenge,ws,peer}` and `/room/genesis/claim` use `ML-DSA-65` exclusively (`strict-pqc-only` refuses legacy v1 Ed25519 room routes before any network request); legacy `/room/genesis/v1/*` WebSocket attach and optional TURN minting remain `Ed25519` only for non-strict `dual-transition` compatibility.
   - Four non-bus operations in `bus_run.rs` (room advertisement, claim dispatch, ACU share, review handoff) are authenticated receipt-only handlers.
   - `dual-transition` accepts eligible legacy-only (`Ed25519`) frames until operators advance to `strict-pqc-only`.
4. **Key custody status on macOS:** Foreground and unattended LaunchAgent Secure Enclave checks passed on Apple Silicon, but locked-screen use and persistence across reboot remain unproven; unattended cutover hosts use explicit `0600` zeroized FIPS 204 software seeds with zero silent fallback.
5. **No completed production cutover yet:** § 4.1 #1 physical two-host `aarch64-apple-darwin` pairing passed on `fbe0b1a0`; live key issuance, locked-screen/reboot macOS Secure Enclave confirmation (§ 4.1 #2), Cloudflare production edge readiness (§ 4.1 #3, including replacing legacy compile-time allowlists on production relays), clean-machine `v0.2.0-rc.*` smoke (§ 4.1 #4), and signed `v0.2.0` release tags remain held pending final authorization.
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
| `strict_pqc_requires_room_v2` / `conflicting_room_coordinator_config` (exit `2`) | Legacy Ed25519 `--network-coordinator` passed under `strict-pqc-only`, or v1 and v2 room coordinator flags mixed. | Pass `--network-coordinator-pqc-pub <ABS_B64URL_FILE>`, `--network-peer-pqc-key-id <64-HEX>`, and `--pqc-sign-seed`, and remove `--network-coordinator`. |
| `pqc_peer_key_not_enrolled` (exit `2`) | `--network-peer-pqc-key-id` is missing, expired, or revoked in `OfflineRosterBundleV2` (or hashed raw pubkey instead of copying `key_id_sha256_hex`). | Copy the remote peer's active `bus_signing` `key_id_sha256_hex` directly from the verified roster (or distribute the rotated roster and restart affected daemons). |
| `pqc_peer_kem_missing` | Neither an explicit `--pqc-peer-kem-dir` override file nor a verified in-band Room v2 KEM descriptor is available under `strict-pqc-only`. | Wait for the remote peer to publish a valid `AdvertisementV2` over `/room/genesis/v2/peer` or supply an explicit `--pqc-peer-kem-dir` override. |
| `pqc_path_changed` | The verified transport path changed between initial stream admission and journal publication or ACK write in a disallowed way: either a local publish left loopback (`local && !local_publisher_path(conn)`), or a `direct -> relay` transition occurred where `!local`, Room Discovery v2, unpinned `--pqc-relay-k2-pub`, and `K1` matching `--network-peer-pqc-key-id` did not all hold (`relay -> direct` is always permitted as a transition; a failed re-admission check returns `pqc_peer_not_admitted`). | For cross-NAT/firewall Room v2 pairing over an ordinary blind relay, omit `--pqc-relay-k2-pub` (or pass `--relay-only` on both daemons to pin the session to the blind relay); when `--pqc-relay-k2-pub` is intentionally pinned, use a K2-countersigning relay or keep the path stable; keep local CLI publishes on loopback (`127.0.0.1`). |
| `pqc_origin_not_enrolled` / `pqc_roster_expired` | Sender key is missing/revoked in the daemon’s loaded roster, or the roster expired (`now > expires_at`). | Rotate/distribute a fresh valid roster + pin and **restart affected daemons**. |
| `chwg_hpke_v3_rejected` | The receiver rejected this frame during receive, pre-decrypt verification (`CRC-32C`, freshness, replay window, `K1`, or conditional `K2`), or subsequent envelope open/decode. *(This generic error does not pinpoint which step failed or count decapsulations.)* | Review the route, trust inputs, clock sync (transport default `DEFAULT_MAX_CLOCK_SKEW_MICROS = 300_000_000`, i.e., `±5 minutes / 300s`; keep hosts NTP-synced well within that bound), distinct `K1` per host/root, peer KEM descriptor, and recorded diagnostics. |
| `OfflineRosterBundleV2 verification failed` (exit `2`) / `REFUSED:` policy guard (exit `3`) | Exit `2`: pin/roster mismatch, binary digest mismatch, tampered bytes, or roster epoch below `--min-epoch`/pin floor. Exit `3`: `chinwag-pqc-ceremony` policy refusal (e.g., attempting `--min-epoch < pin.min_roster_epoch` or accessing live `~/.chinwag/signing` without `--allow-live-cutover`). | Stop and inspect inputs; **never lower `min_roster_epoch`**. |
| `bus wait` exits `0` / `2` / `74` / `75` / `124` | `0`: durable `DATA_ONLY` handoff committed; `2`: invalid/refused input; `74`: stdout write failed after durable handoff (treat as uncertain); `75`: uncertain/offline/unsupported (no automatic retry); `124`: timeout. | Reconcile `74`/`75` before any retry (`crates/chinwag-cli/docs/native-wait.md`). |

---

## Reporting a Vulnerability

Please do not report security vulnerabilities through public GitHub issues.

Send vulnerability reports directly to **security@emunlabs.com** or via [emunlabs.com/contact](https://emunlabs.com/contact). Include a clear description of the issue, affected crate or component, reproduction steps or proof of concept, and any suggested mitigation.

We aim to acknowledge reports within 48 hours and coordinate disclosure once a fix is verified.
