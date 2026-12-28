# Chinwag Executable Test Plan (`v0.2.0`)

This test plan specifies the exact host matrix, commands, negative security assertions, and verification criteria used to qualify every Chinwag release against [docs/RELEASE-ACCEPTANCE-CRITERIA.md](RELEASE-ACCEPTANCE-CRITERIA.md).

**Reproducibility scope & current gate status:**
- **Current pre-tag status:** See [docs/RELEASE-ACCEPTANCE-CRITERIA.md](RELEASE-ACCEPTANCE-CRITERIA.md) § 5 — technical gates **`R1`–`R6` PASS** on their respective scoped revisions (`chinwag` code `4e3fe41f`, `chinwag-mesh` `03d7f874`, Cloudflare Workers `5f06c459`, and `chinwag-docs-public`), and **§ 4.1 #1 physical two-host `aarch64-apple-darwin` pairing PASSED on `fbe0b1a0`** (prior to the `chinwag-cli`-only `4e3fe41f` hardening commit). Gate **`R7`** (frozen attestation manifest, independent security and architecture sign-off, and explicit release-manager authorization) is required before **any** release tag (`-rc.*` or stable); **§ 4.1 #2–#4** remain open before any **stable GA tag (`v0.2.0`) or production promotion** (operator offline root ceremonies establish per-organization deployment trust roots separately from public `-rc.*` tagging).
- **Runs from a public checkout with zero private archives and zero operator secrets:** Tier 1 (`12` standalone open-source crates, `854` passed / `2` documented ignored on macOS; `815` passed / `0` failed on `aarch64-unknown-linux-musl` + `examples/permission-to-act`), Tier 3 (offline `chinwag-pqc-ceremony` drill), the standalone-crate rows of Tier 4, and the public source-tree scans + documentation build in Tier 6.
- **Requires additional inputs:** `chinwag-history-archive` requires the DuckDB shared library and an owned `0700` `TMPDIR`. Tier 2 (`10` private-snapshot/CLI workspace members), the `chinwag-cli` rows of Tier 4, and Tier 6 binary scanning of the full `chinwag` executable currently require the private macOS SQLite archive (`CHINWAG_PRIVATE_CRSQL_INPUTS`, temporary `v0.2.0` `GEN-09` waiver sunsetting strictly before `v0.3.0`), so external contributors cannot yet reproduce the full `chinwag` CLI build from the public checkout alone. Tier 5 live staging edge checks require fresh ephemeral OS-CSPRNG staging secrets (never production secrets), and Tier 6 binary key scanning requires a non-empty external `--forbidden-keys-file`.

---

## 1. Host & Toolchain Qualification Matrix

| Target Triple | Scope | Pinned Toolchain | Notes |
| :--- | :--- | :--- | :--- |
| **`aarch64-apple-darwin`** | Full CLI (`chinwag`, `chinwag-ci`, `chinwag-pqc-ceremony`), all `23` workspace members, `chinwag-mesh`, `19` CLI integration suites (`118` tests), and `chinwag-cli --lib` (`878` active + `4` documented ignored). | Rust `1.97.1` (Edition `2024`), `--locked` | Full `chinwag` CLI requires `CHINWAG_PRIVATE_CRSQL_INPUTS` under the temporary `v0.2.0` `GEN-09` waiver (`SHA-256: 89c28788…`, sunset before `v0.3.0`). Tier 1 (`12` standalone crates) requires zero private archives. |
| **`aarch64-unknown-linux-gnu`** | All `12` standalone Tier 1 crates, `chinwag-history-archive` (with DuckDB), and `chinwag-mesh`. | Rust `1.97.1` (Edition `2024`), `--locked` | Zero private macOS SQLite archive required. |
| **`aarch64-unknown-linux-musl` / `x86_64-unknown-linux-musl`** | Static musl PQC stack-safety torture (safe `SLH-DSA-SHA2-192s` invocation from a `128 KiB` musl caller thread via a guarded `2 MiB` worker stack) and standalone crypto/ceremony tests. | Rust `1.97.1` (Edition `2024`), `--locked` | Validates safe `SLH-DSA` invocation from a `128 KiB` musl caller thread via heap-boxed signatures on a guarded `2 MiB` worker stack. |
| **`wasm32-unknown-unknown`** | Hosted Cloudflare Workers (`hosted-relay` `mldsa65_workerd.wasm` + `swarm-coordinator-do` `index_bg.wasm`). | Rust `1.97.1`, `worker-build 0.8.7`, Node `>= 24.13.0` | Reproducible byte-for-byte parity checked via `verify-wasm-repro.sh`. |

### Clean-Home, Firewall & Multi-Packet ClientHello Notes
- **Clean-home discipline:** Run qualification tests with an isolated temporary `HOME` (`0700`, outside any Git checkout) so ambient host files cannot mask missing defaults.
- **macOS Application Firewall (`socketfilterfw`):** `bus_run::network_tests::local_receipt_and_posture_queries_do_not_publish_or_replay` deliberately binds a fresh unsigned test executable to a local non-loopback IPv4 interface to verify server refusal of non-loopback local queries. On macOS hosts with Application Firewall enabled (`State = 1`), unsigned test binaries stall on interactive firewall prompts. **Qualification rule:** Prefer an ephemeral firewall-open macOS VM (`socketfilterfw --getglobalstate` = `State = 0`) with Rust `1.97.1`, `git`, and `jj` installed rather than disabling a workstation firewall.
- **QUIC `X25519MLKEM768` multi-packet ClientHello (`noq-proto 1.4.0`):** `X25519MLKEM768` protects outer QUIC key exchange only (`iroh` endpoint authentication remains classical Ed25519). Observed with `tls-aws-lc-rs` and `noq-proto 1.4.0`: when a server rejects an unknown ALPN after receiving a multi-packet ClientHello, the server immediately fails the handshake with TLS alert `120` (`no_application_protocol`) while suppressing `CONNECTION_CLOSE` on the unvalidated handshake path, so a rejected client (including mismatched production clients) waits until its idle or admission deadline. `dispatch_listen::tests::loopback_pair_dispatches_once_and_refuses_replay_unknown_alpn_and_unpinned_peer` therefore bounds the negative test dial's `QuicTransportConfig::max_idle_timeout` (`2s`) while asserting the typed server `TransportErrorCode::crypto(120)` refusal directly.

---

## 2. Tier 1 — Standalone Open-Source Suites (Zero Private Archive, macOS & Linux)

Run from a clean clone of `chinwag` with Rust `1.97.1` (`unset CHINWAG_PRIVATE_CRSQL_INPUTS`). Covers **12 of the 23 workspace members**:

```bash
set -euo pipefail

# 1. Post-quantum core (13 tests: 4 ceremony CLI, 7 KAT/stack, 2 trust bootstrap & rotation)
cargo test --release -p chinwag-pqc --locked

# 2. Signed claims v2 (23), k-of-n ML-DSA-65 quorum (75), ACU Epochs 1->6 policy evolution (37),
#    CHWGHPKE v3 blind transport & Room Discovery v2 (158), signing (39 + 1 ignored), Slack v2 contract (8)
cargo test -p chinwag-claim --locked
cargo test -p chinwag-omp --locked
cargo test -p chinwag-acu --locked
cargo test -p chinwag-swarm --locked
cargo test -p chinwag-signing --locked
cargo test -p chinwag-slack-contract --locked

# 3. Static CI wrapper (179), cleanroom VM runner (44), OpenSpec parser (135),
#    host process management (16 + 1 ignored), tool grammar parser (127)
cargo test -p chinwag-ci --locked
cargo test -p chinwag-cleanroom-vm --locked
cargo test -p chinwag-spec --locked
cargo test -p chinwag-host-process --locked
cargo test -p chinwag-tool-grammar --locked

# 4. Standalone example smoke (no account, no API key)
cargo run --locked --manifest-path examples/permission-to-act/Cargo.toml -- --present

# 5. Linux static musl 128 KiB thread-stack torture test
#    (MANDATORY for release qualification gate R3; optional only during local macOS development)
cargo test --release --target aarch64-unknown-linux-musl -p chinwag-pqc --locked
# (or --target x86_64-unknown-linux-musl)
```

*Archive crate note:* `cargo test -p chinwag-history-archive --locked` (workspace member #13) requires zero private CRSQL archive, but requires the DuckDB shared library and an owned physical `0700` `TMPDIR`.

**Pass criterion:** Every standalone crate exits `0` with nonzero tests executed (`854` passed, `0` failed, `2` documented ignored: `1` in `chinwag-signing` and `1` in `chinwag-host-process`). Passing local KATs verifies conformance against published FIPS 203/204/205 and Wycheproof vectors; it is not NIST CMVP/FIPS validation or a third-party audit.

---

## 3. Tier 2 — Full CLI Workspace & Integration Suites (`aarch64-apple-darwin`)

Covers the remaining **10 private-snapshot/CLI workspace members** (together with the `12` Tier 1 crates and `chinwag-history-archive`, accounting for all **`23/23`** workspace members in `Cargo.toml`). Requires `CHINWAG_PRIVATE_CRSQL_INPUTS` pointing to a mode-`0700` directory containing `libchinwag_private_crsql.a` (mode `0400`). First verify the archive digest explicitly:

```bash
set -euo pipefail

# 0. Verify pinned private SQLite archive digest (GEN-09 waiver sunset: before v0.3.0)
printf '89c287885c768a38e948dc092407af02dd31638cad7e1191f849e547ef8493d2  %s/libchinwag_private_crsql.a\n' \
  "$CHINWAG_PRIVATE_CRSQL_INPUTS" | shasum -a 256 -c -

# 1. Static formatting, Clippy lints, and fail-closed active default-tree banned-crate check
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
tree="$(cargo tree --workspace --locked)"
if grep -Eq '(^| )(ring|aws-lc-fips-sys) v' <<<"$tree"; then
  echo "FAIL: forbidden crypto crate present in default workspace tree" >&2
  exit 1
fi

# 2. All 9 non-CLI snapshot/private-archive crates (exact Cargo package names;
#    chinwag-snapshot-read-owner-private is a shared helper crate with 0 direct unit tests,
#    exercised through chinwag-snapshot-session-private; chinwag-seed covers EMUNVLT2 & historical EMUNVLT1)
cargo test -p chinwag-snapshot-read-owner-private --locked
cargo test -p chinwag-snapshot-session-private --locked
cargo test -p chinwag-confirmed-initial-private --locked
cargo test -p root-confirmed-initial-consumer --locked
cargo test -p chinwag-mcp-private-anchored --locked
cargo test -p chinwag-editor-config-private --locked
cargo test -p chinwag-plugin-pack --locked
cargo test -p chinwag-test-fixtures --locked
cargo test -p chinwag-seed --locked

# 3. All 19 chinwag-cli integration suites ONLY (--test '*', 118 tests, incl. customer_zero_acme)
cargo test -p chinwag-cli --test '*' --locked

# 4. Full chinwag-cli --lib suite (878 active + 4 documented ignored — run in a firewall-open macOS VM with rustc 1.97.1, git, and jj;
#    set CHINWAG_RECOVERY_TEST_ROOT to an owned 0700 directory outside /private/tmp for bus_recovery_tests;
#    --test-threads=1 prevents process-global set_test_allowed_signers_file races across concurrent bus_run::network_tests)
mkdir -p "$HOME/recovery-test-root" && chmod 0700 "$HOME/recovery-test-root"
CHINWAG_RECOVERY_TEST_ROOT="$HOME/recovery-test-root" cargo test -p chinwag-cli --lib --locked -- --test-threads=1
```

**Expected integration suite coverage (`19/19` suites, `118/118` tests):**
`p0_adversarial` (`22`), `cursor_import` (`19`), `local_principal` (`13`), `init` (`9`), `initial_editor_handoff` (`8`), `live_coord_universal` (`8`), `customer_zero_acme` (`6`), `dispatch` (`5`), `board_scoped` (`4`), `cleanroom_cli` (`4`), `ui_v4_zero_jargon` (`4`), `c3_cross_version_restore` (`3`), `regressions_and_uigate` (`3`), `board_ci_sync` (`2`), `configure_dispatch` (`2`), `http_dispatch` (`2`), `seat_signing` (`2`), `history_dispatch` (`1`), and `ui_gate` (`1`).

**Published, justified workspace `#[ignore]` inventory (`7` total across all `23` workspace crates):**
- `chinwag-signing` (`1`): `repo::tests::child_cases::controlled_config_child` (`crates/chinwag-signing/src/repo_child_tests.rs`) — controlled subprocess child fixture invoked only by its parent test.
- `chinwag-host-process` (`1`): `owned_spawn::tests::fixture_child` (`crates/chinwag-host-process/src/owned_spawn_tests.rs`) — controlled subprocess child fixture invoked via `--ignored --exact` by its parent test.
- `chinwag-seed` (`1`): harness name `stage1_payload` in integration target `stage1_exec` (`crates/chinwag-seed/tests/stage1_exec.rs`) — replacement-binary child entrypoint invoked only by its parent exec test.
- `chinwag-cli --lib` (`4`): `execution_binding::test_support::p009_git_environment_probe_child` (`execution_binding_tests.rs`) and `execution_route_tests::p009_private_fake_worker_child` (`execution_route_tests.rs`) (subprocess child helpers invoked via `--ignored --exact` by their parent tests), plus `bus_wait_message::tests::preserved_original_verifies_without_resigning` and `bus_wait_cli::tests::preserved_original_drives_durable_handoff_without_resigning` (operator-supplied `CHINWAG_INTEROP_FIXTURE` historical interop tests).

**Pass criterion:** `0` failed, **`0` timeouts**, and zero undocumented ignored tests.

---

## 4. Tier 3 — Fail-Closed Offline Root Ceremony, Rotation & Refusal Drill

Run with `bash` in a disposable `0700` temporary directory (zero private archive required):

```bash
set -euo pipefail
DEMO_DIR="$(mktemp -d)"
chmod 0700 "$DEMO_DIR"
trap 'rm -rf "$DEMO_DIR"' EXIT

BIN_SHA="0000000000000000000000000000000000000000000000000000000000000000"
OTHER_SHA="ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"

cargo build --release -p chinwag-pqc --bin chinwag-pqc-ceremony --locked
CER="${CARGO_TARGET_DIR:-target}/release/chinwag-pqc-ceremony"

expect_refusal() {
  local want_rc="$1" want_text="$2"; shift 2
  set +e
  local out
  out="$("$@" 2>&1)"
  local rc="$?"
  set -e
  if [ "$rc" -ne "$want_rc" ]; then
    echo "FAIL: expected exit $want_rc, got $rc :: $out" >&2
    exit 1
  fi
  if [[ "$out" != *"$want_text"* ]]; then
    echo "FAIL: expected stderr containing '$want_text' :: $out" >&2
    exit 1
  fi
}

# Negative 1: Missing --seat MUST exit 2 before creating any directory, file, or key
expect_refusal 2 "init-root requires at least one --seat" \
  "$CER" init-root --out-dir "$DEMO_DIR/empty" --release-sha256 "$BIN_SHA"
test ! -e "$DEMO_DIR/empty"

# Positive 1: Mint independent customer root + Epoch 1 roster (repeat --seat per role)
"$CER" init-root --out-dir "$DEMO_DIR/epoch1" --release-sha256 "$BIN_SHA" \
  --seat ALICE:human --seat ALICE:authorized_merger \
  --seat ALICE:release_signing --seat ALICE:bus_signing \
  --seat BUILD:bus_signing --seat AUDIT:bus_signing

# Positive 2: Verify Epoch 1 offline (capture stdout to avoid pipefail SIGPIPE; expect CEREMONY_VERIFY_OK)
verify_e1="$("$CER" verify-roster --pin "$DEMO_DIR/epoch1/root-trust-pin.json" \
  --roster "$DEMO_DIR/epoch1/offline-roster-epoch1.json" \
  --release-sha256 "$BIN_SHA")"
grep -q "CEREMONY_VERIFY_OK" <<<"$verify_e1"

# Negative 2: Mismatched release SHA-256 MUST fail closed (exit 2)
expect_refusal 2 "RootTrustPinFile verification failed" \
  "$CER" verify-roster --pin "$DEMO_DIR/epoch1/root-trust-pin.json" \
  --roster "$DEMO_DIR/epoch1/offline-roster-epoch1.json" \
  --release-sha256 "$OTHER_SHA"

# Negative 3: Tampered roster bytes MUST fail signature verification (exit 2)
python3 -c 'p="'"$DEMO_DIR/epoch1/offline-roster-epoch1.json"'"; s=open(p).read(); open("'"$DEMO_DIR/tampered.json"'","w").write(s.replace("BUILD","BUILX",1))'
expect_refusal 2 "OfflineRosterBundleV2 verification failed" \
  "$CER" verify-roster --pin "$DEMO_DIR/epoch1/root-trust-pin.json" \
  --roster "$DEMO_DIR/tampered.json" \
  --release-sha256 "$BIN_SHA"

# Negative 4: Different independent root pin MUST reject Epoch 1 roster (exit 2)
"$CER" init-root --out-dir "$DEMO_DIR/other-root" --release-sha256 "$BIN_SHA" --seat BOB:bus_signing >/dev/null
expect_refusal 2 "OfflineRosterBundleV2 verification failed" \
  "$CER" verify-roster --pin "$DEMO_DIR/other-root/root-trust-pin.json" \
  --roster "$DEMO_DIR/epoch1/offline-roster-epoch1.json" \
  --release-sha256 "$BIN_SHA"

# Positive 3: Rotate to Epoch 2 and verify Epoch 2 at --min-epoch 2 (expect CEREMONY_VERIFY_OK)
"$CER" rotate-roster --root-sk "$DEMO_DIR/epoch1/root-a.sk" \
  --prev-roster "$DEMO_DIR/epoch1/offline-roster-epoch1.json" \
  --out-roster "$DEMO_DIR/offline-roster-epoch2.json" \
  --epoch 2 --release-sha256 "$BIN_SHA"
verify_e2="$("$CER" verify-roster --pin "$DEMO_DIR/epoch1/root-trust-pin.json" \
  --roster "$DEMO_DIR/offline-roster-epoch2.json" \
  --release-sha256 "$BIN_SHA" --min-epoch 2)"
grep -q "CEREMONY_VERIFY_OK" <<<"$verify_e2"

# Negative 5: Old Epoch 1 MUST be refused when --min-epoch is 2 (exit 2)
expect_refusal 2 "OfflineRosterBundleV2 verification failed" \
  "$CER" verify-roster --pin "$DEMO_DIR/epoch1/root-trust-pin.json" \
  --roster "$DEMO_DIR/epoch1/offline-roster-epoch1.json" \
  --release-sha256 "$BIN_SHA" --min-epoch 2

# Negative 6: Explicitly lowering --min-epoch below pin.min_roster_epoch MUST fail closed (exit 3)
python3 -c 'import json; d=json.load(open("'"$DEMO_DIR/epoch1/root-trust-pin.json"'")); d["min_roster_epoch"]=2; json.dump(d, open("'"$DEMO_DIR/pin-min2.json"'", "w"))'
expect_refusal 3 "REFUSED:" \
  "$CER" verify-roster --pin "$DEMO_DIR/pin-min2.json" \
  --roster "$DEMO_DIR/offline-roster-epoch2.json" \
  --release-sha256 "$BIN_SHA" --min-epoch 1

echo "TIER 3 CEREMONY DRILL PASSED"
```

---

## 5. Tier 4 — Negative Security & Adversarial Test Matrix

| Threat / Failure Mode | Automated Verification Target | Expected Fail-Closed Outcome |
| :--- | :--- | :--- |
| Tampered, replayed, wrong-key, or wrong-recipient `CHWGHPKE` v3 frame | `chinwag-swarm` (`signed_hpke/v3.rs`, *standalone*) & `chinwag-cli` (`bus_pqc_daemon_tests.rs`, *provisioned*) | Standalone `chinwag-swarm` counter tests prove **`0` HPKE decapsulations** on tampered, replayed, and wrong-key frames; provisioned `chinwag-cli` (`bus_pqc_daemon_tests.rs`) explicitly asserts `0` decapsulations for misaddressed recipients. Runtime handlers return generic `chwg_hpke_v3_rejected`. |
| Classical-only bus message or legacy ALPN under `strict-pqc-only` | `chinwag-cli` (`bus_pqc_daemon_tests`, `bus_v4`) *(provisioned)* | Legacy `BUS_ALPN` connections are refused before reading streams; on `BLIND_PQC_V3_ALPN`, valid outer `CHWGHPKE` v3 envelopes are verified-before-decrypt and decrypted before classical-only or forged inner bus messages are rejected at `bus_v4`. |
| `SLH-DSA-SHA2-192s` invoked from a `128 KiB` musl caller thread | `chinwag-pqc` (`128 KiB` caller / `2 MiB` guarded-worker stack test on `*-linux-musl`) *(standalone)* | Completes safely via heap-boxed signatures on a guarded `2 MiB` worker stack. |
| Profile upgrade attempting to drop `chinwag-acu` dynamic policy evolution | `chinwag-acu` (`check_18` Epochs `1→6`; `test_14` Epochs `1→5`) *(standalone)* | Refused before mutating persisted state; `immutable_aead_blake3` preserved across epochs. |
| Hostile Git checkout supplying `.chinwag/allowed_signers` | `chinwag-cli` (`seat_signing`, `cleanroom_cli`, `customer_zero_acme`) *(provisioned)* | Rejected (`InsideGitCheckout`); all verifiers read strictly from operator external paths (`0600`/`0700`, `O_NOFOLLOW`). |
| Unsigned `identity.toml` claiming `human` or `authorized_merger` | `chinwag-cli` (`agent_instance` unit tests) *(provisioned)* | Zero roles granted; privileged roles derive solely from verified `OfflineRosterBundleV2`. |
| Insecure secret file permissions or symlinks | `chinwag-pqc` (`mldsa`, ceremony) & `chinwag-cli` (`bus_pqc_ingress`) *(mixed)* | Recommended operational policy is exact `0600` for all secret files. Enforced checks: bus signing seed loading (`bus_pqc_ingress.rs`) enforces `O_NOFOLLOW`, regular file, owner UID, single link, and exact `mode & 0o7777 == 0o600` (refusing `0400`, special mode bits, group/world bits, and symlinks); `chinwag-pqc-ceremony` (`chinwag-pqc-ceremony.rs`) enforces `O_NOFOLLOW`, regular file, owner UID, single link, and ordinary permission bits `mode & 0o777 == 0o600` (refusing `0400`, group/world bits, and symlinks); KEM seed ingestion via `MlDsa65Seed::load_from_0600_file_nofollow` (`chinwag-pqc/src/mldsa.rs`, called directly by `bus_pqc_ingress.rs`) enforces `O_NOFOLLOW`, regular file, owner UID, single link, and rejects group/world bits (`mode & 0o077 != 0`, permitting owner-only `0400`). |
| Legacy `EMUNVLT1` sealing or `EMUNVLT2` tamper | `chinwag-seed` (`cargo test -p chinwag-seed --locked`) *(provisioned)* | New `EMUNVLT2` capsules seal with `X-Wing 0x647a`; historical `EMUNVLT1` capsules open read-only while new classical sealing is refused. |
| Oversized or cross-domain signed claim / Slack v2 envelope | `chinwag-claim`, `chinwag-slack-contract`, Workers *(standalone + edge)* | `413` on oversize (`> 16/24/32 KiB` caps), `400`/`401` on domain mismatch or 1-bit signature flip. |
| Legacy v1 Ed25519 room discovery, tampered in-band KEM, or wrong/revoked peer key | `chinwag-swarm`, `chinwag-cli` (`bus_pqc_room_tests.rs`), `swarm-coordinator-do` (`room-v2.test.cjs`) | Under `strict-pqc-only`, v1 Ed25519 `--network-coordinator` or mixed flags exit `2` (`strict_pqc_requires_room_v2` / `conflicting_room_coordinator_config`) with `0` HTTP requests; coordinator-tampered `pqc_peer_kem_json` fails closed before peer admission with `0` HPKE encaps/decaps; revoked `--network-peer-pqc-key-id` exits `2` (`pqc_peer_key_not_enrolled`); coordinator rejects tampered sigs (`401`), replays (`409`), and oversize frames `> 24,576 B` (`413`). |

---

## 6. Tier 5 — Companion Mesh Package & Hosted Cloudflare Workers

### 6.1 Standalone `chinwag-mesh`
```bash
set -euo pipefail
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```
Plus coordinator round-trip verification (`stego-encode` rejects fixed production seeds and requires CSPRNG key material).

### 6.2 Hosted Cloudflare Workers (`hosted-relay` & `swarm-coordinator-do`)
1. **Local unit, Miniflare/`workerd`, and reproducible WASM verification:**
   ```sh
   # From hosted-relay/
   npm test
   wrangler deploy --dry-run --env="" --outdir ../.local-check/bundle
   node workerd-smoke.cjs

   # From swarm-coordinator-do/swarm-coordinator-do/
   cargo test --locked

   # From workers repository root (CHECK17-MANIFEST.sha256 is the tracked Worker reproducibility
   # manifest; verify-wasm-repro.sh confirms Rust 1.97.1, 0 ring/aws-lc-sys/aws-lc-rs in lockfiles
   # and cargo trees, and byte-for-byte WASM parity)
   shasum -a 256 -c CHECK17-MANIFEST.sha256
   ./verify-wasm-repro.sh
   ```
2. **Live Cloudflare Staging Edge Suite (`14/14` checks against `--env staging` with fresh ephemeral OS-CSPRNG staging keys & distinct per-org admin tokens — never production secrets):**
   - **Staging coordinator Worker:** (1) fresh `ML-DSA-65` claim grant & cross-verified reply (`200`, `cache-control: no-store`), (2) idempotent replay → `outcome_resolution` (`200`), (3) 1-bit tampered signature → `401`, (4) oversized `24,577 B` body → `413`, (5) unauthenticated `/v1/mesh/*` → `400 unsupported`.
   - **Staging relay Worker:** (6) `/v2/pqc/health` (`200`, pure-Rust `ml-dsa-0.1.3-wasm32`, `host_imports_count: 0`, Cloudflare `5,120 B` env-var/secret cap satisfied with `43 B` b64url seed and `2,603 B` b64url public keys), (7) `/v2/pqc/verify-domain` valid `200` + cross-domain `400`, (8) `/v2/claims/verify-request` `200 verify_only: true` (mints no receipt), (9) `/v2/slack/beat/verify` allowed overlay host `200`, disallowed host `403`, oversize `32,769 B` `413`, (10) `/v1/auth/device/code` `200`, (11) unauthenticated `/v1/auth/device/verify` → **`401 unauthorized`**, (12) wrong bearer & cross-org admin token → **`403 forbidden`** while `/v1/auth/device/token` polling stays **`428`**, (13) same-org admin token → **`200 approved: true`**, replay → **`409`**, token exchange → **`200`**, (14) unauthenticated `/v1/slack/command` → **`401`**, valid HMAC for unenrolled team → **`404`** (zero mock leaks), and `/llms.txt` & `/v1/health` reflect the deployment overlay.

---

## 7. Tier 6 — Product Generality (`ADR-014`) & Public Documentation Gates

### 7.1 `ADR-014` Source + Compiled Binary/WASM Gate (`0 / 0 / 0`)
```bash
set -euo pipefail

# 1. Gate self-tests (26/26 PASS, including narrow GEN-09 negative test and fail-closed 0-key inventory checks)
python3 scripts/test-verify-generic-product.py

# 2. Source repository scan across ALL four shipping repositories (exit 0, 0 unwaived violations)
for repo in /path/to/chinwag /path/to/chinwag-docs-public /path/to/chinwag-mesh /path/to/cf-workers; do
  python3 scripts/verify-generic-product.py --repo "$repo"
done

# 3. Release binary & WASM scan (0 builder paths, 0 house markers, 0 forbidden operator keys)
#    Verify exact SHA-256 of the approved external key inventory before scanning;
#    verify-generic-product.py fails closed (exit 2) if --forbidden-keys-file parses 0 valid public keys
#    or fewer than --min-forbidden-keys deduplicated keys; then assert exact forbidden_keys_loaded equality.
KEY_FILE=/abs/path/to/external-operator-pubkeys.txt
APPROVED_KEY_INVENTORY_SHA256="<64-hex-approved-inventory-sha256>"
EXPECTED_KEYS=129   # exact approved deduplicated key count of KEY_FILE
test -s "$KEY_FILE"
printf '%s  %s\n' "$APPROVED_KEY_INVENTORY_SHA256" "$KEY_FILE" | shasum -a 256 -c -
scan_json="$(python3 scripts/verify-generic-product.py \
  --binary path/to/chinwag \
  --binary path/to/chinwag-pqc-ceremony \
  --binary path/to/chinwag-ci \
  --binary path/to/chinwag-mesh \
  --binary path/to/mldsa65_workerd.wasm \
  --binary path/to/index_bg.wasm \
  --forbidden-keys-file "$KEY_FILE" \
  --min-forbidden-keys "$EXPECTED_KEYS" \
  --json)"
printf '%s\n' "$scan_json" | python3 -c '
import json, sys
r = json.load(sys.stdin)
expected = int(sys.argv[1])
loaded = r["forbidden_keys_loaded"]
if r["status"] != "PASS" or r["total_violations"] != 0:
    raise SystemExit(f"ADR-014 binary scan failed: {r}")
if loaded != expected:
    raise SystemExit(f"Expected {expected} forbidden keys, loaded {loaded}")
print(f"ADR014_BINARY_SCAN_EXACT_OK keys={loaded}")
' "$EXPECTED_KEYS"
```

### 7.2 Public Documentation Site (`chinwag-docs-public`)
```bash
set -euo pipefail
cd /path/to/chinwag-docs-public
pnpm test
# Executes:
#   1. python3 scripts/verify-docs-zero-leak.py    (0 internal leaks)
#   2. python3 scripts/verify-copy-declaration.py  (64/64 editorial, frontmatter & CTA checks across 48 Markdown files)
#   3. NUXT_TELEMETRY_DISABLED=1 nuxt generate     (static prerender of all routes)
#   4. node scripts/check-links.mjs                (100% HTTP 200 across routes, /llms.txt, /mcp)

# Local loopback Worker + Playwright QA check (MCP 47-page/11-section parity + viewport geometry/theme checks):
pnpm qa
```

---

## 8. Tier 7 — Manual & Physical-Host Qualification Matrix (§ 4.1 Pre-GA)

Matches all four blocking pre-GA gates in [docs/RELEASE-ACCEPTANCE-CRITERIA.md](RELEASE-ACCEPTANCE-CRITERIA.md) § 4.1 before removing the `preview` status, cutting a stable GA tag (`v0.2.0`), or executing a production cutover:
1. **Two-Host Physical Room Pairing (`aarch64-apple-darwin`) — CLOSED (`PASS` on `fbe0b1a0`, prior to `chinwag-cli`-only `4e3fe41f` hardening):** Admit two separate physical `aarch64-apple-darwin` hosts to a shared `ML-DSA-65` Room Discovery v2 (`/room/genesis/v2/*`) coordinator, exchange `CHWGHPKE` v3 bus messages over BOTH `--relay-only` blind relay (with automatic in-band `chinwag.pqc-peer-kem.v1` discovery, zero manual KEM descriptor copy) AND default-mode direct-P2P delivery, verify receipts on both sides, rotate the roster (`Epoch 3→4`) to revoke one seat, restart affected daemons, and confirm refusal of the revoked seat and prior epoch (default-mode relay-URL retention and receiver path-migration policy are unit-tested; live blocked-UDP fallback from default mode was not separately exercised on the physical hosts).
2. **Locked-Screen & Reboot Secure Enclave Persistence (OPEN — Phase A pre-lock PASS on two Apple Silicon hosts):** Verify hardware-backed key signing before screen lock, while screen-locked, and after a full macOS reboot.
3. **Production Edge Readiness (OPEN):** Provision disjoint production Worker secrets (zero reuse of staging or test keys), replace/update legacy compile-time endpoint allowlist on production blind relay, verify customer route overlay `wrangler deploy --dry-run`, and stage the version-rollback plan.
4. **Clean-Machine Prerelease Package Smoke (`v0.2.0-rc.*`):** Extract the signed prerelease tarball onto a clean host with no prior `~/.chinwag/`, verify `shasum -a 256 -c`, confirm `chinwag`, `git-chinwag`, and `gh-chinwag` resolve to identical bytes, and run `chinwag --version` and `chinwag-pqc-ceremony verify-roster`.

*Operator offline root ceremonies (`chinwag-pqc-ceremony init-root`, Tier 3) establish each customer organization’s sovereign trust root without contacting Emun Labs and do not discharge the four § 4.1 pre-GA obligations above.*
