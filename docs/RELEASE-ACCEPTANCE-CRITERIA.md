# Chinwag Release Acceptance Criteria

This document defines the mandatory, published go/no-go qualification gates for every tagged Chinwag release (`v0.2.0` onward). No candidate commit, binary archive, or hosted edge build may be tagged or promoted to production until every applicable blocking gate below passes with recorded, reproducible verification evidence.

---

## 1. Qualification Principles

1. **Qualify by Target Triple and Git Revision — Never by Personal Hardware**
   Every release claim is scoped explicitly to `(target_triple, git_sha)` (for example, `aarch64-apple-darwin`, `aarch64-unknown-linux-gnu`, `aarch64-unknown-linux-musl`, and `wasm32-unknown-unknown`). Optional physical hardware demonstrations under `examples/` are never core release gates and confer no installation requirements.
2. **Zero Ad-Hoc Overrides and Zero Silent Waivers**
   Every automated gate must exit `0` with a verified nonzero test count on a clean, reproducible host (preferring an ephemeral firewall-open macOS VM with `socketfilterfw --getglobalstate` = `State = 0` over disabling a workstation firewall). Any failing or timed-out test blocks release tagging until fixed and re-verified cleanly; failing tests are never quietly accepted.
3. **Independent Verification (`author != reviewer`)**
   No release candidate may be accepted solely by the author who implemented it. Every release requires independent security, architecture, and code-review sign-off across distinct reviewers before tagging.
4. **Customer-Zero Product Generality and Cryptographic Sovereignty (`ADR-014`)**
   Every shipping Layer 1 repository, binary, and WASM module must contain **`0` operator/vendor tenant keys** (verified against a recorded, non-empty external key inventory), **`0` house markers**, and **`0` unremapped builder filesystem paths** (`0 / 0 / 0`, zero binary waivers). The product ships zero shared root keys and requires none: every customer organization runs its own independent offline `SLH-DSA-SHA2-192s` root ceremony (`chinwag-pqc-ceremony init-root`) and holds its own sovereign trust root.
5. **Honest Non-Claims Match Code Reality**
   Every open limitation, classical compatibility boundary, or unproven host condition (such as locked-screen/reboot macOS Secure Enclave persistence or physical two-host pairing) must be stated plainly in [SECURITY.md](../SECURITY.md), release notes, and the release manifest. Passing local Known-Answer Tests (KATs) verifies implementation conformance against published vectors; it is **not** NIST CMVP/FIPS module certification or a third-party cryptographic audit.

---

## 2. Mandatory Blocking Release Gates (`R1`–`R7`)

| Gate | Requirement | Blocking Pass Criterion |
| :--- | :--- | :--- |
| **`R1` · Toolchain, Lockfile & Active-Tree Hygiene** | Pinned Rust `1.97.1` (Edition `2024`), locked dependency graph, clean formatting, zero Clippy warnings, zero banned active crypto crates. | `cargo fmt --all -- --check` exits `0`; `cargo clippy --workspace --all-targets --locked -- -D warnings` exits `0`; active default workspace tree (`cargo tree --workspace --locked`) contains `0` `ring` and `0` `aws-lc-fips-sys` entries *(note: `Cargo.lock` retains an inactive transitive `ring` entry from non-default targets)*; WASM Worker lockfiles and trees (`verify-wasm-repro.sh`) contain `0` `ring`, `0` `aws-lc-sys`, and `0` `aws-lc-rs`. |
| **`R2` · Unit, Integration & Loopback Transport Completeness** | Complete pass across all `23` workspace crates (standalone + private-archive + archive), all `19` CLI integration suites (`--test '*'`), and full `chinwag-cli --lib` on an ephemeral firewall-open macOS host/VM (`State = 0`) with full dev toolchain. | `100%` pass (`0` failed, **`0` timeouts**) across `12` standalone Tier 1 crates (`849` passed, `2` documented ignored), `11` Tier 2 archive/private-archive crates, all `19/19` CLI integration suites (`118` tests, including `customer_zero_acme`), and all `869` active `chinwag-cli --lib` tests (`873` discovered). **`0` ignored tests**, except the complete `7`-entry published, justified inventory documented in [docs/TEST-PLAN.md](TEST-PLAN.md) § 3. |
| **`R3` · Cryptographic Correctness, KATs & Negative Security** | NIST FIPS 203/204/205 & Wycheproof KATs, Verify-Before-Decrypt, stack safety, ACU continuity, vault capsules, and offline ceremony refusal paths. | All KATs pass (`13/13` in `chinwag-pqc --release`); counter-based `chinwag-swarm` tests (and `chinwag-cli` `bus_pqc_daemon_tests` for misaddressed recipients) prove `0` HPKE decapsulations on tampered/replayed/wrong-key/wrong-recipient `CHWGHPKE` v3 frames (`X-Wing 0x647a` & pure `ML-KEM-768 0x0041`); `SLH-DSA-SHA2-192s` passes `128 KiB` musl stack torture; `chinwag-acu` passes Epochs `1→6` continuity (`check_18`; `test_14` covers `1→5`) and refuses evolution-dropping profile changes; `chinwag-omp` passes `k`-of-`n` `ML-DSA-65` quorum; `EMUNVLT2` seals (`X-Wing 0x647a`) & `EMUNVLT1` restores read-only while refusing new classical sealing; `chinwag-pqc-ceremony` passes `init-root`, `verify-roster`, `rotate-roster` + Epoch 2 verification, and refuses missing `--seat` (exit `2`), mismatched release digest (exit `2`), tampered/wrong-root roster (exit `2`), old epoch vs raised `--min-epoch` (exit `2`), and `--min-epoch` below pin floor (exit `3`). Note: `X25519MLKEM768` protects outer QUIC key exchange only; `iroh` endpoint authentication remains classical Ed25519. |
| **`R4` · Customer-Zero Generality & Binary Hygiene (`ADR-014`)** | Zero unwaived house-hardcoding across all four public repos and zero compiled leaks across all shipping binaries/WASMs. | `scripts/test-verify-generic-product.py` passes `26/26` (including fail-closed rejection of any `--forbidden-keys-file` that parses `0` valid keys); `scripts/verify-generic-product.py` exits `0` (`0` unwaived violations while `GEN-09` is active) across **all four** shipping repos (`chinwag`, `chinwag-docs-public`, `chinwag-mesh`, Cloudflare Workers) and across **every** shipping binary & WASM scanned with `--binary`, a non-empty digest-recorded external `--forbidden-keys-file`, and `--min-forbidden-keys` matching the approved deduplicated key count (`0 / 0 / 0`, zero binary waivers). |
| **`R5` · Companion Packages & Hosted Edge Workers** | Standalone `chinwag-mesh` crate + hosted Cloudflare Workers (`hosted-relay`, `swarm-coordinator-do`) reproducible builds and live staging edge proof. | `chinwag-mesh` passes tests, Clippy, and coordinator round trips; Workers pass unit tests, Miniflare/`workerd` smoke, `verify-wasm-repro.sh` byte-for-byte reproducible WASM parity against `CHECK17-MANIFEST.sha256`, and live staging edge verification (`14/14` checks covering PQC claims, Cloudflare `5,120 B` env-var/secret headroom for `43 B` b64url seeds and `2,603 B` b64url keys, org-scoped `/v1/auth/device/verify` `401`/`403`/`200`/`409` + device-token poll `428`, signed Slack HMAC `401`/`404`, and overlay `/llms.txt`). |
| **`R6` · Public Documentation Accuracy, Zero-Leak & Copy Gate** | Public docs (`chinwag-docs-public`) match verified code behavior with zero internal leaks, broken links, or MCP sitemap drift. | `verify-docs-zero-leak.py` (`0` leaks), `verify-copy-declaration.py` (`100%` pass), `nuxt generate`, `check-links.mjs` (`100%` HTTP `200` across all routes, `/llms.txt`, `/llms-full.txt`, and `/mcp`), and `verify-docs-qa.mjs` MCP sitemap parity (`47` section pages across `11` sections matching `content/`). |
| **`R7` · Frozen Attestation Manifest & Release Authorization** | Immutable SHA-256 manifest, independent cross-reviewer sign-offs, and explicit human release-manager authorization. | Immutable `*.sha256` manifest (`shasum -a 256 -c` `100% OK`) binding exact commit SHAs, shipping artifacts, external `--forbidden-keys-file` digest, test logs, and independent security + architecture sign-offs; zero dirty trees; explicit human release-manager approval before pushing `main` or creating a tag. **Tag/promotion scope rule:** While any § 4 physical-host gate remains open, **only prerelease-suffixed tags (for example `v0.2.0-rc.1`) are permitted and production promotion is strictly prohibited.** |

---

## 3. Waiver and Sunset Policy

### Non-Waivable Gates (Zero Exceptions)
The following gates may **never** be waived for any public release:
- Any failing or timed-out test in `R2` or `R3` (or any undocumented `#[ignore]` test)
- Any cryptographic verification, Verify-Before-Decrypt, or edge authentication/authorization defect in `R3` or `R5`
- Any compiled binary or WASM leak (`GEN-10`: `/Users/<builder>`, house markers, or compiled tenant public keys) in `R4`
- Any public documentation leak, broken route, or MCP sitemap mismatch in `R6`

### Narrow Source Waivers (ADR-Backed Only)
A narrow, temporary source-only waiver is permitted **only** when:
1. It is explicitly recorded in [ADR/adr-registry.toml](../ADR/adr-registry.toml) and [ADR/ADR-014-customer-zero-product-generality.md](../ADR/ADR-014-customer-zero-product-generality.md) § 5 with an exact `rule_id`, `glob`, cryptographic digest pin (where applicable), and a hard `sunset` release version.
2. Independent security and architecture reviewers co-sign the waiver.
3. The waiver is publicly disclosed in `README.md`, `RELEASE-NOTES-*.md`, and this acceptance criteria document.

**Active temporary waiver for `v0.2.0` (`1` total):**
- **`GEN-09` source-only waiver** on `crates/chinwag-snapshot-session/build.rs` for the private path-remapped `libchinwag_private_crsql.a` archive (`SHA-256: 89c287885c768a38e948dc092407af02dd31638cad7e1191f849e547ef8493d2`). `build.rs` remains strictly scanned by `GEN-01..08`, the compiled `chinwag` binary carries `0` builder paths and `0` waivers under `GEN-10`, and this waiver sunsets strictly **before `v0.3.0`**. While this waiver is active, external contributors cannot reproduce the full `chinwag` CLI build from the public checkout alone (standalone Tier 1 crates and `chinwag-pqc-ceremony` build and test directly without it).

---

## 4. Physical-Host Pre-GA Gates & Post-Promotion Verification

### 4.1 Pre-GA Gates (Required Before Stable Tag or Production Promotion)
Until all four pre-GA gates below record passing evidence, **only prerelease tags (`-rc.*` / preview) may be cut and production promotion is prohibited**:
1. **Two-Host Physical Pairing (`aarch64-apple-darwin`):** End-to-end room admission, direct-IP daemon-to-daemon `CHWGHPKE` v3 delivery, receipt verification, and roster revocation plus daemon restart refusal across two separate physical macOS hosts.
2. **Locked-Screen and Reboot macOS Secure Enclave Persistence:** Verified hardware-backed signing availability before lock, while locked, and after full host reboot (until closed, unattended launch agents use explicit `0600` zeroized FIPS 204 software seeds with zero silent fallback).
3. **Production Edge Readiness:** Disjoint production Worker secrets provisioned (zero reuse of staging or test keys), customer route overlay `wrangler deploy --dry-run` verified, and version-rollback plan staged.
4. **Clean-Machine Prerelease Package Smoke (`v0.2.0-rc.*`):** Extract the signed prerelease tarball onto a clean host with no prior `~/.chinwag/`, verify `shasum -a 256 -c`, confirm `chinwag`, `git-chinwag`, and `gh-chinwag` resolve to identical bytes, and run `chinwag --version` and `chinwag-pqc-ceremony verify-roster`.

### 4.2 Post-Promotion Verification & Rollback Criteria (Immediately After GA Cutover)
1. **Production Edge Smoke:** Execute post-deploy health and auth/authz checks against promoted production Workers; roll back to the previous Worker version immediately if any check fails.
2. **Signed Stable Tag & Attestation:** Publish the signed stable `v0.2.0` tag and verify all release checksums against the frozen attestation manifest.

---

## 5. Current `v0.2.0` Candidate Gate Status (Pre-Tag Snapshot)

| Gate | Status | Scoped Evidence & Open Items |
| :--- | :--- | :--- |
| **`R1`** | **PASS (`chinwag` `a9481127`)** | Verified on clean code revision `a9481127` (`DIRTY=0`, Rust `1.97.1`, Edition `2024`, `Cargo.lock` untouched): `cargo fmt --all -- --check` exits `0`; cold-target `cargo clippy --workspace --all-targets --locked -- -D warnings` exits `0` across all `23` workspace crates (`0` warnings on `aarch64-apple-darwin`); active default workspace tree (`cargo tree --workspace --locked`) has `0` `ring` and `0` `aws-lc-fips-sys`; WASM trees (`5fdd6cd8`) have `0` `ring`/`aws-lc-*`. |
| **`R2`** | **PASS (`chinwag` `a9481127`)** | Verified on clean code revision `a9481127` (`DIRTY=0` `git archive` unpacked inside an ephemeral firewall-open `State = 0` macOS `27.3` Tart guest with `rustc 1.97.1`, `git 2.54.0`, and `jj 0.48.0`): **`2,096` passed, `0` failed, no timeouts reported in the retained execution transcript, `7` documented ignored** in one single-host run covering all `23/23` workspace crates (`12` standalone Tier 1 crates: `849` passed / `2` ignored; `chinwag-history-archive` w/ DuckDB: `12` passed, excluding its internal `--exact` child subprocess already counted by its parent; `9` non-CLI Tier 2 crates: `248` passed / `1` ignored — `2` helper crates contain `0` direct unit tests and are exercised via consumers; all `19/19` CLI integration suites: `118/118`; and full `chinwag-cli --lib -- --test-threads=1` with `CHINWAG_RECOVERY_TEST_ROOT`: `869` passed / `4` ignored). |
| **`R3`** | **PASS (`chinwag` `a9481127`)** | Verified on clean code revision `a9481127`: on `aarch64-apple-darwin` (`chinwag-pqc --release` `13/13`, `chinwag-claim` `23/23`, `chinwag-omp` `75/75`, `chinwag-acu` `37/37`, `chinwag-swarm` `153/153`, `chinwag-signing` `39` + `1` ignored, `chinwag-slack-contract` `8/8`, `chinwag-seed` `EMUNVLT2`/`EMUNVLT1` capsules, and `chinwag-cli` `bus_pqc_daemon_tests` + `bus_v4`); on native **`aarch64-unknown-linux-musl`** (`rust:1.97.1-alpine`, `musl libc 1.2.6`, non-root `uid=1000`, `DIRTY=0`: `810` passed, `0` failed, `0` ignored across `11` Linux-active Tier 1 standalone crates — `chinwag-host-process` has `0` Linux tests as macOS-only, accounting with `39` macOS-gated tests across `chinwag-signing`, `chinwag-host-process`, `chinwag-ci`, and `chinwag-cleanroom-vm` for the delta vs macOS — including `13/13` `chinwag-pqc --release` and safe `SLH-DSA-SHA2-192s` invocation from a `128 KiB` musl caller thread via a guarded `2 MiB` worker stack, `CHECK_06_128KIB_STACK_PASS`); and live **`9`-check** fail-closed `chinwag-pqc-ceremony` drill against the `a9481127` binaries plus `examples/permission-to-act -- --present`. Earlier Linux ARM64 GNU checks (`11/11`) ran on `525acf5d`. |
| **`R4`** | **PASS (`a9481127` / `03d7f874` / `5fdd6cd8` / `18826a5c`)** | Verified across all four shipping repos and all six shipping artifacts: `26/26` `ADR-014` self-tests (incl. fail-closed `0`-key inventory & `--min-forbidden-keys`); `0` unwaived source violations in `chinwag`, `chinwag-docs-public` (`18826a5c`), `chinwag-mesh` (`03d7f874`), and Cloudflare Workers (`5fdd6cd8`); and **`0 / 0 / 0`** across all `6` shipping binaries/WASMs (`chinwag`, `chinwag-pqc-ceremony`, `chinwag-ci` built from clean `a9481127`; `chinwag-mesh` built from `03d7f874`; `mldsa65_workerd.wasm` and `index_bg.wasm` verified byte-for-byte reproducible from `5fdd6cd8` via `verify-wasm-repro.sh`) against the approved consolidated `129`-key inventory (`2ed5ba94…`, exact `keys=129 binaries=6`). |
| **`R5`** | **PASS (`03d7f874` / `5fdd6cd8`)** | `chinwag-mesh` (`03d7f874`: `12/12` + Clippy + `2/2` round trips); Cloudflare Workers (`5fdd6cd8`: `51/51` + Miniflare + `verify-wasm-repro.sh` + **`14/14` live staging edge checks** including org-scoped device approval and signed Slack team binding; account-wide Worker inventory confirms `chinwag-hosted-relay` does not exist in production). |
| **`R6`** | **PASS (`chinwag-docs-public` `18826a5c`)** | `chinwag-docs-public` (`18826a5c`) passes `verify-docs-zero-leak.py` (`0` leaks), `verify-copy-declaration.py` (`64/64`), `nuxt generate` (`201` routes), `check-links.mjs` (`73` routes + `/mcp` + `/e/track` `200 OK`), and `verify-docs-qa.mjs` (local Worker MCP `47`-page/`11`-section parity + `48/48` Playwright geometry/theme renders). |
| **`R7` & § 4** | **HELD (pre-cutover)** | Technical gates **`R1`–`R6` PASS** on their respective scoped revisions (`chinwag` `a9481127` + docs/CI commits, `chinwag-mesh` `03d7f874`, Cloudflare Workers `5fdd6cd8`, `chinwag-docs-public` `18826a5c`). **`R7`** (frozen attestation manifest, independent security and architecture sign-off, and explicit release-manager authorization) is required before **any** release tag (`-rc.*` or stable). **§ 4.1 physical-host pre-GA gates** (two-host pairing, locked-screen/reboot macOS Secure Enclave, production edge readiness, clean-machine `v0.2.0-rc.*` smoke) remain open before any **stable GA tag (`v0.2.0`) or production promotion**. Operator offline root ceremonies (`chinwag-pqc-ceremony init-root`) establish per-organization sovereign deployment trust roots separately from public `-rc.*` tagging and § 4.1 pre-GA obligations; `main` (`3020a812`) is untouched and no tag or production promotion has been executed. |

---

## 6. Companion Documents

- **Executable Test Plan:** [docs/TEST-PLAN.md](TEST-PLAN.md)
- **Product Generality Governance:** [ADR/ADR-014-customer-zero-product-generality.md](../ADR/ADR-014-customer-zero-product-generality.md)
- **Security Architecture & Non-Claims:** [SECURITY.md](../SECURITY.md)
- **Release Notes (`v0.2.0` Preview):** [RELEASE-NOTES-v0.2.0.md](../RELEASE-NOTES-v0.2.0.md)
