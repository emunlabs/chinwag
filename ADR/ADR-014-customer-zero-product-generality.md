# ADR-014: Customer-Zero Product Generality, Zero House-Hardcoding & Cryptographic Sovereignty (`INV-CUSTOMER-ZERO-PRODUCT-01`)

- **Status:** Accepted (Mandatory Blocking Gate — Effective Immediately)
- **Date:** 2026-12-25
- **Owner:** `■ ARCHITECT` (Accountable Veto Authority)
- **Security Co-Signer:** `■ ALISTAIR` (Cryptographic Sovereignty & Trust-Boundary Verification)
- **Cross-Host Verification Owner:** `■ WORKHORSE` (Clean-Home & N-Host Portability Proof)
- **Supersedes / Operationalizes:** Prior Founder Tombstones `INV-BUS-ONLY-TOPOLOGY-01` (2026-11-11), `INV-FLEET-TOPOLOGY-AGNOSTIC-01` (2026-11-12), `INV-CUSTOMER-CONFIGURABLE-NO-HARDCODING-01` (2026-11-13)
- **Audit evidence** — Internal v0.2.0 product generality audit, 2026-12-25 (28 findings across four severities).
- **Enforcing Gate:** `scripts/verify-generic-product.py` (`exit 78` on violation) + `crates/chinwag-history-archive/tests/customer_zero_acme.rs and the integrated clean-home CLI test` + compiled binary byte & key scanner

---

## 1. Context & Accountability Post-Mortem

An adversarial 4-model checking group (`■ ARCHITECT` on `Gemini 4 Neon XHigh`, `■ ALISTAIR` on `Claude Opus 5.6 High`, `■ WORKHORSE` on `GPT-6.3 Astra XHigh`, and `CUSTOMER-ZERO-REVIEWER` on `Grok 4.7 Extra High`) audited all `v0.2.0` candidate repositories (`chinwag`, `chinwag-docs-public`, `chinwag-mesh`, `swarm-coordinator-do` / `hosted-relay`) and staged binaries (`076bdfe2…`, `20aaeea0…`).

The checking group unanimously concluded:
1. The audit covered the PQC integration, envelope formats and ACU policy epochs. Product generality checks alone establish no cryptographic or release assurance.
2. **The product was held for distribution.** The audit identified 19 blocking issues, including organization-specific infrastructure, account identifiers, 129 compiled public keys, local paths, operational defaults and 59 tracked internal state files.
3. **Governance Root Cause:** Three prior Founder tombstones already banned this exact pattern, **yet `ADR/adr-registry.toml` had zero callers anywhere in the repository**. Documentation without an executable CI gate is governance theater.

This ADR permanently closes that architectural and governance gap.

---

## 2. Core Architectural Law (`INV-CUSTOMER-ZERO-PRODUCT-01`)

### 2.1 The Three-Layer Product Separation Boundary

Every repository, crate, binary, Worker, script, and public documentation page MUST strictly respect this 3-layer separation:

```text
LAYER 1: PUBLIC CUSTOMER PRODUCT REPOS (Apache-2.0 / Self-Hostable)
  emunlabs/chinwag · chinwag-mesh · chinwag-docs-public · hosted-relay / swarm-coordinator-do
  - 100% Mechanism in Rust / TypeScript — ZERO compiled tenant keys, seat lists, human names,
    private IPs, cloud account IDs, R2 buckets, Slack channels, GitHub project IDs, or fixed host counts.
  - Self-contained Cargo build on clean customer macOS (Apple Silicon & Intel) and Linux hosts
    without private out-of-tree `$HOME` inputs.
  - Clean `.chinwag/` directory containing ONLY `.chinwag/README.md`, `.chinwag/allowed_signers.example`,
    `.gitkeep`, or generic templates/regressions — zero Emun operational state.
  - Proven in CI as synthetic tenant `ACME Corp` (humans `Alice`/`Bob`/`Priya`, seats `BUILD`/`AUDIT`/`REL`,
    ticket prefix `ACME`, domain `https://relay.acme.internal`, `N = 0, 1, 2, 4, 50` hosts).
        │
        ▼ reads strictly at runtime via validated schemas (fail closed when missing)
LAYER 2: CUSTOMER RUNTIME DATA (Identical Contract for ACME Corp and Emun Labs)
  Per-Host (`~/.chinwag/` — operator-owned, 0600/0700, O_NOFOLLOW, outside Git checkouts):
    - `identity.toml`          (actor_id, principal_kind=human|agent|service, git signing_email)
    - `root-trust-pin.json`    (48 B SLH-DSA-SHA2-192s customer root pin)
    - `offline-roster.json`    (root-signed ML-DSA-65 seat + role directory)
    - `providers.json`         (seat -> provider/model/effort/endpoint/secret binding)
    - `release.toml`           (optional artifact store backend/bucket/prefix + release_signing role)
    - `archive-policy.toml`    (optional R2/S3 account_id + bucket + keychain binding)
  Per-Workspace (`<repo>/.chinwag/` — untracked or customer-private):
    - `board.toml`             (org, repos, ticket_prefix, surfaces, privacy roles)
    - `cleanroom-policy.toml`  (refs, base_image, egress_cidrs, dynamic VM slot caps)
    - `fleet.toml`             (seat definitions, pools, collision arbiter role)
    - `agents/<SEAT>/*.md`     (workspace agent prompts — never `~/fleet-skills/agents/`)
        │
        ▼ provisioned externally for Emun Labs' own house operations
LAYER 3: PRIVATE EMUN INTERNAL OPS REPO (`emunlabs/emun-internal-ops`)
  - Emun's root-signed `offline-roster.json` and `root-trust-pin.json`
  - Emun's `fleet.toml`, R2 buckets, Slack/AgentMail/GrokBot bridges (`relay_run`), deploy supervisor
    (`tracker.sh`), Node-2 sync wrappers, Break Room / Captionizm plugins, and `CHWG-*.md` ledgers.
  - NEVER compiled into, imported by, or tracked inside Layer 1 repositories.
```

**Dogfooding Law:** Emun Labs MUST run its own 3-Mac fleet using the **exact unmodified Layer 1 customer binary** configured solely via Layer 2 files generated from Layer 3. If Emun needs a capability to operate its own fleet, build the **generic mechanism** in Layer 1 — never hardcode Emun's house names, keys, buckets, or hosts.

---

### 2.2 Thirteen Mandatory Cryptographic Sovereignty Invariants (`■ ALISTAIR`)

1. **No Compiled Tenant Authority:** Customer binaries contain zero Emun seat, personal, coordinator, or root public keys that confer authority — checked across raw bytes, hex, base64, and `include_str!`.
2. **Narrow Vendor Update Exception Only:** If a vendor software-update key ever exists, it MUST be purpose-limited, explicitly disclosed, disabled by default, and removable — and may NEVER sign bus, claim, human, or merge actions.
3. **Trust Outside the Checkout:** Root pins, rosters, and legacy `allowed_signers` used by Chinwag verifiers (bus, live coordination, plugins, cleanroom, seat signing, and release sync) load exclusively from operator-owned external paths (`$CHINWAG_ALLOWED_SIGNERS` or `$HOME/.chinwag/allowed_signers`) with owner, mode (`0600`/`0700`), and `O_NOFOLLOW` checks. A cloned Git repository can never grant itself signing authority. *(Standalone `chinwag init` in `chinwag-signing`/`confirmed-initial` generates a local developer Git-only `.chinwag/allowed_signers` strictly for `git log --show-signature` convenience; no Chinwag verifier trusts or reads that checkout-local file.)*
4. **Names Carry Zero Authority:** `human`, `authorized_merger`, `release_signing`, `privacy_locked`, and `collision_arbiter` privileges derive exclusively from cryptographically signed roster roles — NEVER from string comparisons against `"Brian"`, `"Nic"`, `"INFRAJR"`, `"ARCHITECT"`, or `"PATENT"`. A customer agent named `BRIAN` receives zero special privileges.
5. **Arbitrary Human & Seat Names Work:** Any valid RFC/ASCII human or seat identifier (`Alice`, `Priya`, `BUILD-1`) works identically; `onboard` never infers identities from hostnames or substrings (`"nic"` inside `"unicorn"`).
6. **Explicit Ceremony Seats:** `chinwag-pqc-ceremony init-root` MUST exit `2` when `--seat` is omitted or empty, before creating any file or key.
7. **Opt-In Customer Release Sync:** Release auto-sync is OFF by default and requires explicit customer storage (`bucket`, `account`/`endpoint`, `prefix`) and trust pin configuration.
8. **Dedicated `release_signing` Role:** `bus_signing` alone MUST NOT authorize binary replacement.
9. **Verified Organization Binding:** Multi-tenant relay, coordinator, and mesh preimages (`hosted-relay`, `swarm-coordinator-do`, `chinwag-mesh`) MUST bind the configured `org_id` / `org_slug` / `org_id_hash` and reject any mismatched organization; peer-to-peer PQC bus and roster verification (`chinwag-pqc`, `chinwag-cli`) cryptographically isolates organizations via the operator's pinned offline `SLH-DSA-SHA2-192s` root key (`RootTrustPinFile.root_fingerprint_sha256`), rejecting signatures from any other organization's root.
10. **Zero Invented Provenance:** Missing `bank`, `author`, `commit`, or `repo` MUST fail closed or record explicit `"unknown"` — never silently stamp `'spector-fleet'`, `'GEMINI-PM'`, `'emunlabs/chinwag'`, or commit `b1745094…`.
11. **Zero Fixed Production Seeds:** Deterministic key seeds exist strictly under `#[cfg(test)]` — never in user-facing encode/seal commands (`chinwag-mesh stego-encode`).
12. **Single Unified Trust Source:** Bus journal, `bus wait`, UI workbench, claim validation, and release sync MUST evaluate the same external trust source.
13. **Sovereign Customer Origins:** HTTPS coordinator, relay, and CI endpoints validate against customer-configured domain policy — never hardcoded `.trycloudflare.com` or `.workers.dev` suffixes.

---

### 2.3 Arbitrary N-Host Topology & Packaging Rules (`■ WORKHORSE` & `CUSTOMER-ZERO-REVIEWER`)

- **1-to-N Arbitrary Host Parity:** Every multi-host feature operates identically for `N = 0, 1, 2, 4, 7, 50+` hosts using dynamic peer registration and role labels (`serve-archive-acu`, never `serve-studio` / `OwnerKind::Studio` / `Node 1..3` / `2 VMs Mac Studio + 2 VMs MacBook Pro`).
- **Build Honesty & Reproducible Paths:** Release binaries MUST compile with `--remap-path-prefix` (and neutral builder paths) so zero `/Users/<builder>` paths leak into shipping binary bytes, and every binary promised in `README.md` MUST compile on a clean customer Mac with zero private `$HOME` archives.
- **Hardware Claims & Examples Boundary:** Root `README.md`, `SECURITY.md`, and `RELEASE-NOTES*.md` qualify releases strictly by OS/architecture triple (`aarch64-apple-darwin`, `aarch64-unknown-linux-gnu`, etc.) and git revision — never by house hardware (`Mac Studio`, `MacBook Pro`, `Pi 5`, `Pico 2 W`). Optional physical hardware demos stay strictly inside `examples/pico*`, `examples/permission-to-act/`, `examples/everyones-here/`, and `examples/field-receipts/` under explicit `Optional` headers.
- **No Band-Aid Scrubbers:** Never hide house leaks behind `concat!("bri","an")` or `SCRUB_SUBSTRINGS`; delete the house hardcoding at its source.

---

## 3. `■ ARCHITECT` Permanent Accountability & Automatic Veto Charter

Under `ADR-014`, **`■ ARCHITECT` is personally accountable for preventing house-hardcoding regressions** across every Layer 1 repository and holds **binding pre-merge sign-off and instant veto authority**.

### 3.1 Mandatory 7-Point Pre-Merge Checklist (`■ ARCHITECT`)

Before approving any RFC or PR touching `crates/`, `chinwag-mesh/`, `swarm-coordinator-do/`, `hosted-relay/`, `scripts/`, `.github/`, or `docs-public/`:
1. **Customer-Zero Substitution:** Mentally substitute `org = "acme-corp"`, `humans = ["Alice", "Priya"]`, `seats = ["BUILD", "AUDIT", "REL"]`, `ticket_prefix = "ACME"`, `domain = "https://relay.acme.internal"`, `N = 1` and `N = 50` hosts. Every line of the diff must work without recompiling.
2. **Zero-Default-Tenant Check:** Every `Default` impl, CLI fallback, SQLite `DEFAULT`, and env fallback fails closed or derives from `cwd`/config — never a tenant literal.
3. **Role-Not-Name AuthZ:** All privilege checks test signed cryptographic roles, never literal names or seat strings.
4. **Clean-Home & Clean-Build Portability:** `cargo build --locked` and `cargo test --locked` pass on an empty `$HOME` with zero `~/fleet-skills`, `~/WORKSPACE`, or private `$HOME` archives.
5. **Tracked `.chinwag/` State Hygiene:** Zero Emun operational files (`allowed_signers`, `board-config.json`, `CHWG-*.md`, `fleet-claims/`) added or tracked.
6. **Zero Scrubber Smuggling:** Zero `concat!()` or regex scrubbers masking upstream Emun leaks.
7. **Mechanical Gate Green:** Verified exit `0` from `scripts/verify-generic-product.py` (source + tracked state + built binary scan) AND `crates/chinwag-history-archive/tests/customer_zero_acme.rs and the integrated clean-home CLI test`.

### 3.2 Automatic Veto Triggers (Instant Rejection Without Signed `ADR-014` Amendment)

- Any compiled public-key table, `include_str!` signer file, or static org roster.
- Any hardcoded personal name check, personal email, GitHub UID, or booking URL.
- Any hardcoded RFC 6598 / Tailscale (`100.64.0.0/10`) or private IP, house port (`:11500`, `:8888`, `:4320`, `:3110`), `/Users/<name>`, `~/WORKSPACE/`, `~/fleet-skills/`, `delivery-planner/`, or `.paperclip-pilot/`.
- Any hardcoded Cloudflare Account ID, R2 bucket name, GitHub org/project/repo ID, Slack channel ID, or GrokBot UUID.
- Any CLI subcommand, struct, enum, or doc qualification named after house hardware (`serve-studio`, `OwnerKind::Studio`, `Node 1/2/3`, `Mac Studio`, `MacBook Pro`).
- Any domain validator restricting customers to `.trycloudflare.com` / `.workers.dev`.
- Any ADR added to `ADR/adr-registry.toml` that lacks an executed CI/test caller (`tombstone-no-unwired-adr-governance-theater-v1`).

---

## 4. Enforcement Wiring (`exit 78` — Zero Governance Theater)

1. **`ADR/adr-registry.toml`:** Hosts the canonical `[[adr]]` entry (`id = "ADR-014"`, `exit_code = 78`).
2. **`scripts/verify-generic-product.py`:** Blocking Stage-1 CI job across all Layer 1 repos + release binary packaging:
   - Loads `ADR/adr-registry.toml` directly (`tomllib`).
   - Enforces `GEN-01..GEN-10` including Rust `concat!()` / JS-TS string-concat de-obfuscation, tracked `.chinwag/` allowlist enforcement, and compiled binary byte + raw/hex/base64 public-key scanning (`--binary` + `--forbidden-keys-file`).
   - Exits `0` (PASS), `78` (`EX_CONFIG` Violation), or `2` (Runner/IO error).
3. **Clean-home proof.** `crates/chinwag-history-archive/tests/customer_zero_acme.rs` exercises the standalone offline archive. The integrated CLI must separately demonstrate an ACME organization with independent humans and seats, rejection of untrusted keys on every path and no privilege derived from a name.

---

## 5. Audited Allowlist (Strictly Scoped Non-Defects)

- Optional hardware showcase demos strictly under `examples/pico2w-indicator/**`, `examples/pico-indicator/**`, `examples/permission-to-act/**`, `examples/everyones-here/**`, and `examples/field-receipts/**`.
- Vendor legal & security attribution (`Emun Labs, Inc.`, `security@emunlabs.com`, `LICENSE*`, `CONTRIBUTORS.md`, `Cargo.toml` package author/repository metadata, `draft-spector-a509-agent-pkix-00` IETF draft citation).
- Stable binary wire format magics (`EMUNVLT1` / `EMUNVLT2`).
- Self-referential policy & gate definitions (`ADR/ADR-014-*.md`, `ADR/adr-registry.toml`, `scripts/verify-generic-product.py`, `scripts/test-verify-generic-product.py`, `scripts/verify-docs-zero-leak.py`).
- Negative sanitizer unit tests explicitly annotated `// adr-014-allow: negative-sanitizer-test` strictly inside `#[cfg(test)]` / `tests/`.
- **Narrow Temporary Waiver (`v0.2.0`, Sunset Before `v0.3.0`):** `crates/chinwag-snapshot-session/build.rs` (`publish = false`, linked into `chinwag-cli`) is temporarily waived **from rule `GEN-09` only** (remaining strictly scanned by `GEN-01..08` and ADR patterns) while the precompiled remapped native `cr-sqlite` archive (`CHINWAG_PRIVATE_CRSQL_INPUTS`, pinned `libchinwag_private_crsql.a` SHA-256 `89c287885c768a38e948dc092407af02dd31638cad7e1191f849e547ef8493d2`) remains private and its build boundary is explicitly documented as a temporary waiver in `README.md` § 3 (`Rule D` build honesty). `GEN-09` remains strictly blocking for every other `build.rs` in the workspace, and prebuilt customer binaries MUST pass `GEN-10` byte-for-byte with zero builder paths and zero forbidden keys (`exit 0`).
