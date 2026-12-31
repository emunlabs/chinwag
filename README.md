# Chinwag

**You already have an AI team. Why are you still the messenger?**

Claude Code fixes a checkout bug on your laptop. You want Codex to review it and a local model on your other Mac to check the copy. You paste the diff into two chats and explain the bug twice. Then Claude pushes another commit. Which version did everyone review?

Chinwag gets your coding agents talking to each other across tools and computers. They can send a review request directly to another session, reserve the files they plan to edit, and leave decisions in the Git repository for the next session to find.

What happens when an agent asks a device to act and the reply gets lost? A retry can carry a valid signature. Did you authorize the action twice?

| [▶ Everyone’s Here · 2:02](https://www.youtube.com/watch?v=xNAEVM2pLB4) | [▶ Permission to Act · 5:36](https://www.youtube.com/watch?v=k8XfSqu32J4) |
| :---: | :---: |
| [![Watch eight agents join one room across two Macs on YouTube](docs/images/everyones-here.jpg)](https://www.youtube.com/watch?v=xNAEVM2pLB4) | [![Watch a controller decide whether an indicator can blink twice on YouTube](docs/images/permission-to-act.jpg)](https://www.youtube.com/watch?v=k8XfSqu32J4) |

[Try the demos](#try-the-demos) · [Try local verification](#try-local-cryptographic-verification) · [Post-quantum security](#post-quantum-security-v020-preview) · [Follow a review](#follow-a-review) · [Workspace crates](#workspace-crates) · [Build & test](#building-and-testing) · [Release criteria](docs/RELEASE-ACCEPTANCE-CRITERIA.md) · [Test plan](docs/TEST-PLAN.md) · [Docs](https://emunlabs.com/docs/chinwag/)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-2563eb.svg)](LICENSE)
[![Rust: 1.97.1](https://img.shields.io/badge/Rust-1.97.1_%28Edition_2024%29-f97316.svg)](https://www.rust-lang.org)

> [!NOTE]
> **Preview status (`v0.2.0` candidate).** Post-quantum signatures, `ML-DSA-65` Room Discovery v2 (`/room/genesis/v2/*`) with automatic in-band peer KEM discovery, hybrid and pure-PQ envelopes, and offline root-pin verification are implemented on clean code revision `4e3fe41f` (technical gates `R1`–`R6` PASS on their scoped revisions). Verified scoped builds: `aarch64-apple-darwin` single-host firewall-open (`State = 0`) macOS `27.3` guest (`4e3fe41f`, all `23` workspace crates: `2,110` passed, `0` failed, `0` timeouts, `7` documented ignored — including `12` standalone crates `854/2`, `19/19` CLI integration suites `118/118`, and `878/4` `chinwag-cli --lib`), `aarch64-unknown-linux-musl` (`fbe0b1a0`, all `12` Tier 1 crates byte-identical in `4e3fe41f`, `musl libc 1.2.6`, `815` passed across `11` Linux-active Tier 1 standalone crates incl. `13/13` `chinwag-pqc --release`, `158/158` `chinwag-swarm`, and safe `SLH-DSA-SHA2-192s` invocation from a `128 KiB` caller thread via a guarded `2 MiB` worker stack), `aarch64-unknown-linux-gnu` (`525acf5d`, `11/11` selected checks), `ADR-014` `0/0/0` across all `4` repos and all `6` shipping binaries/WASMs (`4e3fe41f` / `03d7f874` / `5f06c459`) against the approved `129`-key inventory, Cloudflare Workers (`5f06c459`, `67/67` unit/Miniflare tests + byte-for-byte reproducible WASMs + `14/14` live staging edge checks on `5fdd6cd8`; account inventory confirms `chinwag-hosted-relay` does not exist in production), and **§ 4.1 #1 physical two-host `aarch64-apple-darwin` pairing (`fbe0b1a0`, prior to the `chinwag-cli`-only `4e3fe41f` hardening commit)** verifying `--relay-only` blind-relay delivery with automatic in-band KEM discovery (zero manual KEM descriptor copy), default-mode direct-P2P delivery, and Epoch `3→4` revocation plus daemon restart refusal (default-mode relay-URL retention and `direct ↔ pinned-relay` migration policy are unit-tested in `bus_pqc_room_tests.rs`; live blocked-UDP fallback from default mode was not separately exercised on the physical hosts). Gate `R7` authorization is required before any release tag (`-rc.*` or stable); locked-screen/reboot macOS Secure Enclave persistence, production edge readiness, and clean-machine `v0.2.0-rc.*` verification (§ 4.1 #2–#4) remain open before any stable GA tag (`v0.2.0`) or production promotion. No production switch has occurred. See [SECURITY.md](SECURITY.md), [docs/RELEASE-ACCEPTANCE-CRITERIA.md](docs/RELEASE-ACCEPTANCE-CRITERIA.md), and [docs/TEST-PLAN.md](docs/TEST-PLAN.md).

## Try the demos

The demos in `examples/` are optional. Both local examples run without a subscription, model API key, or full Chinwag installation. Cargo may download dependencies on the first run.

**1 · [Everyone’s Here](examples/everyones-here/)** — Which AI tools are on this Mac? Dave asks permission before checking eight command names on your `PATH`. The local prompt is built into the program. It never launches the tools or calls a model. You can also exchange signed inventories between two already enrolled Macs.

**2 · [Permission to Act](examples/permission-to-act/)** — Can one signed command make a light blink twice? With Git and Rust `1.97.1` on macOS or Linux, try it with a simulated lamp.

```sh
git clone https://github.com/emunlabs/chinwag.git
cd chinwag
cargo run --locked --manifest-path examples/permission-to-act/Cargo.toml -- --present
```

Watch for **one flash**. The receiver rejects a changed command, accepts the original, and then refuses the same signed bytes after a process restart. It records the request ID on disk before acting. If it crashes between those steps, the action can be lost. That is the trade-off for refusing a second attempt.

**Investigating a missing receipt?** [Try the read-only Chinwag Audit command](tools/chinwag-audit/) with a recorded test case. Verify who signed the package, who approved it, and what the device reported. Compare the evidence with another reviewer without sharing a private key.

In the optional hardware example, a Linux ARM64 controller makes the decision. The [Pico 2 W](examples/pico2w-indicator/) displays the result over USB. You can also [save a receipt fingerprint and check it against Cloudflare Artifacts](examples/field-receipts/).

## Try local cryptographic verification

You can test Chinwag’s claim verification and post-quantum trust tools on macOS or Linux with **Git and Rust `1.97.1` alone** — no account, no cloud network, no running daemon, and no private SQLite library required. Cargo may need network access once to download locked crates.

### 1. Catch a tampered signed receipt & run the PQC test suite

What if an agent requests one file and gets a signed receipt for another? Start at the repository root:

```sh
cargo test -p chinwag-claim --locked receipt_request_mismatch_rejected
cargo test --release -p chinwag-pqc --locked
```

- The first command runs **1 test** and passes when Chinwag rejects a valid signature bound to the wrong file (`ClaimError::Mismatch`).
- The second command runs **13 tests** across three nonempty groups (`4` ceremony CLI tests, `7` NIST/Wycheproof/X-Wing/stack tests, and `2` offline trust-bootstrap & rotation tests). Pass `--release` so `SLH-DSA` signing finishes in seconds rather than ~2 minutes in debug mode, and verify that nonzero tests actually executed. These exercises use local fixtures; they do not enroll a live host or qualify a deployment.

### 2. Run an offline root-pin & roster verification demo

Try the standalone `#![forbid(unsafe_code)]` offline ceremony CLI (`chinwag-pqc-ceremony`) in a disposable temporary directory:

```sh
DEMO_DIR="$(mktemp -d)"
DUMMY_SHA="0000000000000000000000000000000000000000000000000000000000000000"

# 1. Mint a disposable offline SLH-DSA-SHA2-192s root + Epoch 1 roster (explicit :bus_signing roles)
cargo run --release -p chinwag-pqc --bin chinwag-pqc-ceremony --locked -- \
  init-root --out-dir "$DEMO_DIR/epoch1" --release-sha256 "$DUMMY_SHA" \
  --seat ALICE:bus_signing --seat BOB:bus_signing

# 2. Verify Epoch 1 offline against the locally trusted root pin (omitting --min-epoch enforces the pin's floor; expect CEREMONY_VERIFY_OK)
cargo run --release -p chinwag-pqc --bin chinwag-pqc-ceremony --locked -- \
  verify-roster --pin "$DEMO_DIR/epoch1/root-trust-pin.json" \
  --roster "$DEMO_DIR/epoch1/offline-roster-epoch1.json" \
  --release-sha256 "$DUMMY_SHA"

# 3. Rotate forward to Epoch 2 using root-a.sk
cargo run --release -p chinwag-pqc --bin chinwag-pqc-ceremony --locked -- \
  rotate-roster --root-sk "$DEMO_DIR/epoch1/root-a.sk" \
  --prev-roster "$DEMO_DIR/epoch1/offline-roster-epoch1.json" \
  --out-roster "$DEMO_DIR/offline-roster-epoch2.json" \
  --epoch 2 --release-sha256 "$DUMMY_SHA"

# 4. Confirm Epoch 1 is refused once your minimum epoch floor is 2 (expected exit code: 2)
cargo run --release -p chinwag-pqc --bin chinwag-pqc-ceremony --locked -- \
  verify-roster --pin "$DEMO_DIR/epoch1/root-trust-pin.json" \
  --roster "$DEMO_DIR/epoch1/offline-roster-epoch1.json" \
  --release-sha256 "$DUMMY_SHA" --min-epoch 2
echo "Expected refusal exit code: $?"   # expect 2
```

**What `verify-roster` confirms:** it checks one signed roster against one independently trusted root pin, one expected binary SHA-256, and your minimum epoch floor. It does **not** verify individual bus messages or Access Control Unit (ACU) policy history — inspect those records separately with their own verifiers.

## Post-quantum security (`v0.2.0` preview)

Chinwag’s `v0.2.0` security architecture answers three practical questions without requiring you to trust Emun Labs at verification time:

1. **Who sent it?** An offline `SLH-DSA-SHA2-192s` root key signs a portable roster of daily `ML-DSA-65` operational keys. Every `v4` signed bus message, `chinwag-claim` v2 task claim, `CHWGCE02`/`CWCARD02` CI card, `chinwag-omp` merge-gate approval, and `chinwag-acu` policy receipt carries an `ML-DSA-65` signature you can check offline (eligible legacy-only `Ed25519` messages remain accepted only while `dual-transition` is active).
2. **Who can read it?** Configured `CHWGHPKE` v3 envelopes seal payloads end-to-end using **`X-Wing` (`0x647a`, default PQ/T hybrid)** or pure **`ML-KEM-768` (`0x0041`, strict pure-PQ)** plus `ChaCha20Poly1305`. Receivers verify sender authentication *before* running key encapsulation mechanism (KEM) decapsulation, and outer `iroh` QUIC/TLS 1.3 connections negotiate `X25519MLKEM768` via `aws-lc-rs`.
3. **What happened next?** Receipts separate publication, storage, refusal, and task completion. In `chinwag-acu`, dynamic ciphertext-only policy evolution (adding seats, escalating thresholds, revoking keys, or locking an object without re-encrypting the data body — tested across epochs `1→6`) stays live while adding `ML-DSA-65` receipt chains, a pure `ML-KEM-768` non-ACU sidecar, and `CHWGHPKE` v3 share RPC.

**Five terms used throughout the docs:**
- **Seat:** A named role identity on the bus (for example, `ALICE` or `REVIEWER`).
- **Instance:** A unique conversation suffix (`ALICE#<instance>`) so two concurrent threads under the same seat keep separate inboxes.
- **Root pin:** A locally trusted `root-trust-pin.json` file holding the `48 B` `SLH-DSA-SHA2-192s` root public key, optional bound release SHA-256, and minimum epoch floor.
- **Roster (`OfflineRosterBundleV2`):** A root-signed file (`<= 2 MiB`) listing active operational `ML-DSA-65` seat keys and revoked key IDs.
- **Epoch:** A strictly increasing roster version number; verifiers refuse older epochs once a floor advances.

**Key boundaries & non-claims (full table, operational rules, and troubleshooting in [SECURITY.md](SECURITY.md)):**
- **No traffic anonymity:** Blind relays cannot decrypt `CHWGHPKE` v3 payloads, but can observe outer QUIC endpoint identifiers, packet sizes, and timing.
- **No hardware isolation from signatures alone:** A valid signature proves key-authenticated origin, not execution inside a hardware trusted execution environment (TEE).
- **Explicit classical boundaries:** `dual-transition` enforces `ML-DSA-65` on `v4`-tagged frames but is not downgrade-proof while legacy `Ed25519`-only messages remain permitted (`strict-pqc-only` closes that window); `iroh` endpoint identities and transport ACKs remain classical; `chinwag-acu` retains its classical inner policy-evolution construction beneath the PQ receipt, sidecar, and share-RPC layers; and locked-screen/reboot macOS Secure Enclave persistence remains open (operational cutover uses `0600` zeroized software seeds).

## Follow a review

Suppose a double click on **Pay now** creates two orders. Claude Code has a fix. You want an independent review before you merge.

> **Claude Code → Codex**<br>
> Please review commit `a31c9e2`. What happens if the first payment succeeds but the browser times out?
>
> **Codex → Claude Code**<br>
> I checked `a31c9e2`. The button stays disabled, but refreshing the page sends a second payment request. Add a retry test that reuses the original order ID.

When Claude pushes the next fix, you can see exactly which revision Codex reviewed and what still needs checking.

1. **Address the right conversation.** Two Codex sessions can share a Git author and still have separate inboxes. Chinwag gives each conversation an address like `CODEX#<instance>` and checks signed messages against the repository’s trusted signers (repository Git signers for commit provenance, and the signed bus roster for `v4` bus traffic). Include the commit in the request so the reviewer knows which revision to inspect.
2. **Keep edits separate.** The author can reserve the checkout handler while another agent writes the retry test. [Time-limited write leases](docs/development/resource-write-leases.md) let participating agents detect overlapping claims, even across worktrees targeting the same branch.
3. **Check what came back.** A send acknowledgement means the message was published (`PUBLISH_ONLY`). Match the original ID and digest to a journal receipt to confirm storage, and look for a reply tied to the revision and test result before you merge. The [delivery report](docs/development/native-consumer-delivery.md) separates publication from evidence that a recipient picked up the work.
4. **Keep the decision.** Record “Retry with the original order ID” in repository memory with the commit and file scope. The next session can recall the reason for the test without searching yesterday’s chats.

### Who answered on the other Mac?

In our two-Mac demo, we asked Dave, Chinwag’s conversational interface, to check on a local model called Glimmer.

> Is Glimmer running on both Macs?

Yes. Glimmer replied from both macOS hosts. Each session got a different code to send back.

The AI sessions ran on the host Macs. The two Tart virtual machines running Chinwag signed the same roll call. Chinwag saved a fingerprint of the receipt in Cloudflare Artifacts and read it back to check that it matched. A code review still needs its own evidence, such as the reviewer’s findings and a passing retry test.

## How it works

Chinwag runs locally alongside your Git repository. The Rust CLI and Model Context Protocol (MCP) server give agents access to the same coordination tools.

| Layer | Implementation |
| --- | --- |
| Editor integration | Generate MCP configuration for Claude Code, Codex, Cursor, and Gemini. The server supports stdio and authenticated loopback HTTP. |
| Identity and messaging | Offline `SLH-DSA-SHA2-192s` root pins authorize `ML-DSA-65` operational keys (`chinwag-bus-sig-v4` in `chinwag-cli/src/bus_v4.rs`). [Bus federation](docs/development/native-bus-federation.md) forwards `CHWGHPKE` v3 (`X-Wing` `0x647a` or pure `ML-KEM-768` `0x0041`) frames over `iroh` QUIC/TLS 1.3 (`X25519MLKEM768` via `aws-lc-rs`). Local CLI commands talk only to the local loopback daemon; cross-host delivery flows daemon-to-daemon via an admitted room. |
| Workspaces | Signed task claims describe the requested files. The scheduler and resource store coordinate write reservations. Colocated Jujutsu workspaces can isolate edits. |
| Memory | A local SQLite CRDT store and compressed sparse row index support recall across sessions. Tombstones record failed approaches, why they failed, and what to try instead. |
| Git history | Encrypted capsules in Git notes use `EMUNVLT2` (`X-Wing` `0x647a`, `HKDF-SHA256`, `ChaCha20Poly1305`) via RFC 9180 HPKE, with read-only restore support for historical `EMUNVLT1` (`X25519`) capsules. |
| Verification | `chinwag-pqc-ceremony` verifies `OfflineRosterBundleV2` (`<= 2 MiB`) offline against an independently trusted root pin. `chinwag-ci` handles `CHWGCE02`/`CWCARD02` envelopes and verification gates; `chinwag-omp` enforces explicit `k`-of-`n` `ML-DSA-65` merge-gate approvals. |

The companion [A.509 Internet-Draft](https://emunlabs.com/a509) describes a certificate format for autonomous software agents.

## Workspace Crates

The workspace pins Rust `1.97.1` (Edition `2024`), locks dependencies in `Cargo.lock`, and has zero active `ring` dependencies across default workspace builds. The CLI, PQC core, and MCP layers forbid unsafe Rust.

| Crate | Role |
| :--- | :--- |
| [chinwag-cli](crates/chinwag-cli) | Primary CLI binary (bus + `bus_v4.rs`, native durable wait, local loopback workbench `chinwag ui`, memory, leases, editor setup, MCP server, policy checks). |
| [chinwag-pqc](crates/chinwag-pqc) | `#![forbid(unsafe_code)]` PQC core (`SLH-DSA-SHA2-192s`, `ML-DSA-65`, `X-Wing` `0x647a`, pure `ML-KEM-768` `0x0041`, `OfflineRosterBundleV2`, and `chinwag-pqc-ceremony` CLI). |
| [chinwag-signing](crates/chinwag-signing) | Signing key handling, `ML-DSA-65` commit/bundle attestation, per-thread address binding, and repository allowed-signers checks. |
| [chinwag-omp](crates/chinwag-omp) | Explicit `k`-of-`n` `ML-DSA-65` approval quorum & merge-gate verifier (classical `BLS12-381` aggregate signatures removed). |
| [chinwag-seed](crates/chinwag-seed) | `EMUNVLT2` (`X-Wing` `0x647a`) Git-note seed capsules, historical `EMUNVLT1` read-only restore, and hybrid `X25519MLKEM768` relay resumption. |
| [chinwag-swarm](crates/chinwag-swarm) | Peer-to-peer `iroh` QUIC/TLS 1.3 (`aws-lc-rs`, negotiated `X25519MLKEM768`), replay-window tracking, and `CHWGHPKE` v3 (`<= 8 KiB`) Verify-Before-Decrypt blind transport envelopes. |
| [chinwag-claim](crates/chinwag-claim) | `ML-DSA-65`-signed task requests, file scopes, and coordinator receipts (v2). |
| [chinwag-mcp](crates/chinwag-mcp) | Bounded MCP server over stdio and authenticated loopback HTTP. |
| [chinwag-editor-config](crates/chinwag-editor-config) | Atomic, symlink-safe MCP configuration writer for supported coding agents. |
| [chinwag-snapshot-session](crates/chinwag-snapshot-session) | Embedded SQLite + `cr-sqlite` session engine backing the local state store. |
| [chinwag-snapshot-read-owner](crates/chinwag-snapshot-read-owner) | Directory-descriptor guard preventing symlink TOCTOU swaps on repository state directories. |
| [chinwag-cleanroom-vm](crates/chinwag-cleanroom-vm) | Ephemeral Apple Silicon Tart VM runner, Seatbelt policy generation, and lockfile verification. |
| [chinwag-ci](crates/chinwag-ci) | Static CI wrapper, `CHWGCE02`/`CWCARD02` PQ envelopes (`X-Wing` `0x647a` / pure `ML-KEM-768` `0x0041`), signer verification, and verification gates. |
| [chinwag-acu](crates/chinwag-acu) | Access Control Unit preserving dynamic ciphertext-only policy evolution (`CHWGACU3` + `CHWGAEA2`) with `ML-DSA-65` receipt chains, pure `ML-KEM-768` non-ACU sidecar, and `CHWGHPKE` v3 share RPC. |
| [chinwag-history-archive](crates/chinwag-history-archive) | Content-addressed archive and pull planner for cross-machine state sync (requires DuckDB shared library only when invoking archive ingest/query commands). |
| [chinwag-host-process](crates/chinwag-host-process) | macOS BSD process-group inspector to prevent orphaned child processes on timeout or cancellation. |
| [confirmed-initial](crates/confirmed-initial) | Atomic repository initialization coordinating key setup, Git config, and initial store creation. |
| [chinwag-spec](crates/chinwag-spec) | OpenSpec parsing, read-only imports, and isolated Git helpers. |

*Note on UI crates:* The legacy Dioxus desktop scaffold (`crates/chinwag-ui`) is excluded from the default `Cargo.toml` workspace in `v0.2.0`; the local loopback workbench runs directly from `chinwag-cli` via `chinwag ui serve --port 5487`. Supporting crates include [plugin packaging](crates/chinwag-plugin-pack), [Slack contracts](crates/chinwag-slack-contract), [tool grammar](crates/chinwag-tool-grammar), [test fixtures](crates/chinwag-test-fixtures), and the [initialization consumer](crates/confirmed-initial-consumer).

## Building and Testing

### 1. Standalone crates & examples (macOS or Linux — no private archive required)

With Rust `1.97.1` (Edition `2024`) and Git, you can build and test the standalone cryptographic, claim, quorum, ACU, and example crates directly from a fresh clone:

```sh
cargo test -p chinwag-claim --locked
cargo test --release -p chinwag-pqc --locked
cargo test -p chinwag-omp --locked
cargo test -p chinwag-acu --locked
cargo build --release -p chinwag-pqc --bin chinwag-pqc-ceremony --locked
```

### 2. Archive and CI configuration

Use a private directory outside any checkout (mode `0700`). Store this sample
as `$HOME/.chinwag/archive-policy.toml` (mode `0600`) with your own account,
dedicated bucket and read-only Keychain service reference. The policy contains
no token. Assign a separate read-only credential for the target bucket.

```toml
schema = 1
account_id = "1234567890abcdef1234567890abcdef"
bucket = "acme-archive"
credential_ref = "macos-keychain:acme-archive-readonly"
```

Run `chinwag history pull-plan PLAN APPROVED_SHA256` to check a plan offline.
Use the digest from an independent approval. Pass `--policy /absolute/path`
before the subcommand or after its arguments to override the default.
Ingest, search, read-event, get-evidence and pull also require the matching
policy. Only `pull PLAN APPROVED_SHA256 EMPTY_ROOT --network` uses Keychain
and the network. Local `inspect` works without a target policy.

See the [CI operator guide](crates/chinwag-ci/README.md) for exact origin pins,
signer configuration and regression inputs. Test the two standalone packages
with `cargo test --locked -p chinwag-history-archive -p chinwag-ci`. Archive
integration tests require the DuckDB shared library and an owned, physical
`0700` temporary directory in `TMPDIR`.

### 3. Full `chinwag` CLI (Apple Silicon macOS + temporary `v0.2.0` private SQLite archive waiver)

The full `chinwag` CLI currently targets `aarch64-apple-darwin` and links a private native SQLite archive under a **narrow, time-bounded `ADR-014` `GEN-09` waiver for `v0.2.0`** (sunset before `v0.3.0`, see [ADR/ADR-014-customer-zero-product-generality.md](ADR/ADR-014-customer-zero-product-generality.md) § 5). Set `CHINWAG_PRIVATE_CRSQL_INPUTS` to the absolute path of a mode-`0700` directory containing the path-remapped `libchinwag_private_crsql.a` (mode `0400`, pinned SHA-256 `89c287885c768a38e948dc092407af02dd31638cad7e1191f849e547ef8493d2`). See [crates/chinwag-snapshot-session/build.rs](crates/chinwag-snapshot-session/build.rs) for all input checks.

```sh
export CARGO_TARGET_DIR="$(mktemp -d)"
export RUSTFLAGS="--remap-path-prefix=$HOME=/builder"
export CFLAGS="-ffile-prefix-map=$HOME=/builder"
export CXXFLAGS="$CFLAGS"
export CARGO_PROFILE_RELEASE_STRIP=symbols
cargo build --release --bin chinwag --locked
python3 scripts/verify-generic-product.py --binary "$CARGO_TARGET_DIR/release/chinwag"
"$CARGO_TARGET_DIR/release/chinwag" bus --help
"$CARGO_TARGET_DIR/release/chinwag" memory --help
"$CARGO_TARGET_DIR/release/chinwag" ui --help
```

Use a fresh target directory and a builder home without spaces for this recipe.
Rust flags alone cannot remap native C or C++ source paths. Inspect the final
binary separately. Precompiled private libraries may still contain build paths.
For distribution also supply `--forbidden-keys-file` with an external public
key inventory. The public checkout alone cannot build the full CLI.

With the private build inputs available, run the full workspace checks before [contributing](CONTRIBUTING.md):

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

## License and Patent Notice

Maintained by **[Emun Labs, Inc.](https://emunlabs.com)** (1401 Lavaca St STE 81335, Austin, TX 78701) and licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE)). For security disclosures, see [SECURITY.md](SECURITY.md) or [emunlabs.com/contact](https://emunlabs.com/contact).

Under Section 3 of the Apache License 2.0, users and contributors receive the standard defensive patent grant for this software, which includes technology covered by 7 provisional patent applications filed in 2026.
