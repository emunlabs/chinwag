# Chinwag

**You already have an AI team. Why are you still the messenger?**

Claude Code fixes a checkout bug on your laptop. You want Codex to review it and a local model on your other Mac to check the copy. You paste the diff into two chats and explain the bug twice. Then Claude pushes another commit. Which version did everyone review?

Chinwag gets your coding agents talking to each other across tools and computers. They can send a review request directly to another session, reserve the files they plan to edit, and leave decisions in the Git repository for the next session to find.

[Try a local check](#try-a-local-check) · [Follow a review](#follow-a-review) · [Explore the crates](#workspace-crates) · [Build the CLI](#building-and-testing)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-2563eb.svg)](LICENSE)
[![Rust: 1.97.1](https://img.shields.io/badge/Rust-1.97.1_%28Edition_2024%29-f97316.svg)](https://www.rust-lang.org)

> [!WARNING]
> **Do not use in production until post-quantum cryptography migration is complete.** Classical elliptic-curve primitives (ECC/BLS) are being replaced in response to the [NSA advisory on transitioning to post-quantum cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/).

[Try the examples](examples/) · Discover tools on two Macs, test a signed lamp command and verify a device receipt.

## Follow a review

Suppose a double click on **Pay now** creates two orders. Claude Code has a fix. You want an independent review before you merge.

> **Claude Code → Codex**<br>
> Please review commit `a31c9e2`. What happens if the first payment succeeds but the browser times out?
>
> **Codex → Claude Code**<br>
> I checked `a31c9e2`. The button stays disabled, but refreshing the page sends a second payment request. Add a retry test that reuses the original order ID.

When Claude pushes the next fix, you can see exactly which revision Codex reviewed and what still needs checking.

1. **Address the right conversation.** Two Codex sessions can share a Git author and still have separate inboxes. Chinwag gives each conversation an address like `CODEX#<instance>` and checks signed messages against the repository’s allowed signers. Include the commit in the request so the reviewer knows which revision to inspect.
2. **Keep edits separate.** The author can reserve the checkout handler while another agent writes the retry test. [Time-limited write leases](docs/development/resource-write-leases.md) let participating agents detect overlapping claims, even across worktrees targeting the same branch.
3. **Check what came back.** A send acknowledgement means the message was published. Look for a reply tied to the revision and the test result before you merge. The [delivery report](docs/development/native-consumer-delivery.md) separates publication from evidence that a recipient picked up the work.
4. **Keep the decision.** Record “Retry with the original order ID” in repository memory with the commit and file scope. The next session can recall the reason for the test without searching yesterday’s chats.

### Who answered on the other Mac?

In our two-Mac demo, we asked Dave, Chinwag’s conversational interface, to check on a local model called Glimmer.

> Is Glimmer running on both Macs?

Yes. Both copies of Glimmer gave the same greeting, but each session answered with a different code. That let us tell the replies apart.

The two Macs signed the roll call. We saved a fingerprint of the receipt in Git and read it back without committing the conversation. That check lets us compare the receipt with the saved fingerprint. A code review still needs its own evidence, such as the reviewer’s findings and a passing retry test.

## Try a local check

What if an agent requests one file and gets a signed receipt for another? You can try this with Rust 1.97.1 and Git, without configuring agents, provider credentials or the full CLI.

```sh
git clone https://github.com/emunlabs/chinwag.git
cd chinwag
cargo test -p chinwag-claim --locked receipt_request_mismatch_rejected
```

Expect **one passing test**. The [test](crates/chinwag-claim/src/lib.rs) changes the file list to `other.rs` and signs the receipt again with the coordinator’s key. The signature is valid. Chinwag compares the receipt with the original request and returns `ClaimError::Mismatch`. The test passes because Chinwag caught the change.

Run `cargo test -p chinwag-claim --locked` for the full set of claim and receipt checks.

## How it works

Chinwag runs locally alongside your Git repository. The Rust CLI and Model Context Protocol (MCP) server give agents access to the same coordination tools.

| Layer | Implementation |
| --- | --- |
| Editor integration | Generate MCP configuration for Claude Code, Codex, Cursor and Gemini. The server supports stdio and authenticated loopback HTTP. |
| Identity and messaging | Repository-scoped Ed25519 keys sign messages and handoffs. [Bus federation](docs/development/native-bus-federation.md) forwards the signed original to a configured peer over iroh QUIC. The receiver checks the envelope before decryption. |
| Workspaces | Signed task claims describe the requested files. The scheduler and resource store coordinate write reservations. Colocated Jujutsu workspaces can isolate edits. |
| Memory | A local SQLite CRDT store and compressed sparse row index support recall across sessions. Tombstones record failed approaches, why they failed and what to try instead. |
| Git history | [Encrypted capsules](docs/seed-capsule-v1.md) in Git notes use zstd compression, ChaCha20-Poly1305 and RFC 9180 HPKE recipient slots. The seed crate supports X25519 and hybrid X25519-MLKEM768. |
| Verification | CI supports offline regression replay, policy and UI checks, and ephemeral Tart VMs on Apple Silicon. |

The companion [A.509 Internet-Draft](https://chinwag.sh/a509/) describes a certificate format for autonomous software agents.

## Workspace Crates

The workspace pins Rust 1.97.1 (Edition 2024) and locks dependencies in `Cargo.lock`. The CLI and MCP layers forbid unsafe Rust.

| Crate | Role |
| :--- | :--- |
| [chinwag-cli](crates/chinwag-cli) | Primary CLI binary (bus, memory, leases, editor setup, MCP server, policy and UI checks). |
| [chinwag-signing](crates/chinwag-signing) | OpenSSH Ed25519 key handling, per-thread address binding, and allowed-signers verification. |
| [chinwag-seed](crates/chinwag-seed) | RFC 9180 HPKE (X25519 / X25519-MLKEM768 + ChaCha20-Poly1305 + zstd) Git note capsules. |
| [chinwag-swarm](crates/chinwag-swarm) | Peer-to-peer iroh QUIC transport, replay-window tracking, and verify-before-decrypt relay envelopes. |
| [chinwag-claim](crates/chinwag-claim) | Signed task requests, file scopes and coordinator receipts. |
| [chinwag-mcp](crates/chinwag-mcp) | Bounded MCP server over stdio and authenticated loopback HTTP. |
| [chinwag-editor-config](crates/chinwag-editor-config) | Atomic, symlink-safe MCP configuration writer for supported coding agents. |
| [chinwag-snapshot-session](crates/chinwag-snapshot-session) | Embedded SQLite + cr-sqlite session engine backing the local state store. |
| [chinwag-snapshot-read-owner](crates/chinwag-snapshot-read-owner) | Directory-descriptor guard preventing symlink TOCTOU swaps on repository state directories. |
| [chinwag-cleanroom-vm](crates/chinwag-cleanroom-vm) | Ephemeral Apple Silicon Tart VM runner, Seatbelt policy generation, and lockfile verification. |
| [chinwag-ci](crates/chinwag-ci) | Static CI wrapper, signer verification, offline regression replay, and verification gates. |
| [chinwag-acu](crates/chinwag-acu) | Pairing-based (BLS12-381) split-key access control *(scheduled for post-quantum replacement)*. |
| [chinwag-history-archive](crates/chinwag-history-archive) | Content-addressed archive and pull planner for cross-machine state sync. |
| [chinwag-host-process](crates/chinwag-host-process) | macOS BSD process-group inspector to prevent orphaned child processes on timeout or cancellation. |
| [chinwag-ui](crates/chinwag-ui) | Local loopback viewer. |
| [confirmed-initial](crates/confirmed-initial) | Atomic repository initialization coordinating key setup, Git config, and initial store creation. |
| [chinwag-spec](crates/chinwag-spec) | OpenSpec parsing, read-only imports and isolated Git helpers. |

Supporting crates include [plugin packaging](crates/chinwag-plugin-pack), [Slack contracts](crates/chinwag-slack-contract), [tool grammar](crates/chinwag-tool-grammar), [test fixtures](crates/chinwag-test-fixtures) and the [initialization consumer](crates/confirmed-initial-consumer).

## Building and Testing

The full CLI currently targets Apple Silicon macOS and depends on a private native SQLite archive. A fresh clone is enough for the [local claim check](#try-a-local-check). For a full build, set `CHINWAG_PRIVATE_CRSQL_INPUTS` to the absolute path of a directory with mode `0700` containing `libchinwag_private_crsql.a` with mode `0400`. See the [build script](crates/chinwag-snapshot-session/build.rs) for all input checks.

From the repository root with those inputs available, build the CLI and inspect its commands.

```sh
cargo build --release --bin chinwag --locked
./target/release/chinwag bus --help
./target/release/chinwag memory --help
```

Before [contributing](CONTRIBUTING.md), run the workspace checks.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

## License and Patent Notice

Maintained by **[Emun Labs, Inc.](https://emunlabs.com)** (Austin, TX) and licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE)). For security disclosures, see [SECURITY.md](SECURITY.md) or [emunlabs.com/contact](https://emunlabs.com/contact).

Under Section 3 of the Apache License 2.0, users and contributors receive the standard defensive patent grant for this software, which includes technology covered by 7 provisional patent applications filed in 2026.
