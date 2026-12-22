# Chinwag

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-2563eb.svg)](LICENSE)
[![Rust: 1.97.1](https://img.shields.io/badge/Rust-1.97.1_%28Edition_2024%29-f97316.svg)](https://www.rust-lang.org)

Local-first Rust tooling for cryptographic governance, identity, and coordination in AI-assisted Git repositories, built by [Emun Labs](https://emunlabs.com).

> [!WARNING]
> **Do not use in production until post-quantum cryptography migration is complete.** Classical elliptic-curve primitives (ECC/BLS) are being replaced in response to the [NSA advisory on transitioning to post-quantum cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/).

[Try the examples](examples/) · Discover tools on two Macs, test a signed lamp command and verify a device receipt.

## Overview

When multiple AI coding agents (such as Claude Code, Codex, Cursor, or Gemini) work on the same repository, they typically share a single developer Git identity, lack shared state across sessions, and can overwrite each other's changes.

Chinwag provides a single Rust binary and supporting workspace crates to solve this locally inside a Git repository:

- **Signed agent messaging and identity:** Binds each agent conversation to a repository-scoped Ed25519 key verified against the repository's allowed signers file, signing messages and dispatch handoffs.
- **File-scope leases and isolated workspaces:** Issues signed, time-bounded path leases and supports colocated Jujutsu workspaces to prevent concurrent edit collisions.
- **Embedded repository memory:** Stores decisions, constraints, and negative-memory tombstones in a local SQLite CRDT database alongside a compact compressed sparse row index.
- **Encrypted commit capsules and P2P transport:** Seals RFC 9180 HPKE (X25519-MLKEM768 and ChaCha20-Poly1305) capsules into Git notes and supports peer-to-peer iroh QUIC transport with verify-before-decrypt envelope checks.
- **MCP server and editor wiring:** Exposes repository context and handoff tools over stdio or local loopback HTTP and generates atomic MCP configuration files for Claude Code, Codex, Cursor, and Gemini.
- **Cleanroom verification and CI:** Supports ephemeral Apple Silicon Tart cleanroom VMs, offline regression replay, and policy and UI verification gates.
- **Agent PKIX draft (A.509):** Companion IETF Internet-Draft ([draft-spector-a509-agent-pkix-00](https://chinwag.sh/a509/)) specifying cryptographic identity certificates for autonomous software agents.

## Workspace Crates

The workspace compiles with Rust 1.97.1 (Edition 2024), deterministic dependency pinning via Cargo.lock, and forbids unsafe code across the CLI and MCP layers.

| Crate | Role |
| :--- | :--- |
| [chinwag-cli](crates/chinwag-cli) | Primary CLI binary (bus, memory, leases, editor setup, MCP server, policy and UI checks). |
| [chinwag-signing](crates/chinwag-signing) | OpenSSH Ed25519 key handling, per-thread address binding, and allowed-signers verification. |
| [chinwag-seed](crates/chinwag-seed) | RFC 9180 HPKE (X25519 / X25519-MLKEM768 + ChaCha20-Poly1305 + zstd) Git note capsules. |
| [chinwag-swarm](crates/chinwag-swarm) | Peer-to-peer iroh QUIC transport, replay-window tracking, and verify-before-decrypt relay envelopes. |
| [chinwag-claim](crates/chinwag-claim) | Ed25519-signed task and file-scope lease contracts (native and WASM). |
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

Additional internal support crates: chinwag-plugin-pack, chinwag-slack-contract, chinwag-tool-grammar, chinwag-test-fixtures, and confirmed-initial-consumer.

## Building and Testing

Clone the repository and build locally with `cargo build --release --bin chinwag --locked`. Run the offline workspace test suite with `cargo test --workspace --locked`, formatting checks with `cargo fmt --all -- --check`, and lints with `cargo clippy --workspace --all-targets --locked -- -D warnings`.

## License and Patent Notice

Maintained by **[Emun Labs, Inc.](https://emunlabs.com)** (Austin, TX) and licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE)). For security disclosures, see [SECURITY.md](SECURITY.md) or [emunlabs.com/contact](https://emunlabs.com/contact).

Under Section 3 of the Apache License 2.0, users and contributors receive the standard defensive patent grant for this software, which includes technology covered by 7 provisional patent applications filed in 2026.
