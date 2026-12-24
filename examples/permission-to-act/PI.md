# An encrypted Mac-to-Pi round trip

Test the receiver on a real Linux ARM64 host with a simulated output. The Mac signs a request, the Pi makes a local decision and the Mac checks the signed report. The test starts no daemon and touches neither GPIO nor USB.

```text
Mac                                           Raspberry Pi
builder + approver public pins  ────────────►  enroll a disposable receiver
auditor pins the report key    ◄────────────  generate a fresh ML-DSA key
signed request                 ────────────►  verify, check time, claim ID
verify report against request  ◄────────────  sign decision locally
```

## Prerequisites

Use a dedicated test account, a working clock and a writable, executable private temporary directory under /tmp on the Pi. Use an SSH identity file and a dedicated known_hosts file whose entry for the exact hostname you supply was verified independently. Both SSH implementations must support `mlkem768x25519-sha256` and `chacha20-poly1305@openssh.com`. The test uses noninteractive public-key login without an agent. It ignores your SSH configuration and rejects unknown hosts. Never disable host checking to make the demo pass.

From this directory on an Apple Silicon Mac with Rust 1.97.1, Bash, OpenSSH, Perl and shasum, build both executables from the same checkout. The commands assume Cargo's default target directory and a rustup-managed toolchain.

```sh
rustup target add --toolchain 1.97.1 aarch64-unknown-linux-musl
cargo +1.97.1 build --locked
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$(rustc +1.97.1 --print sysroot)/lib/rustlib/aarch64-apple-darwin/bin/rust-lld"
cargo +1.97.1 build --locked --release --target aarch64-unknown-linux-musl
bash scripts/pi-roundtrip.sh demo@pi.local "$HOME/.ssh/pi.known_hosts" "$HOME/.ssh/pi" \
    target/debug/room-light target/aarch64-unknown-linux-musl/release/room-light
```

Substitute your account, pinned hostname and two local SSH paths. The Linux host needs a POSIX shell, mktemp and sha256sum. The script copies and checks the ARM binary in a fresh directory and automatically approves **simulation only**. It attempts cleanup on exit. After a connection loss, check for a private temporary directory left behind on each host.

## Expected checks

1. A one-byte change produces a signed package-signature refusal.
2. The original produces one signed simulated acceptance. A new process with the same ledger refuses a replay.
3. The Mac rejects an edited receipt and a genuine receipt paired with the wrong request. The [offline audit](AUDIT.md) checks all three roles and rejects the changed request even though the receiver signed its refusal.
4. Two processes compete for a second approval. Exactly one accepts. Both reports verify.
5. Removing the disposable claim files while retaining the journal head produces a signed hold. Never perform this step on a real ledger.

## What the channel protects

OpenSSH protects the Mac-to-Pi hop with hybrid ML-KEM-768/X25519 key establishment and ChaCha20-Poly1305. The tested bench authenticated the host with a pinned **Ed25519** key, which is classical. The script fixes the key exchange and cipher. Host authentication depends on your SSH host pin. A separate SSH identity authenticates the account.

The application signs the package, grant and receipt with ML-DSA-65. The Pi generates its own signing key. The Mac sends the builder and approver public keys and receives the Pi's public key over separate SSH connections to the same pinned host. This enrollment trusts the SSH host pin. A compromised host could substitute keys or alter the journal. Files at rest and downstream links are outside the encrypted hop.

For a later offline review, preserve the trusted target and device public key separately from the reports. A full audit also needs the builder and approver public keys. Authenticate the enrollment independently. The script uses disposable directories and does not archive any files.

The receiver relies on the Pi's wall clock and surviving ledger. The exercise has no secure boot, hardware key custody, key rotation, live revocation or protection against complete state rollback. Read the [incident walkthrough](INCIDENT.md) for the separate containment simulations. The [mutual TLS example](../mutual-transport/) runs independently in memory. The original film predates this encrypted bench.
