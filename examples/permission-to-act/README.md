# Permission to Act

Can a receiver tell when somebody edits a signed instruction? Can it recognize the same instruction after it restarts? This Rust example makes both decisions visible with a simulated lamp. It runs locally with no provider credentials, network service or hardware.

## Try it

On macOS or Linux, install Rust 1.97.1 or newer. From the repository root run the following commands.

```sh
cd examples/permission-to-act
cargo test --locked
cargo run --locked -- --present
```

The example creates an ephemeral test signer and starts three receiver processes in the same private directory. Each gets the same pinned public key. Their input order matters.

| Input | Expected result | Simulated flashes |
|---|---|---|
| Change LIGHT 1 to LIGHT 2 after signing | Signature refused before any ID is recorded | 0 |
| Deliver the original bytes | Record the ID, then select light 1 | 1 |
| Deliver the same original to a fresh process | Duplicate refused | 0 |

A new presentation creates a fresh fixture. ML-DSA-65 authenticates the bytes. The separate ML-KEM-768 self-test compares two derived secrets locally. The lamp command is plaintext.

## Check it with a second implementation

Install OpenSSL 3.5 or newer with ML-DSA support. On macOS the script also checks Homebrew's OpenSSL. Use an absolute path in OPENSSL_BIN to select another installation.

```sh
cargo build --locked
ROOM_LIGHT_BIN="$PWD/target/debug/room-light" bash scripts/interop.sh
```

This script signs in OpenSSL and checks Rust output, including a genuine LIGHT 2 command, a duplicate and an empty replacement journal. It removes its temporary test directory on exit.

The small fixture uses `room-light init` once inside a new private working directory. `room-light receive` reads `trust.pub` (DER SPKI), `command` (exact ASCII bytes, no trailing newline) and `command.sig` (raw signature). Commands have the form `LIGHT 1 <id>` or `LIGHT 2 <id>`, with 32 lowercase hex digits per ID. Exit codes are 0 for admission, 2 for invalid, 3 for replay and 4 for unavailable or inconsistent state.

## What has to stay trustworthy

The root directory, pinned key, instance file, lock and checkpoint must remain under the receiver's control. Under a local file lock, the receiver checks the journal against its checkpoint, records each ID and updates the checkpoint before returning an accepted action. This deliberately small example stops after 4,096 IDs. Preserve the original state for diagnosis if it stops. Never automatically reinitialize an existing installation.

An interrupted write can stop the receiver. A crash after recording an ID can lose the action. Rolling the checkpoint and the journal back together is outside this guarantee. The example does not establish secure boot, physical actuation or safe firmware deployment.

## Reproduce the checks

The two test samples in [tests/vectors](tests/vectors) are trimmed cases from C2SP Wycheproof at cb2308fa39a7451e03405ef4796d62dc9924d82d, under Apache-2.0. See [ML-DSA-65 verification case 1](https://github.com/C2SP/wycheproof/blob/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mldsa_65_verify_test.json) and [ML-KEM-768 encapsulation case 14](https://github.com/C2SP/wycheproof/blob/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mlkem_768_encaps_test.json). Fixed randomness is enabled only in the encapsulation test. The example uses RustCrypto ml-dsa 0.1.3 and ml-kem 0.3.4. Standards are [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) and [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).
