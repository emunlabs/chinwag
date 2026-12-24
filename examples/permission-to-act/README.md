# Permission to Act

Keep [tools/chinwag-audit](../../tools/chinwag-audit/) in the same checkout. This example shares its offline verifier with that standalone command.

Can a receiver tell when somebody edits a signed instruction? Can it recognize the same instruction after it restarts? This Rust example makes both decisions visible with a simulated lamp. It runs locally with no provider credentials, network service or hardware.

The [Pico 2 W build](../pico2w-indicator/) reproduces the USB indicator used in the demo. To try the decision logic first, run the simulation below.

<a href="https://www.youtube.com/watch?v=k8XfSqu32J4"><img src="../../docs/images/permission-to-act.jpg" width="560" alt="Watch Permission to Act on YouTube. A Raspberry Pi 5 and Pico 2 W put a one-use approval to the test."></a>

[▶ Watch Permission to Act on YouTube (5:36)](https://www.youtube.com/watch?v=k8XfSqu32J4)

**After the first run**, try the [missing receipt drill](INCIDENT.md) or the [encrypted Mac-to-Pi round trip](PI.md). Both use simulated outputs.

## Try it

On macOS or Linux, install Rust 1.97.1 or newer. From the repository root run the following commands.

```sh
repo_root="$PWD"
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

A new presentation creates a fresh fixture. ML-DSA-65 authenticates the bytes. The separate ML-KEM-768 self-test compares two derived secrets locally. The local presentation uses a plaintext command. The optional SSH bench below adds transport encryption.

The remaining local commands start in `examples/permission-to-act`. They assume Cargo’s default target directory. If you set `CARGO_TARGET_DIR`, use your actual build path for the binary.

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

## Follow a field request from proposal to receipt

If you followed a direct link here, start at the repository root and run these two lines in the same shell. Skip this step if you already ran [Try it](#try-it) and are still in the example directory.

```sh
repo_root="$PWD"
cd examples/permission-to-act
```

The second example issues separate ML-DSA-65 test keys for a builder, an approver and a device. The builder signs the selected action. The approver checks the builder, chooses the target and signs a ten-minute authorization containing the package digest and a fresh request ID. The receiver checks both signatures, its own target, the action allowlist, the time window and its local journal. An auditor verifies the device's report against the exact request bytes.

Use this in a disposable lab. Creating a test kit on one machine simulates separation of roles. The `approve` command invokes a software key. It does not prove a human gesture or biometric authentication. Inspect the proposed action before approving it. No device contacts a provider.

```sh
cargo build --locked
app="$PWD/target/debug/room-light"
work=$(mktemp -d "${TMPDIR:-/tmp}/light.XXXXXX")
cd "$work"
"$app" provision kit unit-a
"$app" pack kit/builder 1 package.json
cat package.json
```

Stop here and check the proposed action in the JSON. It should say `LIGHT 1`. If you want to approve that simulation, run the next block in the same shell. The subshell stops on an unexpected result without closing your terminal.

```sh
(
    set -eu
    "$app" approve kit/approver unit-a package.json request.json
    "$app" apply kit/device request.json accepted.json
    "$app" verify kit/auditor request.json accepted.json
    replay_rc=0
    "$app" apply kit/device request.json refused.json || replay_rc=$?
    if [ "$replay_rc" -ne 3 ]; then
        echo "Expected replay refusal (exit 3), got exit $replay_rc" >&2
        exit 1
    fi
    "$app" verify kit/auditor request.json refused.json
)
```

The first report says SIMULATED LIGHT 1. The second says REPLAY. Both can carry valid device signatures. A verified refusal is still a refusal. Keep the kit outside your repository. Test keys are private local files. Use a new output filename for each invocation.

If a reviewer only has the replay, can they verify who approved the original request? [Audit the complete signature chain offline](AUDIT.md) using the public enrollment files and compare evidence with a second reviewer.

To try the [offline receipt queue](../field-receipts/README.md), continue in the same shell after verification. The queue accepts any nonempty regular file. Check that its output matches the digest printed for `accepted.json`. Keep the signed request and report private.

```sh
receipt="$work/accepted.json"
outbox="$work/outbox"
cd "${repo_root:?set repository root}/examples/field-receipts"
cargo build --locked
./target/debug/field-receipts queue "$receipt" "$outbox"
```

### Optional Raspberry Pi 5 bench

Start with the [encrypted split bench](PI.md) on 64-bit Linux. The Mac uses `prepare` to create the builder, approver and public pins. The Pi uses `enroll` with those pins to create its own key and journal. Pin its returned public key on the Mac over the authenticated connection. The scripted simulation uses disposable state. Use separate persistent state for any physical bench. Keep the builder, approver and auditor directories on the trusted host. Deliver only request.json after approval. The receiver requires a trustworthy clock. Keep the provisioned device state across restarts.

On a dedicated test board with a writable Linux [activity LED](https://docs.kernel.org/leds/leds-class.html) at `/sys/class/leds/ACT`, use `approve-pi` and `apply-pi` instead of `approve` and `apply` on a **fresh** authorization for LIGHT 1. This mode checks the Pi 5 Model B identifier. It briefly takes over the activity trigger, requests one pulse and tries to restore the previous settings. It never selects a GPIO pin or runs a command supplied in the request. Use only a bench system where that indicator may be interrupted. No elevated privileges are requested by the application.

```sh
"${app:?set absolute path to room-light}" apply-pi /path/to/device request.json led-report.json
```

Return the report to the auditor for verification. The LED status describes sysfs writes. Observe the lamp separately. An interrupted operation can leave the activity trigger changed. If output is missing, state is inconsistent or an LED operation fails, treat the outcome as unknown. Inspect the target before any retry. A new request ID authorizes a new action.

The roles, JSON format and local file storage are for this example. These checks do not protect against a compromised OS, loss of all trusted state, clock rollback or stolen signing keys. No firmware is written. Enrollment, revocation, boot verification and recovery require separate engineering.

The field kit binds the device ID and the three public identities to the checkpoint. Test kits created before this binding was added are incompatible. Create a fresh kit in a new directory for this version and retire the previous test credentials. Never erase a live journal to recover a kit. The receiver checks time again under the journal lock and before requesting an effect.


### Optional dedicated USB indicator

Check the board name before building. Both models connect over a USB data cable and use the same host commands.

| Printed model | Firmware | Onboard LED |
|---|---|---|
| Pico 2 W | [Build the demo indicator](../pico2w-indicator/) | CYW43439 GPIO 0 |
| Pico 2 | [Build the non-wireless indicator](../pico-indicator/) | GP25 |

The **Pi 5 or Mac** performs authorization. The **Pico** only displays the pulse. Its serial response is unauthenticated and cannot prove a physical outcome. Use a dedicated local bench with a trusted USB connection. Never select a different serial device.

Return to the field kit directory containing `kit/` and `package.json`. Set `app` to the absolute path of the built `room-light` binary. Select LIGHT 1 and inspect the package. Set `port` to the confirmed serial path of the dedicated Pico. For a single-host bench, replace the approval and receiver steps with the following commands. Simulation, Pi activity LED and Pico approvals are deliberately distinct.

```sh
"$app" approve-pico kit/approver unit-a package.json usb-request.json
"$app" apply-pico kit/device usb-request.json usb-report.json "${port:?confirm Pico serial path}"
"$app" verify kit/auditor usb-request.json usb-report.json
```

Linux uses a dedicated /dev/ttyACM number. macOS uses the device's /dev/cu.usbmodem name. A timeout or ambiguous reply consumes the request and reports an unknown result. Stop and inspect the board. The signed report describes what the host observed on USB. It cannot establish that light reached a sensor.
