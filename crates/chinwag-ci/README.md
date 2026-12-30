# Chinwag CI failure loop

`chinwag-ci` captures an admitted build command, seals its complete evidence in
one signed encrypted original, and sends that same object over native Iroh
through an explicitly selected relay to the initiating agent and an
Archive owner. Public runner output contains delivery observations; captured
stdout, stderr and command metadata stay inside the encrypted evidence.

The checked-in demonstration is
[`chinwag-core-ci-and-merge.yml`](../../.github/workflows/chinwag-core-ci-and-merge.yml),
job `Native encrypted CI failure loop`, and the public
[`fixture.rs`](../../ci/chinwag-ci-loop-fixture/fixture.rs). Its manual event is
limited to the operator-configured branch ref. The hosted dispatch requires
an exact match to the preconfigured operator policy.

## Operator inputs

Configure these repository variables outside the checkout. Supply public
configuration only. Missing required inputs block the corresponding job.

- `CHINWAG_ORG`, `CHINWAG_CI_TOOL_URL` (HTTPS) and `CHINWAG_CI_TOOL_SHA256`
  select the independently pinned gate executable with signer, surface and
  regression commands. This tool is separate from the runner built here.
  The operator must authorize a commit signed with an SSH key in the supplied
  trust policy. Both jobs verify the signature before downloading any tool.
- A private operator can set `CHINWAG_CI_PRIVATE_REF` to a single full push
  ref. Restrict the `ci-operator` environment to that branch before setting
  its `CHINWAG_CI_TOOL_DOWNLOAD` secret to a short-lived GitHub release asset
  download URL. Keep the stable asset API URL in `CHINWAG_CI_TOOL_URL` and
  verify the same SHA-256 in both modes. Refresh expired URLs before rerunning.
  Never put credentials or signed URLs in repository variables. Pull requests
  use the unprivileged environment. A private asset leaves those runs
  blocked until a public, direct HTTPS download is available. Both jobs
  test the signed head commit. A prospective merge tree needs a separate
  check before promotion.
- `CHINWAG_CI_ALLOWED_SIGNERS` holds the trusted multiline OpenSSH public
  signer list. Jobs materialize it in a private temporary directory.
- `CHINWAG_CI_REGRESSIONS_JSON` contains a `manifest` YAML string with a
  positive `min_cassettes_count` and a nonempty `cassettes` map from JSON
  filenames to their original JSON text. Include `ui_audit`, an array of
  measured records for each route at desktop (1440 × 900) and mobile
  (390 × 844) sizes. Each record includes `viewport`, `path`, `status`,
  `check` (including `width`, `height`, `pageOverflow` and `artifacts`), `console`, `pageerrors`
  and `badRequests`. Only include public, reviewed measurements. The job
  validates those supplied measurements and runs the UI contracts against
  the checkout. It does not run the browser audit itself. The surface
  command checks declared scope and the fixture count. Release owners
  still verify the companion trees and deployed content separately.
- `CHINWAG_CI_REF` holds one approved full branch ref. `CHINWAG_CI_POLICY_JSON`
  binds `repository`, numeric `repository_id`, `repository_owner_id`,
  `actor_id` and `workflow_id`, `ref`, `oidc_subject`, a 64-character lowercase
  hex `bootstrap_hint` and `scope` matching `runtime::Scope`. Set `origins` to
  an object with `admission`, `relay` and `acu` HTTPS origins such as
  `https://admission.acme.example/`. A runner config now uses this object
  instead of a single admission URL. Each approved origin must match its
  corresponding delivery profile field exactly. Paths, nondefault ports,
  credentials, IP literals, queries and fragments are rejected.
- The idle agent config pins `room` and `task_id` in addition to `repository`
  and its matching review workflow ref. Recreate canonical config files using
  the field order in the Rust types. Never copy pins from an incoming plan.
- Set `CHINWAG_CI_BOARD_TASK` to the operator task for optional board reports.
- Automatic promotion is disabled unless `CHINWAG_AUTO_MERGE` is explicitly
  enabled by the operator. Both required stages must pass.

## Authenticated path

1. The initiating agent signs a typed native intent binding repository, source,
   workflow, recipient, command and delivery commitments, nonce and finite expiry.
   Verification uses the pinned seat key, exact sender, addressee, task and room.
2. The runner creates fresh signing and two distinct transport keys. Admission
   binds their possession to the original intent, an atomic server challenge,
   the exact authenticated dispatch response and GitHub OIDC. RS256 verification
   uses the fixed issuer's public JWKS with normal HTTPS trust and checks the
   expected repository/owner IDs, actor, run/attempt, source, workflow, subject,
   audience and token lifetime. Incoming claims do not select these expectations.
3. The fixed command profile runs the public Rust fixture in an unprivileged,
   networkless container with a pinned image, read-only source/root filesystem,
   dropped capabilities, `no-new-privileges` and CPU/memory/process limits.
   Bounded `/build` scratch explicitly permits the compiled test to execute;
   general `/tmp` remains `noexec`.
4. The parent concurrently drains both output streams and captures the actual
   exit, complete command bytes, stream hashes, EOF status and cleanup evidence.
   Lossless argv and working-directory metadata are sealed too; the process
   environment is not copied. Output remains untrusted data and grants no repair
   authority. The active agent needs separate authorization to change source.
5. The envelope implements customer **ACU AND (Recipient OR Archive)** access on
   hybrid post-quantum HPKE **`X25519-MLKEM768`** (`MLKEM768-X25519` / `X-Wing`,
   IANA / `draft-ietf-hpke-pq-03` & `draft-irtf-cfrg-concrete-hybrid-kems-02`
   KEM ID `0x647a`, `HKDF-SHA256` `0x0001`, `ChaCha20Poly1305` `0x0003`, with
   backward-compatible classical `X25519` `0x0020` profile/envelope parsing for
   legacy stored objects). Because `.chinwag/allowed_signers` authorizes seat
   Ed25519 signing keys rather than encryption keys, [`recipient_key.rs`](src/recipient_key.rs)
   enforces an explicit domain-separated Ed25519-signed recipient encryption-key
   descriptor contract (`kid`, `seat`, `purpose`, `ciphersuite`, `kem_id`,
   `1216`-byte `enc_public_key_hex`, monotonic `epoch` rotation, finite validity,
   and signed revocation checks) verified against the bijective seat directory.
   Every `0x647a` `DeliveryProfile` embeds signed `recipient_psk_binding` and
   `recipient_response_base_binding` descriptors, and `BoundProfiles::resolve`
   plus `Plan` (`runtime.rs`, `runner.rs`, `idle_agent.rs`, and Root's
   challenge-bound `POST /v1/revocations` admission-signed status) verify them
   against the authenticated initiating seat's pinned Ed25519 key and live
   revocation state immediately before admission, execution, sealing, durable
   storage, release, and wake.
   When ACU custody is not enabled, [`envelope.rs`](src/envelope.rs) also supports
   direct offline-capable Base-mode `.cwcard` (`CWCARD01`) sealing to a verified
   `cwcard:offline-base-v1` recipient key with mandatory runner Ed25519 origin
   authentication before local decapsulation.
   The native CI transport uses `chinwag/ci-ciphertext/1`, one pinned destination
   peer and the same selected owned relay. UDP binds only loopback; address
   discovery, direct routing and public-relay fallback are disabled. No remote
   handset publication, journal copying or application message bridge carries
   the CI evidence.
6. Each destination authenticates admission and envelope bindings, persists and
   independently reopens the exact object, and returns signed durable/native
   receipts. The sender verifies the actual selected peer/relay path and receipt
   bindings. Each owner separately requests its current ACU grant and validates
   a complete decrypted capture. A storage ACK is not a qualified read, task
   start or successful repair.

## Owner and runner entry points

```text
chinwag-ci owner-init CONFIG PUBLIC
chinwag-ci owner-verify CONFIG PUBLIC
chinwag-ci policy-sign CONFIG PUBLIC SPEC OUTPUT
chinwag-ci serve-root CONFIG
chinwag-ci serve-archive-acu CONFIG
chinwag-ci runner CONFIG
```

Use typed configuration structures in [`runtime.rs`](src/runtime.rs),
[`runner.rs`](src/runner.rs) and [`owner_cli.rs`](src/owner_cli.rs). Owner files
require compact canonical JSON in exact struct field order, no trailing newline,
regular single-link owner-owned `0600` files and private `0700` directories.
Create the declared output namespace before starting an owner. Symlink,
hardlink, ACL and namespace uncertainty refuses the operation. `owner-init` is
for genuine first enrollment; use `owner-verify` for existing custody. Preserve
uncertain operations and reconcile them instead of reinitializing or replaying.
Private bundles stay opaque to the supported owner API and must not be exported.

Root owns admission and Recipient service; the archive operator owns Archive and customer ACU
service in the demonstrated topology. Finite owner supervision includes original
bind, receive and first close in one monotonic budget, tracks HTTP connections,
and waits for the original worker's OS exit. Forced/deadline/unconfirmed closure
cannot be reported as clean success. Each original operator controls its own
processes. Public service health and a started PID are preparation observations.

The hosted runner emits fixed `CI_RUNNER_PHASE` labels and monotonic elapsed
milliseconds to stderr. A held operation identifies its failure phase and a fixed
refusal category; HTTP diagnostics retain only timeout/connect/body/network,
response refusal or a numeric status. They never format request errors, URLs,
headers, tokens, claims, response bodies or captured output. A phase entry proves
only that the runner reached that phase. Cleanup entries are reported separately
without replacing the original failure phase. Operator readiness and server-side job
registration do not prove that the runner finished bootstrap, prepared its image,
reached its readiness loop or delivered a payload. Diagnostic records add no
retries or authority and do not relax trust.

Runner owner POSTs now use a 30-second response budget: the existing 25-second server
handler bound plus five seconds for transport and response delivery. This aligns
the earlier 10-second caller deadline with server evidence reads
that may themselves take ten seconds. GitHub/OIDC evidence requests retain their
existing ten-second request and five-second connection bounds. This alignment
does not establish the earlier timeout's inner cause or guarantee delivery. No original POST
is retried, and policy, nonce, admission and model deadlines remain independent
and must still be current.

Root also creates a private `http-operation-phases-v1.jsonl` in its declared
output directory. Challenge records contain only a process-local request number,
fixed phase/category and monotonic elapsed milliseconds. They record separate
run/JWKS reads, OIDC and ledger phases; no request values or credential data enter
the logger. At most 256 records are written, with an explicit final limit marker.
Diagnostic setup errors disable only logging; existing files and permissions
remain untouched. Contended writes are skipped. Diagnostic limits, write errors or missing records never authorize or stop a
request: incomplete traces remain unknown. These best-effort records are not a
durability, request-authentication, delivery or task-start proof. They are not
payload output. Existing files are preserved rather than overwritten.

Runner exit `0` means complete successful command capture with both verified
durable destinations. Exit `1` preserves a delivered original that is not
eligible green, including a failed command. Exit `2` holds a refused or uncertain
operation. Neither successful delivery nor exit `0` establishes that an agent
started work. The earlier completed demonstration below used an already active,
explicitly authorized initiating agent. The separate enrolled-idle route requires
the additional observations described next; delivery alone never starts it.

## Enrolled idle initiating agent

The owner can opt one controlled job into an exact persistent Codex conversation:

```text
chinwag-ci agent-init AGENT_CONFIG
chinwag-ci agent-read PIPE_DIRECTORY SCOPE_SHA256
```

`agent-init` creates a new session on the fixed owner-pinned Codex0.162.1 route,
requests the exact admitted build, and records idle only after the initial turn
and its original OS child both complete successfully. The canonical private
[`AgentConfiguration`](src/idle_agent.rs) binds its parent, exact source/tree,
fixture, execution identity, nonce, generation and finite expiry. Its private
phase store and trusted reader executable must be outside the agent's writable
checkout. Existing sessions and uncertain reservations are never reset.

The recipient's optional `idle_agent` configuration enables one automatic wake.
It requires both destinations' three-layer native storage signatures for the
same encrypted original, a current ACU grant and complete authorized failure
read, and the exact enrolled idle conversation. Green or incomplete captures do
not wake it. The owner fsyncs a once-only reservation before launching the exact
session resume. Fresh signed current ACU policy is checked again at launch;
grant/policy expiry caps both process work and prompt delivery. Failure logs cannot
select executable, flags, model, session,
working directory or repair scope.

The resumed turn receives a bounded sanitized diagnostic excerpt and a fixed
scoped read command. The complete capture travels through owner-created private
FIFOs inside ignored workspace scratch, under the original grant/deadline and
fresh signed-policy checks. This local tool read adds no model network exception
and does not carry messages between hosts. The client verifies the complete
capture and stream hashes, writes it to its tool output, acknowledges the full
read, and requires the parent's final durable acknowledgement and physical EOF.
A helper's full read does not establish that every byte entered a model context.

A repair counts only after that exact resumed turn reports its sole command:
the fixed read tool completing before any direct `apply_patch` activity. Extra
commands, unknown tools and out-of-scope reported patch paths refuse the result.
The pinned public fixture context is supplied with the owner prompt; the host
runs local tests after the agent applies the patch. The original coding-agent
process must exit cleanly, and the actual
Git diff changes only the admitted arithmetic body while preserving the entire
test and diagnostic output. The owner then checkpoints the model-produced diff
and submits a new authenticated CI run. Only a separately verified green run and
both destinations' new receipts/full reads close the loop. This is a finite,
owner-trusted fixture workflow; it is not unrestricted remediation, fleet-global
idle detection or an assertion of production continuity. The idle-wake end-to-end
runtime proof remains separate from source tests and the earlier run links.

## Reproducible controlled proof

- [Red run 42450930951](https://github.com/emunlabs/chinwag/actions/runs/42450930951)
  built source `983bf33769dd1a29682dac902430b9cef9885ab0` on hosted Linux. The
  actual command exited `126`: `/build/tests` was denied execution in the tmpfs.
  The planned invoice assertion did **not** run. The full failure reached both
  owners as the same signed encrypted object, and both completed distinct
  ACU-authorized full reads.
- Source `84e00c038e8220b9d54df1ed970f6bfba77f18e8` explicitly enabled execution
  only on bounded `/build`. Source `397497315fc9493786771137c232ec5b2eb9d8ef`
  separately removed the deliberately added invoice `+ 1`, retaining the test
  and all diagnostic output.
- [Fresh green run 42452778661](https://github.com/emunlabs/chinwag/actions/runs/42452778661)
  built and executed source `397497315fc9493786771137c232ec5b2eb9d8ef` using a new
  intent, execution identity, authenticated dispatch and runner keys. The fixture
  passed and the workflow succeeded. Both destinations returned verified selected
  relay receipts for the same 35,359-byte encrypted original. The initiating
  agent's authorized read recovered the complete 29,221-byte capture, including
  10,039 stdout bytes and 8,978 stderr bytes: all 128 diagnostic lines per stream,
  matching stream hashes and EOF, without clipping.

These run links prove their recorded runtime revisions. A later documentation
change does not relabel either run's source, replay its original or turn a failed
startup into success. Full-read and clean-closure receipts remain separate from
the workflow result. Final source/release acceptance is a separate review.

## Tests and limits

```sh
cargo test -p chinwag-ci --locked --offline
cargo clippy -p chinwag-ci --all-targets --locked --offline -- -D warnings
cargo fmt --package chinwag-ci -- --check
cargo build -p chinwag-ci --locked --offline
```

The recorded macOS package checks passed 113 tests: 79 library and 34 integration
tests, with zero failures or ignored tests. Some filesystem cases are macOS-only.
The hosted green run proves a Linux build and the actual isolated fixture; it is
not a claim that all 113 package tests ran on Linux. Tests include public RFC
8032, RFC 7515 and RFC 9180 vectors, tampering/admission/replay cases, hostile
transport/storage inputs, binary/large output, and real owned child/HTTP lifecycle
regressions. See [`tests`](tests) and the module tests in [`src`](src).

Each stream retains at most 4 MiB. Overflow continues draining, counts and hashes
all observed bytes, and explicitly marks the retained prefix incomplete; it
cannot become eligible green evidence. A deadline covers child exit and pipe EOF.
Wall clock and monotonic timings are local software observations, not K2 trusted
time or hardware workload attestation. The demonstrated ACU and Archive share a
customer host/UID; independent compromise resistance is not established.
QuickTunnels are temporary endpoints, not a production availability guarantee.
The fixed-fixture proof does not establish arbitrary build-command admission,
durable outbox/reconnect, reboot continuity, WORM storage or general agent wakeup.
Never print plaintext into public runner logs or upload it as an Actions artifact.


Idle-wake launch prepares and hashes the fixed executable before its final signed current-policy check. Integer Unix expiry conversion anchors monotonic time first and discards the uncertain fractional second; no provable remaining lifetime means no spawn. Both the initial monotonic authority cap and prompt-delivery checks remain in force.

Unconfirmed model retirement returns typed held custody through enrollment/wake, Root runtime and the CLI. A process-local owner registry retains the actual original handle even if an awaiter or error is dropped. Reconciliation exposes only bounded waits on that handle, including bounded lock acquisition, and caches terminal status for other tokens. It cannot signal a numeric PID or launch a replacement. A Root worker configured for idle wake is likewise retained at an unconfirmed parent deadline because it may own model custody. The CLI keeps held originals across explicit reconciliation intervals; later retirement never makes the original work clean or renews authority. This registry does not survive owner/runtime destruction and does not establish host continuity.
