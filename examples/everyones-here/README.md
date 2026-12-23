# Everyone’s Here

Which AI tools are on this Mac? Which ones are on the other one? Dave asks before looking, shows the local inventory first and lets you decide whether to share it. Try this standalone Rust example without an account, a provider key or a running Chinwag service.

<a href="https://www.youtube.com/watch?v=xNAEVM2pLB4"><img src="../../docs/images/everyones-here.jpg" width="560" alt="Watch Everyone’s Here on YouTube. Eight agents on a Mac Studio and a MacBook Pro."></a>

[▶ Watch Everyone’s Here on YouTube (2:02)](https://www.youtube.com/watch?v=xNAEVM2pLB4)

## Try it on one Mac

Start at the Chinwag repository root with Rust 1.97.1 and Cargo. Use a new private directory so the example leaves your existing install alone.

```sh
HERE="$(mktemp -d "${TMPDIR:-/tmp}/here.XXXXXX")"
cargo install --locked --path examples/everyones-here --root "$HERE"
cd "$HERE"
./bin/everyones-here --report
```

Type `y` to look. Return skips the scan. After a scan, open the file on macOS with `open everyone.html`. Omit `--report` to stay in the terminal. The report contains tool names, so keep it private. Choose a fresh directory for a new report. The program refuses to overwrite an existing file.

The install step can fetch Rust dependencies. To work offline after caching them, add `--offline` to the Cargo command. The default example only checks file metadata in absolute directories on your PATH, including any mounted shares there. It counts each matching name once if it points to a regular file with an execute bit. It skips missing and unreadable entries. No matched command runs.

The eight names, in wire order, are `codex`, `gemini`, `agy`, `grok`, `claude`, `ollama`, `rec` and `mlx_lm.generate`. A local alias, shim or unrelated executable can match. A graphical app without its command on PATH can be missed. A clean virtual machine will see its own PATH.

## Exchange inventories using Chinwag

**This optional step needs two already enrolled hosts.** If you only installed `everyones-here`, stop at the local report. The separate two-VM Tart setup in the film is private. Missing pairing variables can produce `Error: NotPresent`. First verify your deployment with the [native messaging procedure](../../docs/development/cloudflare-native-messaging-sop.md). Use dedicated test seats and a private room where everyone with journal access may see the lists. Leave automated listeners off these addresses. Use one daemon per journal and a separate journal per host. The example never signs in to a provider, starts a daemon or enrolls a new peer.

1. Install the example on both Macs. Keep each terminal in its own private install directory.
2. On each Mac set these variables using its authorized local settings. Use an absolute path to the trusted Chinwag executable, the physical path of its configured repository, the loopback address of its daemon and the full endpoint IDs for both daemons. The two seat addresses must be exact instances. Swap sender and recipient on the second Mac. The names below illustrate the format.

   ```sh
   export HERE_CLI='/absolute/path/to/chinwag'
   export HERE_REPO='/absolute/path/to/enrolled/repository'
   export CHINWAG_BUS_ADDR="127.0.0.1:${CHINWAG_OPS_PORT:?set the configured local port}"
   export CHINWAG_BUS_ENDPOINT_ID="${CHINWAG_OPS_LOCAL_DAEMON_ID:?set the local daemon ID}"
   export HERE_PEER_ENDPOINT_ID="${CHINWAG_OPS_PEER_ID:?set the peer daemon ID}"
   export HERE_FROM='HOST-A#one'
   export HERE_TO='HOST-B#two'
   ./bin/everyones-here --pair
   ```

3. Allow the local scan on each Mac. Each process generates a fresh, in-memory ML-DSA-65 key and displays a fingerprint. Enter the other screen’s entire 64-character fingerprint on each side. For distant Macs use a trusted independent channel. Never take this value from an unverified invitation. Return skips pairing.
4. Check the displayed route and the list before typing `y` on each Mac. Approve on one Mac, wait for “Published locally”, then approve on the other. Each sends one signed inventory into `#welcome` through the explicitly selected Chinwag relay. Both prompts must be approved for a two-way exchange. To save a paired report, start with `--pair --report` in a directory without `everyone.html`. If the first scan already saved a report, use `--pair` alone or run the installed binary by its absolute path from a fresh private directory.
5. Check **both** terminals for the other inventory. Local publication says nothing about delivery. Each process checks the latest 32 inbox entries every two seconds for about two minutes. Individual CLI calls can take longer. If a side times out, inspect the route and journal before restarting both sides with new fingerprints. Previously sent messages remain in the journal.

## What the check covers

The installed CLI checks the enrolled seat’s bus signature. This example also checks the expected sender, recipient, room and absent task, then independently verifies the session’s ML-DSA-65 signature against the fingerprint you entered. The signed application data binds both session fingerprints, both addresses, the room, protocol version and eight command flags. Each new recipient session changes the signed context. A mismatched fingerprint, modified list or previous session’s message cannot supply a verified list for this run.

The application signature covers the peer’s inventory statement. The underlying Chinwag bus at this revision still uses Ed25519 seat signatures. The inventory is readable to journal readers. The session check establishes neither hardware identity nor a model login. A peer controls what it reports. This example grants no execution rights. Dave’s prompts are local text. Provider replies, voice input and cloud receipts in the longer film use separate integrations.

## Check the example

From the repository root, with dependencies cached, run the standalone tests.

```sh
cd examples/everyones-here
cargo fmt --check
cargo clippy --locked --offline --all-targets -- -D warnings
cargo test --locked --offline
```

The tests exercise consent, local discovery, private report creation and real ML-DSA-65 signatures over synthetic bus envelopes. The live network check is a separate opt-in step.
