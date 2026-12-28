# Chinwag v0.2.0 preview

This candidate is under review (`chinwag` code `4e3fe41f`, Cloudflare Workers
`5f06c459`, `chinwag-mesh` `03d7f874`; technical gates `R1`–`R6` PASS on their
scoped revisions, and § 4.1 #1 physical two-host `aarch64-apple-darwin` pairing
PASSED on `fbe0b1a0` prior to the `chinwag-cli`-only `4e3fe41f` hardening
commit). Includes `ML-DSA-65` Room Discovery v2 (`/room/genesis/v2/*`),
automatic roster-verified in-band `chinwag.pqc-peer-kem.v1` peer KEM discovery
(zero manual KEM descriptor copy), `--relay-only` blind-relay and default-mode
direct-P2P delivery (with default-mode pinned-relay retention and receiver path
migration unit-tested; live blocked-UDP fallback from default mode was not
separately exercised on the physical hosts), and strict-mode refusal of legacy
Ed25519 room discovery. Gate `R7` authorization is required before any release
tag (`-rc.*` or stable); locked-screen and reboot macOS Secure Enclave
persistence, production edge readiness, and clean-machine `v0.2.0-rc.*` package
verification (§ 4.1 #2–#4) remain open before any stable GA tag (`v0.2.0`) or
production promotion.

## Migration

- Move operational state out of the checkout before updating. Provision
  signer lists, rosters, boards, regression inputs and archive policy under
  operator control. See [configuration](README.md#building-and-testing).
- Run `chinwag history pull-plan` against an independently approved digest.
  Existing datasets must match the configured account and bucket on reopen.
- Use `chinwag-ci serve-archive-acu CONFIG` for the archive and ACU role.
  Regenerate canonical runner settings with the three approved HTTPS origins.
  The idle agent uses the configured repository, workflow, room and task.
- Run the ADR-014 checks before review. CI requires operator inputs and
  blocks promotion on a failed check.

## Build scope and temporary waiver

The full CLI requires `aarch64-apple-darwin` and the private CRSQL archive under
a narrow, temporary `ADR-014` `GEN-09` source-only waiver on
`crates/chinwag-snapshot-session/build.rs` (pinned archive SHA-256
`89c287885c768a38e948dc092407af02dd31638cad7e1191f849e547ef8493d2`, sunset
strictly before `v0.3.0`; `0` binary waivers under `GEN-10`). Standalone Tier 1
crates are verified on `aarch64-unknown-linux-musl` (`815` passed across `11`
Linux-active crates on `fbe0b1a0`, excluding macOS-only `chinwag-host-process`
and `39` macOS-gated tests, including `158/158` `chinwag-swarm` and safe
`SLH-DSA-SHA2-192s` invocation from a `128 KiB` caller thread via a guarded
`2 MiB` worker stack); earlier Linux ARM64 GNU checks (`11/11`) ran on `525acf5d`. The hosted CI runner requires Linux.
Hardware demonstrations under `examples/` are optional and confer no
installation requirements. See
[docs/RELEASE-ACCEPTANCE-CRITERIA.md](docs/RELEASE-ACCEPTANCE-CRITERIA.md) and
[docs/TEST-PLAN.md](docs/TEST-PLAN.md).
