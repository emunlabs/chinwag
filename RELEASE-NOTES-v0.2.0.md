# Chinwag v0.2.0 preview

This candidate is under review (`chinwag` code `a9481127`; technical gates `R1`–`R6`
PASS on their scoped revisions). Gate `R7` authorization is required before any
release tag (`-rc.*` or stable); two-host physical room pairing, locked-screen and
reboot macOS Secure Enclave persistence, production edge readiness, and clean-machine
`v0.2.0-rc.*` package verification (§ 4.1) remain open before any stable GA tag
(`v0.2.0`) or production promotion.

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
strictly before `v0.3.0`; `0` binary waivers under `GEN-10`). Earlier Linux
ARM64 checks on `aarch64-unknown-linux-gnu` and `aarch64-unknown-linux-musl`
cover selected components on their tested revisions only. The hosted CI runner
requires Linux. Hardware demonstrations under `examples/` are optional and
confer no installation requirements. See
[docs/RELEASE-ACCEPTANCE-CRITERIA.md](docs/RELEASE-ACCEPTANCE-CRITERIA.md) and
[docs/TEST-PLAN.md](docs/TEST-PLAN.md).
