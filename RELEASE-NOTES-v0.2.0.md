# Chinwag v0.2.0 preview

This candidate is under review. Release signing, production promotion,
two-host room pairing, screen-lock and reboot persistence remain open.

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

## Build scope

The full CLI requires `aarch64-apple-darwin` and the private CRSQL archive.
Earlier Linux ARM64 checks on `aarch64-unknown-linux-gnu` and
`aarch64-unknown-linux-musl` cover selected components on their tested
revisions only. The hosted CI runner requires Linux. Hardware demonstrations
under `examples/` are optional and confer no installation requirements.
