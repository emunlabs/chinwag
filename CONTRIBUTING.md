# Contributing to Chinwag

Chinwag is maintained by [Emun Labs, Inc.](https://emunlabs.com) and licensed under the [Apache License, Version 2.0](LICENSE).

## Developer Certificate of Origin (DCO)

All commits submitted to this repository must include a `Signed-off-by:` trailer certifying that you have the right to contribute the work under the [Developer Certificate of Origin](DCO). Add it automatically with `git commit -s`.

## Submitting Changes

1. Fork the repository and create a focused branch from main.
2. Run formatting, lints, and the offline workspace test suite before opening a pull request: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and `cargo test --workspace --locked`.
3. Keep pull requests scoped to a single change and include tests for new behavior or bug fixes.

## Security and IP Inquiries

- **Security vulnerabilities:** Do not open public issues for security vulnerabilities. See [SECURITY.md](SECURITY.md) or write to security@emunlabs.com.
- **Licensing and IP questions:** ip@emunlabs.com
- **General contact:** hello@emunlabs.com or [emunlabs.com/contact](https://emunlabs.com/contact)
