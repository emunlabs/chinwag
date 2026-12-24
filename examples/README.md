# Two Macs, one decision

Start with a question about coordination. Which tools are available on each Mac, and what can you verify about the other machine? Then give a separate test receiver one tightly scoped job and see what it refuses.

| Example | What you can run | What to look for |
|---|---|---|
| [Everyone’s Here](everyones-here/) | Ask before checking installed commands and optionally exchange signed inventories over an enrolled Chinwag relay | Which commands each host reported and which session signed the list |
| [Permission to Act](permission-to-act/) | Sign a command, change one byte and resend the original across processes | A refusal, one simulated flash and a blocked replay |
| [Chinwag Audit](../tools/chinwag-audit/) | Review a saved request with three public keys | A spent approval leaves the physical outcome unknown |
| [Missing receipt](permission-to-act/INCIDENT.md) | Interrupt a receiver, inspect signed reports and rehearse revocation | The same replay decision after two different outcomes |
| [Encrypted Mac-to-Pi bench](permission-to-act/PI.md) | Exchange signed requests and reports over pinned hybrid SSH | One admission across competing receiver processes and a hold after journal damage |
| [Mutual TLS](mutual-transport/) | Connect two rustls endpoints in memory with disposable certificates | Both peers authenticate, four invalid configurations fail |
| [Pico 2 indicator](pico-indicator/) | Test the USB display logic on your Mac or Linux host, then optionally build the wired Pico 2 firmware | The host authorizes a pulse. The Pico only displays it. |
| [Pico 2 W indicator](pico2w-indicator/) | Build the USB firmware used by the Pico 2 W on the demo bench | The onboard LED runs through the wireless chip, without joining a network. |
| [Field receipts](field-receipts/) | Queue a verified report’s SHA-256 offline and optionally publish the fingerprint to Cloudflare Artifacts | Compare the returned commit with an independent readback |

**Start on one computer.** Build from a checkout that includes the shared `tools/chinwag-audit` library. From the repository root, try `cargo run --locked --manifest-path examples/permission-to-act/Cargo.toml -- --present` with Rust 1.97.1. Expect a rejected edit, one simulated flash and a blocked replay. No subscription, hardware or Chinwag service is required. Cargo may fetch dependencies on first use.

The recorded rehearsal uses a separate private setup with two Tart virtual machines. The public [Everyone’s Here](everyones-here/) example lets you inspect local command names. Its optional signed exchange needs two already enrolled endpoints. It does not provision the VMs, install agents or start a meeting. Only the optional Artifacts publication and readback need Cloudflare access. Use disposable test keys and private directories.
