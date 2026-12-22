# Two Macs, one decision

Start with a question about coordination. Which tools are available on each Mac, and what can you verify about the other machine? Then give a separate test receiver one tightly scoped job and see what it refuses.

| Example | What you can run | What to look for |
|---|---|---|
| [Everyone’s Here](everyones-here/) | Ask before checking installed commands and optionally exchange signed inventories over an enrolled Chinwag relay | Which commands each host reported and which session signed the list |
| [Permission to Act](permission-to-act/) | Sign a command, change one byte and resend the original across processes | A refusal, one simulated flash and a blocked replay |
| [Field receipts](field-receipts/) | Queue a verified report’s SHA-256 offline and optionally publish the fingerprint to Cloudflare Artifacts | Compare the returned commit with an independent readback |

The local examples run independently. They need no AI subscriptions. Pairing requires two enrolled endpoints. Only the optional Artifacts step uses a Cloudflare account. The default lamp simulation needs no board. Use disposable test keys, isolated directories and a nonproduction environment.
