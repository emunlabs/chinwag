# Operator state

Keep this checkout free of operational state. Provision signer pins, rosters,
archive policy, boards and task data separately under an operator-owned
directory outside the repository. Use mode 0700 for directories and 0600
for policy files. Never authorize a checkout using its own example file.
CI operators supply their public signer list and regression inputs separately.
See [build and configuration](../README.md#building-and-testing).
