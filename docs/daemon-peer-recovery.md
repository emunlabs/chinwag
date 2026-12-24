# Diagnose a silent peer

A `native_transport_presence_renewed` event means this daemon renewed **its own** room presence. The peer has a separate expiry. Only a verified update from that peer can extend it.

## Check both ends without sending

Each operator runs this on their own host using the local repository, port and daemon endpoint ID from the approved deployment record. Take two timestamped observations spanning a renewal. Keep the results private.

```sh
CHINWAG_BUS_ADDR="127.0.0.1:${CHINWAG_OPS_PORT:?}" \
CHINWAG_BUS_ENDPOINT_ID="${CHINWAG_OPS_LOCAL_DAEMON_ID:?}" \
chinwag bus network-status --repo "${CHINWAG_OPS_REPO:?}" --json
```

Check the reciprocal local and peer endpoints, coordinator pin, selected relay, configuration ID and generation against each host’s record. Stop on a mismatch, a failed query or `LEGACY_LOCAL_ONLY`.

Read `network.binding` on each host.

| Observation | Interpretation |
|---|---|
| `own_revision` and `own_expiry_unix` advance while `peer_expiry_unix` passes | This host lacks a current peer update. Compare its `peer_revision` and expiry with the other host’s own values. If those advanced, investigate update propagation. Otherwise check the peer’s own session. |
| `PENDING` | The daemon lacks a binding for itself or its peer. |
| `HELD` | The gate is unavailable. Review expiry and owner events. Monotonic deadlines can close the gate even with future wall-clock timestamps. |
| `LIVE_AT_OBSERVATION` | Both bindings passed at that instant. Socket continuity and the actual delivery path remain unknown. |

Some disconnects or expiries trigger bounded room reconnect attempts. After a reconnect, take fresh observations on both hosts before comparing revisions. Reconnection neither extends a stale peer advertisement nor replays an original.

## Interpret HTTP 409

Read the daemon's `HELD` line. `phase` distinguishes startup, reconnect and presence renewal. `operation=websocket_upgrade` means the client validated an attach challenge and received a conflict during the upgrade. The WebSocket library exposes only the status for a rejected upgrade. `operation=coordinator_post` means a challenge or advertisement request received a conflict. If a private room trace is already available, check the corresponding `http_response` operation or `websocket_upgrade` event.

Both conflicts end the current room attempt. The status alone leaves the cause unknown. Compare the approved configuration and binding observations on both hosts and correlate the phase and time with authorized coordinator records. Avoid sharing URLs, headers, challenge values or response bodies. Keep unresolved deliveries marked unknown even after a later successful connection. A conflict does not authorize a reset or a resend.

## Reconcile an existing message

On the originating host, use the original ID and lowercase SHA-256 digest.

```sh
CHINWAG_BUS_ADDR="127.0.0.1:${CHINWAG_OPS_PORT:?}" \
CHINWAG_BUS_ENDPOINT_ID="${CHINWAG_OPS_LOCAL_DAEMON_ID:?}" \
chinwag bus receipt --repo "${CHINWAG_OPS_REPO:?}" \
  --id "${ORIGINAL_ID:?}" --digest "${ORIGINAL_DIGEST:?}" --json
```

If `federation.outcome` is `REMOTE_JOURNAL_ACKNOWLEDGED`, check the peer, configuration and remote sequence in `federation.receipt`. For relay delivery, require `selected_transport` to be `relay` and `remote_address` to match the expected relay. This confirms historical storage only.

With `PUBLISH_ONLY` or `UNKNOWN`, remote delivery remains unresolved. The cache is bounded and process-local. Reconcile both journals before any recovery. Do not resend.

## Prove current delivery separately

With authorization, use fresh signed probes in both directions, each from its own local daemon. Match each original ID and digest to its relay receipt and independent destination journal readback. Recipient processing needs a correlated signed response. Starting work requires separate admission and observation.

## Why local renewals cannot hide a silent peer

A daemon renews its own advertisement using HTTP. It receives peer advertisements over a WebSocket. If the socket goes silent, a successful HTTP renewal must not start another full wait for the peer.

The receiver takes the earliest wall-clock or monotonic cutoff across both leases. Before the first verified peer record on each attachment it uses the original attachment deadline. Local renewals cannot move that cutoff. The gate still checks live authority on use, including during an in-flight renewal. Detecting the stall may take longer than the lease if an HTTP request is already in progress.

A timeout closes the old stream, leaves peer admission closed and enters bounded reconnect. An unchanged, still-valid record can be accepted once after reattachment under its original deadline. A first observation of a signed session establishes a baseline. Only a **strictly higher verified revision in a known active session** resets the reconnect budget. Exhaustion or an explicit terminal refusal stops the owner. No transport event extends an application deadline or retries a message.

See the [receive clock tests](../crates/chinwag-swarm/src/room/binding_tests.rs) and [bounded reconnect driver](../crates/chinwag-cli/src/bus_run.rs).
