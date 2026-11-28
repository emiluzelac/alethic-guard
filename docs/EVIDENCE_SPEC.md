# Evidence

Guard records host observations, governance decisions, permit issuance, admitted effects, and effect outcomes as distinct events. Its journal records metadata and identifiers. It excludes the guest input document and request body.

Each workload has an independent sequence and hash chain. Hashes cover UTF-8 JSON with sorted keys, compact separators, and an empty current hash field. UTC uses Unix milliseconds. The host monotonic clock uses nanoseconds since the recorded boot ID. Authorization changes and admitted effects commit transactionally with required records.

```sh
alethic-guard evidence verify evidence.jsonl --write-checkpoint head.json
alethic-guard evidence verify evidence.jsonl --checkpoint retained-head.json
```

An unanchored local chain checks consistency only. Independently retain a checkpoint outside the Guard host to verify the covered prefix. Verification describes whether the checkpoint covers the head or only a prefix. An acknowledgment received through verified collector TLS and a receipt verified by an operator use different assurance values.

For release qualification, retain the checkpoint and the source commit and archive SHA-256 on a system administered independently of the Guard host. Verify the exported journal against the retained checkpoint from that system. Record the verification result and whether it covers the head of the export. Keep any serial console captures separate from the journal and use synthetic input in evidence intended for publication.

## Containment Guard starts by itself

When Guard contains and terminates a workload without an operator request, it appends an `AUTOMATIC_CONTAINMENT` event. Its `result` is `REASON:OUTCOME`. The outcome is `VERIFIED`, `FAILED`, or `UNKNOWN` for the observed shutdown, and is `UNKNOWN` whenever the broker cutoff was not verified. Reasons: `START_FAILED`, `BOUNDARY_UNVERIFIED`, `PAUSE_UNVERIFIED`, `RESUME_UNVERIFIED`, `ARTIFACTS_CHANGED`, `RECORD_FAILED`, `FENCE_CLOSED`, `GATEWAY_BIND_FAILED`, `GATEWAY_START_FAILED`, `GATEWAY_STOP_FAILED`, and `STARTUP_RECONCILIATION`. A gateway that exits is recorded as `GATEWAY_EXIT_OBSERVED`, as before. If the journal itself cannot be written the containment still happens and the failure is logged by the daemon.

Removing a workload appends `WORKLOAD_REMOVED` as the last event of its chain. If the gateway gets no answer when it redeems a permit, it reports the effect as failed, so an effect the daemon admitted late is closed with `EFFECT_FAILED` instead of staying open.

`evidence purge` deletes the whole journal of a removed workload when given the checkpoint of its last event. After a purge the exported file and its checkpoint are the only record; the daemon logs the purge and the head hash to the system journal.
