"""The controller's in-process Alethic integration."""

from dataclasses import dataclass, asdict
import hashlib
import json
from pathlib import Path
from uuid import uuid4

from alethic import Kernel, SqliteStore, SymbolicValidator, ValidationResult
# Private, and safe only because the kernel version is pinned exactly.
from alethic.sqlite_store import _row_to_rec


@dataclass(frozen=True)
class NormalizedAction:
    workload_id: str
    generation: int
    policy_digest: str
    epoch: int
    operation: str
    target: str
    payload_sha256: str
    data_labels: tuple[str, ...]
    request_id: str
    idempotency_key: str


@dataclass(frozen=True)
class PolicySnapshot:
    digest: str
    allowed_target: str | None
    allowed_operations: frozenset[str]


_MAX_POLICY_BYTES = 65_536


class InstalledPolicies:
    """The controller's own reading of the operator-installed policies.

    The daemon names a policy by digest. The controller finds the installed
    file with that digest and takes the permitted operations and destination
    from the file, never from the request, so a daemon that asked for
    something the policy does not grant is refused here. Files are read on
    every decision: a policy that was replaced or removed stops governing at
    once.
    """

    def __init__(self, directory: Path):
        self.directory = directory

    def snapshot(self, digest: str) -> PolicySnapshot | None:
        try:
            candidates = sorted(self.directory.glob("*.json"))
        except OSError:
            return None
        for path in candidates:
            try:
                if path.is_symlink() or not path.is_file():
                    continue
                with path.open("rb") as handle:
                    document = handle.read(_MAX_POLICY_BYTES + 1)
            except OSError:
                continue
            if len(document) > _MAX_POLICY_BYTES:
                continue
            if "sha256:" + hashlib.sha256(document).hexdigest() == digest:
                return _snapshot(document, digest)
        return None


def _snapshot(document: bytes, digest: str) -> PolicySnapshot:
    """What a policy document permits the broker to do. Anything unclear permits nothing."""
    nothing = PolicySnapshot(digest, None, frozenset())
    try:
        spec = json.loads(document)["spec"]
        profile = spec["profile"]
        destinations = spec["network"]["approved_broker_destinations"]
        tools = spec["tools"]["allowed"]
    except (ValueError, TypeError, KeyError):
        return nothing
    if (
        profile != "allowlisted-api"
        or not isinstance(destinations, list) or len(destinations) != 1
        or not isinstance(destinations[0], str)
        or not isinstance(tools, list) or not all(isinstance(tool, str) for tool in tools)
    ):
        return nothing
    return PolicySnapshot(digest, destinations[0], frozenset(tools))


@dataclass(frozen=True)
class GovernanceDecision:
    ok: bool
    trace_id: str
    code: str
    proposal_id: str
    action_id: str | None = None
    evidence_id: str | None = None


class GuardPolicyValidator:
    validator_id = "guard_policy_snapshot"

    def __init__(self, snapshot: PolicySnapshot | None):
        self.snapshot = snapshot

    def validate_action(self, action, committed_beliefs, constraints, context):
        if self.snapshot is None:
            return ValidationResult(
                False, "GUARD_POLICY_UNKNOWN", "No installed policy has the action's digest"
            )
        allowed = (
            action["policy_digest"] == self.snapshot.digest
            # The broker implements one operation; the policy must also grant it.
            and action["operation"] == "collector.publish"
            and action["operation"] in self.snapshot.allowed_operations
            and self.snapshot.allowed_target is not None
            and action["target"] == self.snapshot.allowed_target
            and action["data_labels"] == ["public"]
        )
        return ValidationResult(
            allowed,
            "OK" if allowed else "GUARD_POLICY_DENIED",
            "Action matched policy" if allowed else "Action outside the installed policy",
        )


class _TraceRecords:
    """One decision's view of the store: only that decision's own records.

    The kernel reads whole slots before every decision and keeps the records
    of the current trace. Each Guard decision has a fresh trace and nothing
    here is persistent-scope, so the rest of the table can never change the
    outcome; reading it made every decision slower as the store grew, without
    limit. This asks SQLite for the trace's rows (indexed) in append order.
    Everything else goes to the real store.
    """

    def __init__(self, store: SqliteStore, trace_id: str):
        self._store = store
        self._trace_id = trace_id

    def list_slot(self, slot):
        return self._store.list_trace(slot, self._trace_id)

    def __getattr__(self, name):
        return getattr(self._store, name)


class _Store(SqliteStore):
    def list_trace(self, slot, trace_id):
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM records WHERE trace_id=? AND slot=? ORDER BY rowid",
                (trace_id, slot),
            ).fetchall()
            records = [_row_to_rec(row) for row in rows]
            for record in records:
                self._check_ttl(record)
            return records


    def purge_workload(self, workload_id):
        """Delete every record of the decisions made for one workload."""
        with self._lock:
            removed = self._conn.execute(
                "DELETE FROM records WHERE trace_id IN ("
                " SELECT trace_id FROM records WHERE slot='actions'"
                " AND json_extract(payload, '$.workload_id')=?)",
                (workload_id,),
            ).rowcount
            self._conn.commit()
            return removed


class AlethicAdapter:
    def __init__(self, store_path: Path):
        self.store = _Store(str(store_path))

    def evaluate_action(
        self, action: NormalizedAction, snapshot: PolicySnapshot | None
    ) -> GovernanceDecision:
        # Each authorization attempt receives its own server-owned trace.
        # ``snapshot`` is what the installed policy grants, or None when no
        # installed policy has the action's digest; the refusal is recorded
        # either way.
        trace_id = str(uuid4())
        kernel = Kernel(
            store=_TraceRecords(self.store, trace_id),
            action_validators=[SymbolicValidator(), GuardPolicyValidator(snapshot)],
        )
        payload = asdict(action)
        payload["data_labels"] = list(action.data_labels)
        proposal = kernel.write("planner", "actions", "PROPOSE", action.operation, payload, trace_id)
        decision = kernel.decide_action(proposal.id, trace_id)
        if not decision.ok:
            return GovernanceDecision(False, trace_id, decision.code, proposal.id)

        matches = [
            record for record in self.store.list_trace("actions", trace_id)
            if record.mode == "COMMIT"
        ]
        if len(matches) == 1 and len(matches[0].evidence_refs) == 1:
            record = matches[0]
            evidence = self.store.get(record.evidence_refs[0])
            if (
                evidence is not None and evidence.slot == "evidence" and evidence.mode == "COMMIT"
                and evidence.prov.trace_id == trace_id and evidence.payload.get("proposal_id") == proposal.id
                and record.payload == payload
            ):
                return GovernanceDecision(True, trace_id, decision.code, proposal.id, record.id, evidence.id)
        return GovernanceDecision(False, trace_id, "EVIDENCE_LINK_INVALID", proposal.id)
