from dataclasses import replace
from pathlib import Path
from uuid import uuid4

import pytest

from alethic_guard.alethic_adapter import (
    AlethicAdapter, InstalledPolicies, NormalizedAction, PolicySnapshot,
)
from alethic_guard.api import decide
from alethic_guard.policy import BackendCapabilities, compile_policy

EXAMPLES = Path(__file__).resolve().parents[2] / "policy/examples"
PUBLISH = frozenset({"collector.publish"})


def action():
    return NormalizedAction(
        workload_id=str(uuid4()), generation=1, policy_digest="sha256:" + "a" * 64,
        epoch=0, operation="collector.publish", target="https://collector.example/test",
        payload_sha256="a" * 64, data_labels=("public",), request_id=str(uuid4()),
        idempotency_key=str(uuid4()),
    )


def test_action_evidence_links_to_original_proposal(tmp_path: Path):
    proposal = action()
    adapter = AlethicAdapter(tmp_path / "kernel.sqlite3")
    decision = adapter.evaluate_action(proposal, PolicySnapshot(proposal.policy_digest, proposal.target, PUBLISH))
    assert decision.ok
    assert decision.trace_id
    assert decision.proposal_id
    assert decision.action_id
    assert decision.evidence_id
    assert len({decision.proposal_id, decision.action_id, decision.evidence_id}) == 3
    assert adapter.store.get(decision.evidence_id).payload["proposal_id"] == decision.proposal_id
    assert adapter.store.get(decision.action_id).evidence_refs == [decision.evidence_id]


def test_untrusted_labels_or_target_do_not_govern(tmp_path: Path):
    proposal = action()
    adapter = AlethicAdapter(tmp_path / "kernel.sqlite3")
    snapshot = PolicySnapshot(proposal.policy_digest, proposal.target, PUBLISH)
    for modified in (replace(proposal, data_labels=("sensitive",)),
                     replace(proposal, target="https://wrong.example/test")):
        decision = adapter.evaluate_action(modified, snapshot)
        assert not decision.ok
        assert decision.action_id is None


def install(directory: Path, example: str, mediated: bool = True):
    compiled = compile_policy((EXAMPLES / example).read_bytes(), BackendCapabilities(mediated_api=mediated))
    directory.mkdir(exist_ok=True)
    (directory / f"{compiled.name}.json").write_bytes(compiled.canonical)
    return compiled


def request(digest: str, **changes):
    fields = {
        "workload_id": str(uuid4()), "generation": 1, "policy_digest": digest, "epoch": 0,
        "operation": "collector.publish", "target": "https://collector.example/v1/fixture",
        "payload_sha256": "a" * 64, "data_labels": ["public"], "request_id": str(uuid4()),
        "idempotency_key": str(uuid4()), **changes,
    }
    return {"action": fields}


def test_controller_decides_from_the_installed_policy(tmp_path: Path):
    policies = tmp_path / "policies"
    compiled = install(policies, "allowlisted-api.yaml")
    adapter = AlethicAdapter(tmp_path / "kernel.sqlite3")
    installed = InstalledPolicies(policies)

    assert decide(adapter, installed, request(compiled.digest))["ok"]
    # The daemon cannot widen the policy by naming another destination or operation.
    for changes in ({"target": "https://elsewhere.example/v1/fixture"},
                    {"operation": "shell.run"},
                    {"data_labels": ["sensitive"]}):
        refused = decide(adapter, installed, request(compiled.digest, **changes))
        assert not refused["ok"] and refused["code"] == "GUARD_POLICY_DENIED"


def test_request_cannot_describe_its_own_policy(tmp_path: Path):
    policies = tmp_path / "policies"
    compiled = install(policies, "allowlisted-api.yaml")
    adapter = AlethicAdapter(tmp_path / "kernel.sqlite3")
    forged = request(compiled.digest, target="https://elsewhere.example/v1/fixture")
    forged["snapshot"] = {"digest": compiled.digest, "allowed_target": "https://elsewhere.example/v1/fixture"}
    with pytest.raises(ValueError):
        decide(adapter, InstalledPolicies(policies), forged)


def test_unknown_changed_or_offline_policy_grants_nothing(tmp_path: Path):
    policies = tmp_path / "policies"
    compiled = install(policies, "allowlisted-api.yaml")
    offline = install(policies, "offline-research.yaml", mediated=False)
    adapter = AlethicAdapter(tmp_path / "kernel.sqlite3")
    installed = InstalledPolicies(policies)

    unknown = decide(adapter, installed, request("sha256:" + "0" * 64))
    assert not unknown["ok"] and unknown["code"] == "GUARD_POLICY_UNKNOWN"
    assert not decide(adapter, installed, request(offline.digest))["ok"]

    # Replacing the installed file ends the old digest's authority at once.
    path = policies / f"{compiled.name}.json"
    path.write_bytes(compiled.canonical.replace(b"collector.example", b"other.example"))
    assert decide(adapter, installed, request(compiled.digest))["code"] == "GUARD_POLICY_UNKNOWN"

    # A symlink into the directory is not an installed policy.
    path.unlink()
    elsewhere = tmp_path / "elsewhere.json"
    elsewhere.write_bytes(compiled.canonical)
    path.symlink_to(elsewhere)
    assert decide(adapter, installed, request(compiled.digest))["code"] == "GUARD_POLICY_UNKNOWN"

    assert not decide(adapter, InstalledPolicies(tmp_path / "missing"), request(compiled.digest))["ok"]


def test_policy_must_grant_the_operation(tmp_path: Path):
    proposal = action()
    adapter = AlethicAdapter(tmp_path / "kernel.sqlite3")
    snapshot = PolicySnapshot(proposal.policy_digest, proposal.target, frozenset({"local_read"}))
    assert not adapter.evaluate_action(proposal, snapshot).ok


def test_a_decision_reads_only_its_own_records(tmp_path: Path, monkeypatch):
    from alethic import SqliteStore

    adapter = AlethicAdapter(tmp_path / "kernel.sqlite3")
    first = action()
    snapshot = PolicySnapshot(first.policy_digest, first.target, PUBLISH)
    assert adapter.evaluate_action(first, snapshot).ok

    # Whole-slot reads grow with every decision ever made; none may remain.
    def whole_slot(self, slot):
        raise AssertionError(f"read every record in {slot}")
    monkeypatch.setattr(SqliteStore, "list_slot", whole_slot)

    later = action()
    decision = adapter.evaluate_action(later, snapshot)
    assert decision.ok and decision.action_id and decision.evidence_id
    refused = adapter.evaluate_action(replace(action(), target="https://wrong.example/test"), snapshot)
    assert not refused.ok and refused.code == "GUARD_POLICY_DENIED"
    # Earlier decisions are still in the store, untouched.
    assert adapter.store.get(decision.action_id).payload["request_id"] == later.request_id


def test_purge_removes_one_workloads_decisions_only(tmp_path: Path):
    adapter = AlethicAdapter(tmp_path / "kernel.sqlite3")
    kept, gone = action(), action()
    snapshot = PolicySnapshot(kept.policy_digest, kept.target, PUBLISH)
    survivor = adapter.evaluate_action(kept, snapshot)
    removed = adapter.evaluate_action(gone, snapshot)
    refused = adapter.evaluate_action(replace(gone, request_id=str(uuid4()), target="https://wrong.example/x"), snapshot)

    assert adapter.store.purge_workload(gone.workload_id) >= 4
    for record_id in (removed.proposal_id, removed.action_id, removed.evidence_id, refused.proposal_id):
        assert adapter.store.get(record_id) is None
    assert adapter.store.get(survivor.action_id) is not None
    assert adapter.store.purge_workload(gone.workload_id) == 0
    assert adapter.evaluate_action(action(), snapshot).ok


def test_purge_of_named_decisions_touches_only_those_of_that_workload(tmp_path: Path):
    adapter = AlethicAdapter(tmp_path / "kernel.sqlite3")
    mine, other = action(), action()
    snapshot = PolicySnapshot(mine.policy_digest, mine.target, PUBLISH)
    old = adapter.evaluate_action(mine, snapshot)
    recent = adapter.evaluate_action(replace(mine, request_id=str(uuid4())), snapshot)
    foreign = adapter.evaluate_action(other, snapshot)

    # Another workload's decision is not deleted even when it is named.
    assert adapter.store.purge_decisions(mine.workload_id, [old.trace_id, foreign.trace_id]) == 3
    assert adapter.store.get(old.action_id) is None and adapter.store.get(old.evidence_id) is None
    assert adapter.store.get(recent.action_id) is not None
    assert adapter.store.get(foreign.action_id) is not None
    assert adapter.store.purge_decisions(mine.workload_id, []) == 0
    assert adapter.store.purge_decisions(mine.workload_id, [old.trace_id]) == 0
