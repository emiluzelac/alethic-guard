import hashlib
import json
from pathlib import Path

import pytest

from alethic_guard.evidence import verify_file


def _event(sequence, prior):
    event = {"sequence": sequence, "workload_id": "6c9cf14a-8226-41ea-8fa6-311abf2f6b6d",
             "event_type": "TEST_EVENT", "prev_event_hash": prior, "event_hash": ""}
    event["event_hash"] = "sha256:" + hashlib.sha256(json.dumps(event, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return event


def test_checkpoint_detects_truncation(tmp_path: Path):
    first = _event(1, "")
    second = _event(2, first["event_hash"])
    event_path = tmp_path / "evidence.jsonl"
    event_path.write_text(json.dumps(first) + "\n" + json.dumps(second) + "\n")
    checkpoint = verify_file(event_path).checkpoint
    event_path.write_text(json.dumps(first) + "\n")
    with pytest.raises(ValueError, match="checkpoint"):
        verify_file(event_path, checkpoint)
    assert verify_file(event_path).coverage == "UNANCHORED"


def test_local_chain_detects_modified_event(tmp_path: Path):
    first = _event(1, "")
    first["event_type"] = "CHANGED"
    event_path = tmp_path / "evidence.jsonl"
    event_path.write_text(json.dumps(first) + "\n")
    with pytest.raises(ValueError, match="hash"):
        verify_file(event_path)


def test_a_shortened_journal_verifies_and_ties_to_the_earlier_export(tmp_path: Path):
    events = [_event(1, "")]
    for sequence in range(2, 6):
        events.append(_event(sequence, events[-1]["event_hash"]))
    archive = tmp_path / "archive.jsonl"
    archive.write_text("".join(json.dumps(event) + "\n" for event in events[:3]))
    archived = verify_file(archive)
    assert (archived.first_sequence, archived.checkpoint["sequence"]) == (1, 3)

    # After a purge against that checkpoint the journal starts at its event.
    rest = tmp_path / "rest.jsonl"
    rest.write_text("".join(json.dumps(event) + "\n" for event in events[2:]))
    alone = verify_file(rest)
    assert (alone.count, alone.first_sequence, alone.coverage) == (3, 3, "UNANCHORED")
    assert alone.checkpoint["sequence"] == 5
    assert verify_file(rest, archived.checkpoint).coverage == "CHECKPOINT_PREFIX"

    # A different history before the cut is caught by the checkpoint, and a
    # gap after the first event by the chain itself.
    other = dict(archived.checkpoint, event_hash="sha256:" + "0" * 64)
    with pytest.raises(ValueError, match="checkpoint"):
        verify_file(rest, other)
    rest.write_text("".join(json.dumps(event) + "\n" for event in (events[2], events[4])))
    with pytest.raises(ValueError, match="sequence"):
        verify_file(rest)


def test_a_journal_that_claims_to_start_at_one_needs_an_empty_prior_hash(tmp_path: Path):
    path = tmp_path / "evidence.jsonl"
    path.write_text(json.dumps(_event(1, "sha256:" + "1" * 64)) + "\n")
    with pytest.raises(ValueError, match="prior hash"):
        verify_file(path)
    path.write_text(json.dumps(_event(2, "")) + "\n")
    with pytest.raises(ValueError, match="prior hash"):
        verify_file(path)
