from pathlib import Path
import json
import subprocess

from alethic_guard_cli import main


WORKLOAD = "6c9cf14a-8226-41ea-8fa6-311abf2f6b6d"


def test_workload_status_uses_local_daemon(tmp_path: Path):
    result = subprocess.run(
        ["alethic-guard", "--socket", str(tmp_path / "missing.sock"), "workload",
         "status", WORKLOAD],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 1
    assert "daemon" in result.stderr


def test_cutoff_reports_only_the_emergency_response(tmp_path, monkeypatch, capsys):
    calls = []

    def daemon_call(path, request, timeout):
        calls.append((path.name, request))
        return {"broker_cutoff": "VERIFIED", "admissions": "VERIFIED"}

    monkeypatch.setattr(main, "daemon_call", daemon_call)
    assert main.main(["--socket", str(tmp_path / "operator.sock"), "workload", "cutoff", WORKLOAD]) == 0
    assert calls == [("operator.sock.emergency", {"command": "cutoff", "id": WORKLOAD})]
    assert json.loads(capsys.readouterr().out) == {"broker_cutoff": "VERIFIED", "admissions": "VERIFIED"}


def test_terminate_runs_cleanup_when_emergency_socket_is_unavailable(tmp_path, monkeypatch, capsys):
    calls = []

    def daemon_call(path, request, timeout=None):
        calls.append((path.name, request["command"]))
        if path.name.endswith(".emergency"):
            raise ValueError("socket unavailable")
        return {"shutdown": "VERIFIED", "broker_cutoff": "VERIFIED", "admissions": "VERIFIED"}

    monkeypatch.setattr(main, "daemon_call", daemon_call)
    assert main.main(["--socket", str(tmp_path / "operator.sock"), "workload", "terminate", WORKLOAD]) == 0
    assert calls == [("operator.sock.emergency", "cutoff"), ("operator.sock", "terminate")]
    result = json.loads(capsys.readouterr().out)
    assert result["shutdown"] == "VERIFIED"
    assert result["emergency"] == {"broker_cutoff": "UNKNOWN", "error": "socket unavailable"}


def test_emergency_terminate_uses_only_the_emergency_socket(tmp_path, monkeypatch, capsys):
    calls = []

    def daemon_call(path, request, timeout):
        calls.append((path.name, request))
        return {"admissions": "VERIFIED", "broker_cutoff": "VERIFIED", "shutdown": "UNKNOWN"}

    monkeypatch.setattr(main, "daemon_call", daemon_call)
    result = main.main(["--socket", str(tmp_path / "operator.sock"), "workload",
                        "emergency-terminate", WORKLOAD])
    assert result == 1
    assert calls == [("operator.sock.emergency", {"command": "terminate", "id": WORKLOAD})]
    assert json.loads(capsys.readouterr().out)["shutdown"] == "UNKNOWN"


def test_purge_sends_the_checkpoint_head_and_refuses_another_workloads(tmp_path, monkeypatch, capsys):
    calls = []

    def daemon_call(path, request, timeout=None):
        calls.append(request)
        return {"id": WORKLOAD, "events_removed": 7, "controller_records_removed": None}

    monkeypatch.setattr(main, "daemon_call", daemon_call)
    checkpoint = tmp_path / "head.json"
    arguments = ["--socket", str(tmp_path / "operator.sock"), "evidence", "purge", WORKLOAD,
                 "--checkpoint", str(checkpoint)]

    checkpoint.write_text(json.dumps({"workload_id": "another", "sequence": 7, "event_hash": "sha256:h"}))
    assert main.main(arguments) == 1 and calls == []
    capsys.readouterr()

    checkpoint.write_text(json.dumps({"workload_id": WORKLOAD, "sequence": 7, "event_hash": "sha256:h"}))
    assert main.main(arguments) == 0
    assert calls == [{"command": "evidence_purge", "id": WORKLOAD, "sequence": 7, "event_hash": "sha256:h",
                      "first_sequence": None}]
    assert json.loads(capsys.readouterr().out) == {
        "id": WORKLOAD, "events_removed": 7, "controller_records_removed": None,
    }


def test_purge_from_an_export_says_where_the_export_starts(tmp_path, monkeypatch, capsys):
    import hashlib
    calls = []
    monkeypatch.setattr(main, "daemon_call", lambda path, request, timeout=None: calls.append(request) or {})
    events, prior = [], "sha256:" + "a" * 64
    for sequence in (4, 5):
        event = {"sequence": sequence, "workload_id": WORKLOAD, "prev_event_hash": prior, "event_hash": ""}
        prior = event["event_hash"] = "sha256:" + hashlib.sha256(
            json.dumps(event, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        events.append(event)
    export = tmp_path / "evidence.jsonl"
    export.write_text("".join(json.dumps(event) + "\n" for event in events))

    assert main.main(["--socket", str(tmp_path / "operator.sock"), "evidence", "purge", WORKLOAD,
                      "--export", str(export)]) == 0
    assert calls == [{"command": "evidence_purge", "id": WORKLOAD, "sequence": 5, "event_hash": prior,
                      "first_sequence": 4}]
