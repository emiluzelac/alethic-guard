"""Host-only governance RPC for guardd."""

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import socket
import struct
from uuid import UUID, uuid4

from alethic_guard.alethic_adapter import AlethicAdapter, InstalledPolicies, NormalizedAction

_MAX_FRAME = 16_384


def decide(adapter: AlethicAdapter, policies: InstalledPolicies, request: dict) -> dict:
    """Judge one daemon request against the policy installed on this host.

    The request carries the action alone. What the policy grants is read
    from the installed file here; a request that also describes its own
    policy is malformed.
    """
    if set(request) != {"action"}:
        raise ValueError("expected an action")
    action = NormalizedAction(**request["action"])
    return asdict(adapter.evaluate_action(action, policies.snapshot(action.policy_digest)))


def serve(path: Path, store: Path, policy_directory: Path) -> None:
    adapter = AlethicAdapter(store)
    policies = InstalledPolicies(policy_directory)
    session = str(uuid4())
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        if path.exists() and path.is_socket():
            path.unlink()
        listener.bind(str(path))
        path.chmod(0o600)
        listener.listen()
        while True:
            client, _ = listener.accept()
            with client:
                client.settimeout(2)
                credentials = client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                _, uid, _ = struct.unpack("3i", credentials)
                if uid != 0:
                    continue
                try:
                    with client.makefile("rb") as incoming:
                        frame = incoming.readline(_MAX_FRAME + 1)
                    if not frame.endswith(b"\n") or len(frame) > _MAX_FRAME:
                        continue
                    request = json.loads(frame)
                    if request == {"op": "ping"}:
                        result = {"ok": True, "session": session}
                    elif set(request) == {"op", "workload_id", "trace_ids"} and request["op"] == "purge":
                        # Sent by the daemon after it has purged the exported
                        # journal events that referred to these decisions of a
                        # workload that is still enrolled.
                        workload = str(UUID(request["workload_id"]))
                        traces = [str(UUID(trace)) for trace in request["trace_ids"]]
                        result = {"ok": True, "records_removed": adapter.store.purge_decisions(workload, traces)}
                    elif set(request) == {"op", "workload_id"} and request["op"] == "purge":
                        # Sent by the daemon (root; checked above) after it has
                        # purged the exported journal of a removed workload.
                        workload = str(UUID(request["workload_id"]))
                        result = {"ok": True, "records_removed": adapter.store.purge_workload(workload)}
                    else:
                        result = {**decide(adapter, policies, request), "session": session}
                    client.sendall(json.dumps(result).encode() + b"\n")
                except (ValueError, TypeError, KeyError, OSError):
                    # A malformed or interrupted exchange grants no authority.
                    continue


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("socket", type=Path)
    parser.add_argument("store", type=Path)
    parser.add_argument("policies", type=Path, help="directory of operator-installed compiled policies")
    args = parser.parse_args()
    serve(args.socket, args.store, args.policies)


if __name__ == "__main__":
    main()
