"""Live check of Guard's 2026-11-28 changes on real KVM. Disposable container only."""
import json, os, signal, subprocess, sys, time
from pathlib import Path

GUARD = "/venv/bin/alethic-guard"
DAEMON = "/src/daemon/target/release/alethic-guardd"
DATA = Path("/var/lib/alethic-guard")
results = []

def sh(*args, check=True, **kw):
    return subprocess.run(args, check=check, text=True, capture_output=True, **kw)

def guard(*args, ok=True):
    r = sh(GUARD, *args, check=False)
    if ok and r.returncode != 0:
        raise AssertionError(f"{args}: {r.stderr.strip()} {r.stdout.strip()}")
    if not ok:
        assert r.returncode != 0, f"{args} unexpectedly succeeded: {r.stdout}"
        return r.stderr.strip()
    return json.loads(r.stdout)

def qemu(id):
    out = []
    for p in Path("/proc").glob("[0-9]*/cmdline"):
        try: a = p.read_bytes().split(b"\0")
        except OSError: continue
        if a[0].endswith(b"qemu-system-x86_64") and id.encode() in b" ".join(a): out.append(p.parent.name)
    return out

def events(id):
    out = Path(f"/tmp/ev-{time.monotonic_ns()}.jsonl")
    guard("evidence", "export", id, "--output", str(out))
    return [json.loads(l) for l in out.read_text().splitlines()], out

def record(name, **detail):
    results.append({"check": name, "ok": True, **detail}); print("PASS", name, json.dumps(detail), flush=True)

def start_daemon():
    log = open("/tmp/guardd.log", "ab")
    p = subprocess.Popen([str(DAEMON)], stderr=log, stdout=log)
    for _ in range(300):
        assert p.poll() is None, Path("/tmp/guardd.log").read_text()[-2000:]
        # A killed daemon leaves its socket file behind: wait for an answer.
        if sh(GUARD, "workload", "status", "00000000-0000-4000-8000-000000000000", check=False).returncode == 0: return p
        time.sleep(.05)
    raise RuntimeError("daemon did not start")

# host setup
os.chmod("/dev/kvm", 0o666)
for conf, lines in (("/etc/libvirt/qemu.conf", ['cgroup_controllers = []', 'namespaces = []']),):
    with open(conf, "a") as f: f.write("\n" + "\n".join(lines) + "\n")
subprocess.run(["virtlogd", "-d"], check=True)
subprocess.run(["libvirtd", "-d"], check=True)
for _ in range(100):
    if sh("virsh", "-c", "qemu:///system", "list", check=False).returncode == 0: break
    time.sleep(.1)
print(sh("virsh", "-c", "qemu:///system", "version").stdout.strip(), flush=True)
print("kernel", os.uname().release, "kvm", os.path.exists("/dev/kvm"), flush=True)
for d in (DATA, DATA/"state", DATA/"images", DATA/"run", Path("/etc/alethic-guard/policies"), Path("/run/alethic-guard")):
    d.mkdir(parents=True, exist_ok=True); os.chmod(d, 0o755)
os.chmod(DATA/"state", 0o700)
sh("qemu-img", "create", "-f", "qcow2", str(DATA/"images/minimal.qcow2"), "16M")
os.chmod(DATA/"images/minimal.qcow2", 0o444)
policy = Path("/src/policy/examples/offline-research.yaml").read_text()
a = "    inputs:\n      - path: /data/approved\n        access: read_only\n"
assert a in policy
Path("/tmp/offline.yaml").write_text(policy.replace(a, "    inputs: []\n"))
guard("profile", "compile", "/tmp/offline.yaml", "--output", "/etc/alethic-guard/policies/offline-research.json")
os.chmod("/etc/alethic-guard/policies/offline-research.json", 0o444)
daemon = start_daemon()

# 1. ordinary lifecycle on real KVM
id = guard("workload", "create", "--profile", "offline-research", "--image", "minimal.qcow2")["enrollment"]["id"]
assert guard("workload", "start", id)["mode"] == "RUNNING" and qemu(id)
assert "VERIFIED" in json.dumps(guard("workload", "verify", id))
record("start_real_kvm_vm", qemu_pids=len(qemu(id)))

# 2. a containment nobody asked for is journaled with its cause
guard("workload", "pause", id)
sh("virsh", "-c", "qemu:///system", "resume", id)      # the VM now disagrees with its record
error = guard("workload", "resume", id, ok=False)
assert not qemu(id), "VM survived automatic containment"
auto = [e for e in events(id)[0] if e["event_type"] == "AUTOMATIC_CONTAINMENT"]
assert len(auto) == 1 and auto[0]["result"] == "RESUME_UNVERIFIED:VERIFIED", auto
record("automatic_containment_journaled", result=auto[0]["result"], operator_error=error)

# 3. second launch, then removal deletes every overlay and keeps the journal
guard("workload", "release", id)
assert guard("workload", "start", id)["generation"] == 2
refused = guard("workload", "remove", id, ok=False)
guard("workload", "terminate", id)
refused2 = guard("workload", "remove", id, ok=False)
guard("workload", "release", id)
before = sorted(p.name for p in (DATA/"run").glob(f"{id}-*.qcow2"))
other = guard("workload", "create", "--profile", "offline-research", "--image", "minimal.qcow2")["enrollment"]["id"]
guard("workload", "start", other)
removed = guard("workload", "remove", id)
after = sorted(p.name for p in (DATA/"run").glob(f"{id}-*.qcow2"))
assert len(before) == 2 and after == [] and removed["overlays_removed"] == 2, (before, after, removed)
assert list((DATA/"run").glob(f"{other}-*.qcow2")) and qemu(other), "another workload's disk or VM was touched"
assert guard("workload", "status", id)["mode"] == "UNMANAGED"
assert "unmanaged" in guard("workload", "start", id, ok=False)
record("remove_deletes_only_its_overlays", overlays_before=before, refused_while_running=refused, refused_before_release=refused2)

# 4. journal survives removal, verifies, and is purged only against its head
evs, exported = events(id)
assert evs[-1]["event_type"] == "WORKLOAD_REMOVED"
verification = guard("evidence", "verify", str(exported), "--write-checkpoint", "/tmp/head.json")
head = json.loads(Path("/tmp/head.json").read_text())
stale = dict(head, sequence=head["sequence"] - 1, event_hash=evs[-2]["event_hash"])
Path("/tmp/stale.json").write_text(json.dumps(stale))
refused = guard("evidence", "purge", id, "--checkpoint", "/tmp/stale.json", ok=False)
live_evs, live_file = events(other)
guard("evidence", "verify", str(live_file), "--write-checkpoint", "/tmp/live-head.json")
# An enrolled workload's journal is shortened, never emptied: the named event stays.
needs_export = guard("evidence", "purge", other, "--checkpoint", "/tmp/live-head.json", ok=False)
beheaded = Path("/tmp/beheaded.jsonl"); beheaded.write_text("".join(live_file.read_text().splitlines(True)[1:]))
refused_beheaded = guard("evidence", "purge", other, "--export", str(beheaded), ok=False)
assert len(events(other)[0]) == len(live_evs)
shortened = guard("evidence", "purge", other, "--export", str(live_file))
assert shortened["events_removed"] == len(live_evs) - 1 and shortened["kept_from"] == live_evs[-1]["sequence"], shortened
Path("/tmp/forged.json").write_text(json.dumps(dict(json.loads(Path("/tmp/live-head.json").read_text()), event_hash="sha256:" + "0" * 64)))
refused_live = guard("evidence", "purge", other, "--checkpoint", "/tmp/forged.json", ok=False)
purged = guard("evidence", "purge", id, "--checkpoint", "/tmp/head.json")
assert purged["events_removed"] == len(evs) and purged["controller_records_removed"] is None, purged
gone = guard("evidence", "export", id, "--output", "/tmp/gone.jsonl", ok=False)
assert [e["sequence"] for e in events(other)[0]][0] == live_evs[-1]["sequence"]
record("purge_whole_journal_against_head", events=len(evs), coverage=verification["coverage"],
       refused_stale_checkpoint=refused, enrolled_kept_from=shortened["kept_from"], refused_forged_checkpoint=refused_live, refused_checkpoint_alone=needs_export,
       refused_export_without_its_beginning=refused_beheaded, after=gone)

# 5. daemon killed with a VM running: restart contains it and says why
daemon.send_signal(signal.SIGKILL); daemon.wait()
assert qemu(other), "VM should outlive the daemon"
daemon = start_daemon()
assert not qemu(other)
status = guard("workload", "status", other)["mode"]
auto = [e["result"] for e in events(other)[0] if e["event_type"] == "AUTOMATIC_CONTAINMENT"]
assert status == "TERMINATED" and auto == ["STARTUP_RECONCILIATION:VERIFIED"], (status, auto)
daemon.send_signal(signal.SIGTERM); daemon.wait(); daemon = start_daemon()
auto2 = [e["result"] for e in events(other)[0] if e["event_type"] == "AUTOMATIC_CONTAINMENT"]
assert auto2 == auto, "an already terminated workload was journaled again on restart"
record("restart_reconciliation_journaled_once", mode=status, result=auto[0])

guard("workload", "release", other); guard("workload", "remove", other)
daemon.send_signal(signal.SIGTERM); daemon.wait()
print("RESULT", json.dumps({"commit": os.environ.get("GUARD_COMMIT"),
                            "kernel": os.uname().release, "checks": results}))
