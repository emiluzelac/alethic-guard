"""Live check of the mediated path: real daemon, real gateway, real controller, real KVM VM. Disposable container only."""
import json, os, pwd, signal, sqlite3, subprocess, threading, time
from pathlib import Path

GUARD = "/venv/bin/alethic-guard"
DAEMON = "/src/daemon/target/release/alethic-guardd"
GATEWAY = "/src/gateway/target/release/alethic-guard-gateway"
DATA = Path("/var/lib/alethic-guard")
POLICIES = Path("/etc/alethic-guard/policies")
CONTROLLER = DATA / "controller"
RESULTS = Path("/tmp/guest-results.jsonl")
results = []

def sh(*args, check=True, **kw):
    return subprocess.run(args, check=check, text=True, capture_output=True, **kw)

def guard(*args, ok=True):
    r = sh(GUARD, *args, check=False)
    if ok and r.returncode != 0:
        raise AssertionError(f"{args}: {r.stderr.strip()} {r.stdout.strip()}\n--- guardd\n" + Path("/tmp/guardd.log").read_text()[-3000:])
    if not ok:
        assert r.returncode != 0, f"{args} unexpectedly succeeded: {r.stdout}"
        return r.stderr.strip()
    return json.loads(r.stdout)

def events(id):
    out = Path(f"/tmp/ev-{time.monotonic_ns()}.jsonl")
    guard("evidence", "export", id, "--output", str(out))
    return [json.loads(l) for l in out.read_text().splitlines()], out

def record(name, **detail):
    results.append({"check": name, "ok": True, **detail}); print("PASS", name, json.dumps(detail), flush=True)

def start_daemon():
    log = open("/tmp/guardd.log", "ab")
    p = subprocess.Popen([DAEMON, "--installed"], stderr=log, stdout=log)
    for _ in range(300):
        assert p.poll() is None, Path("/tmp/guardd.log").read_text()[-3000:]
        if sh(GUARD, "workload", "status", "00000000-0000-4000-8000-000000000000", check=False).returncode == 0: return p
        time.sleep(.05)
    raise RuntimeError("daemon did not start")

def start_controller(policies):
    sock = CONTROLLER / "controller.sock"
    log = open("/tmp/controller.log", "ab")
    p = subprocess.Popen(["setpriv", "--reuid", "alethic-guard-controller", "--regid", "alethic-guard-controller",
                          "--clear-groups", "/venv/bin/python", "-I", "-m", "alethic_guard.api",
                          str(sock), str(CONTROLLER / "kernel.sqlite3"), str(policies)], stderr=log, stdout=log)
    for _ in range(200):
        assert p.poll() is None, Path("/tmp/controller.log").read_text()[-2000:]
        if sock.is_socket(): time.sleep(.1); return p
        time.sleep(.05)
    raise RuntimeError("controller did not start")

def guest_reply(count, wait=45):
    for _ in range(int(wait / .1)):
        lines = RESULTS.read_text().splitlines() if RESULTS.exists() else []
        if len(lines) >= count: return json.loads(lines[count - 1])
        time.sleep(.1)
    raise AssertionError("no guest reply\n--- guardd\n" + Path("/tmp/guardd.log").read_text()[-3000:])

def launch():
    id = guard("workload", "create", "--profile", "broker-lab", "--image", "minimal.qcow2", "--input", "probe.img")["enrollment"]["id"]
    assert guard("workload", "start", id)["mode"] == "RUNNING"
    return id

# host setup
os.chmod("/dev/kvm", 0o666)
with open("/etc/libvirt/qemu.conf", "a") as f: f.write('\ncgroup_controllers = []\nnamespaces = []\n')
subprocess.run(["virtlogd", "-d"], check=True); subprocess.run(["libvirtd", "-d"], check=True)
for _ in range(100):
    if sh("virsh", "-c", "qemu:///system", "list", check=False).returncode == 0: break
    time.sleep(.1)
sh("useradd", "--system", "--no-create-home", "alethic-guard-controller")
sh("groupadd", "--gid", "300000", "alethic-guard-broker", check=False)
for d in (DATA, DATA/"state", DATA/"images", DATA/"run", POLICIES, Path("/run/alethic-guard"), Path("/etc/alethic-guard/empty-policies")):
    d.mkdir(parents=True, exist_ok=True); os.chmod(d, 0o755)
os.chmod(DATA/"state", 0o700)
CONTROLLER.mkdir(); os.chmod(CONTROLLER, 0o700)
user = pwd.getpwnam("alethic-guard-controller"); os.chown(CONTROLLER, user.pw_uid, user.pw_gid)
sh("qemu-img", "create", "-f", "qcow2", str(DATA/"images/minimal.qcow2"), "16M")
sh("truncate", "-s", "1M", str(DATA/"images/probe.img"))
sh("qemu-img", "create", "-f", "qcow2", "-o", "preallocation=full", str(DATA/"images/big.qcow2"), "1200M")
for name in ("minimal.qcow2", "probe.img", "big.qcow2"): os.chmod(DATA/"images"/name, 0o444)
sh("sync"); time.sleep(2)   # let the 3 GB write settle; host lookups timed out under it
policy = Path("/src/policy/examples/allowlisted-api.yaml").read_text().replace("name: allowlisted-api", "name: broker-lab")
assert "name: broker-lab" in policy
Path("/tmp/broker-lab.yaml").write_text(policy)
compiled = guard("profile", "compile", "/tmp/broker-lab.yaml", "--mediated-api", "--output", str(POLICIES/"broker-lab.json"))
os.chmod(POLICIES/"broker-lab.json", 0o444)
target = json.loads((POLICIES/"broker-lab.json").read_text())["spec"]["network"]["approved_broker_destinations"][0]
Path("/etc/alethic-guard/collector.json").write_text(json.dumps({
    "target": target, "addresses": ["2602:ff16::2"], "gateway": "/opt/guard-lab/gateway-wrapper",
    "controller_socket": str(CONTROLLER/"controller.sock"), "controller_uid": user.pw_uid, "ca_file": None,
    "release_evidence": None}))
os.chmod("/etc/alethic-guard/collector.json", 0o400)
with open("/etc/hosts", "a") as hosts: hosts.write("2602:ff16::2 collector.example" + chr(10))   # lab DNS for the collector name
# The resolver only returns IPv6 answers when the host has a global IPv6 address: a lab-only link, no collector behind it.
sh("ip", "link", "add", "lab0", "type", "dummy"); sh("ip", "-6", "addr", "add", "2602:ff16::1/64", "dev", "lab0"); sh("ip", "link", "set", "lab0", "up")
RESULTS.write_text(""); os.chmod(RESULTS, 0o666)
Path("/tmp/guest-go").write_text("")

# A. the controller, reading its own (empty) policy directory, refuses what the daemon asked for
controller = start_controller("/etc/alethic-guard/empty-policies")
daemon = start_daemon()
first = launch()
reply = guest_reply(1)
assert reply["reply"] == {"outcome": "DENIED"}, reply
types = [(e["event_type"], e["result"]) for e in events(first)[0]]
assert ("GOVERNANCE_DECISION", "DENIED") in types and not any(t == "PERMIT_ISSUED" for t, _ in types), types
record("controller_refuses_without_installed_policy", guest=reply["reply"], gateway_uid=reply["uid"])
guard("workload", "terminate", first); guard("workload", "release", first)

# B. with the installed policy the controller admits; the effect is admitted, then fails with no collector
controller.send_signal(signal.SIGTERM); controller.wait()
controller = start_controller(POLICIES)
second = launch()
reply = guest_reply(2)
types = [(e["event_type"], e["result"]) for e in events(second)[0]]
chain = [t for t in types if t[0] in ("GOVERNANCE_DECISION", "PERMIT_ISSUED", "EFFECT_STARTED", "EFFECT_FAILED", "EFFECT_UNKNOWN", "EFFECT_SUCCEEDED")]
assert chain == [("GOVERNANCE_DECISION", "GOVERNED_COMMITTED"), ("PERMIT_ISSUED", "ISSUED"),
                 ("EFFECT_STARTED", "ADMITTED"), ("EFFECT_FAILED", "FAILED")], (chain, reply)
assert reply["reply"] == {"outcome": "FAILED"}, reply
record("controller_admits_with_installed_policy", guest=reply["reply"], journal=[t for t, _ in chain])
unhindered = reply["seconds"]   # about 3 s: the gateway's wait for a collector that is not there
guard("workload", "terminate", second); guard("workload", "release", second)

# C. slow operator commands on one workload do not hold up another workload's gateway
def timed(label, *command):
    def run():
        begin = time.monotonic()
        timing[label + "_result"] = guard(*command)
        timing[label] = round(time.monotonic() - begin, 2)
    thread = threading.Thread(target=run); thread.start()
    return thread

def decided(id):
    return ("GOVERNANCE_DECISION", "GOVERNED_COMMITTED") in [(e["event_type"], e["result"]) for e in events(id)[0]]

timing = {}
os.unlink("/tmp/guest-go")
third = launch()
busy = timed("create", "workload", "create", "--profile", "broker-lab", "--image", "big.qcow2", "--input", "probe.img")
time.sleep(.4)
Path("/tmp/guest-go").write_text("")
during_create = guest_reply(3)
assert busy.is_alive() and decided(third), (during_create, timing)
busy.join()
big = timing["create_result"]["enrollment"]["id"]

os.unlink("/tmp/guest-go")
fourth = launch()
busy = timed("start", "workload", "start", big)
time.sleep(.4)
Path("/tmp/guest-go").write_text("")
during_start = guest_reply(4)
assert busy.is_alive() and decided(fourth), (during_start, timing)
busy.join()
assert timing["start_result"]["mode"] == "RUNNING", timing
guest_reply(5)   # the large workload's own guest
assert min(timing["create"], timing["start"]) > 3.2, timing   # otherwise this showed nothing
assert max(during_create["seconds"], during_start["seconds"]) < unhindered + .3, (during_create, during_start, unhindered)
record("gateway_served_during_slow_operator_commands", create_seconds=timing["create"], start_seconds=timing["start"],
       guest_waited_unhindered=unhindered,
       guest_waited_during_create=during_create["seconds"], guest_waited_during_start=during_start["seconds"])
for id in (third, big):
    guard("workload", "terminate", id); guard("workload", "release", id)

# D. the journal of a workload that is still running is shortened against an export
evs, exported = events(fourth)
head = guard("evidence", "verify", str(exported), "--write-checkpoint", "/tmp/head4.json")
purged = guard("evidence", "purge", fourth, "--export", str(exported))
assert purged["events_removed"] == len(evs) - 1 and purged["kept_from"] == evs[-1]["sequence"], purged
assert purged["controller_records_removed"] == 3, purged   # the one decision the deleted events referred to
rest, continued = events(fourth)
assert [e["sequence"] for e in rest] == [evs[-1]["sequence"], evs[-1]["sequence"] + 1], rest
assert rest[0]["event_hash"] == evs[-1]["event_hash"]
assert (rest[1]["event_type"], rest[1]["result"]) == ("JOURNAL_PURGED", f"BEFORE:{evs[-1]['sequence']}"), rest[1]
tied = guard("evidence", "verify", str(continued), "--checkpoint", "/tmp/head4.json")
assert (tied["coverage"], tied["first_sequence"]) == ("CHECKPOINT_PREFIX", evs[-1]["sequence"]), tied
assert guard("workload", "status", fourth)["mode"] == "RUNNING"
record("running_workload_journal_shortened", events_removed=purged["events_removed"], kept_from=purged["kept_from"],
       controller_records_removed=purged["controller_records_removed"],
       continuation=tied["coverage"])
guard("workload", "terminate", fourth); guard("workload", "release", fourth)

# E. removal and purge also clear the controller's decision records
guard("workload", "remove", second)
evs, exported = events(second)
guard("evidence", "verify", str(exported), "--write-checkpoint", "/tmp/head2.json")
purged = guard("evidence", "purge", second, "--checkpoint", "/tmp/head2.json")
assert purged["events_removed"] == len(evs) and purged["controller_records_removed"] >= 3, purged
record("purge_reaches_the_controller", **purged)

# F. a redemption whose gateway has stopped waiting is not admitted afterwards.
# strace holds the gateway back half a second before each call to the daemon,
# which leaves time to stop the daemon between the permit and its redemption.
os.unlink("/tmp/guest-go")
fifth = launch()
gateways = []
for process in Path("/proc").iterdir():
    try:
        if process.name.isdigit() and os.readlink(process / "exe") == GATEWAY: gateways.append(process.name)
    except OSError:
        pass
assert len(gateways) == 1, gateways
tracer = subprocess.Popen(["strace", "-f", "-qq", "-p", gateways[0], "-e", "trace=connect",
                           "-e", "inject=connect:delay_enter=500000", "-o", "/tmp/strace.log"])
time.sleep(1.5)
assert tracer.poll() is None, "strace could not attach to the gateway (the container needs SYS_PTRACE)"
journal = sqlite3.connect(str(DATA / "state/guard.sqlite3"), timeout=2)
Path("/tmp/guest-go").write_text("")
deadline = time.monotonic() + 15
while not journal.execute("SELECT 1 FROM events WHERE workload = ? AND body LIKE '%\"PERMIT_ISSUED\"%' LIMIT 1", (fifth,)).fetchall():
    assert time.monotonic() < deadline, "no permit was issued"
    time.sleep(.005)
journal.close()
daemon.send_signal(signal.SIGSTOP)   # the redemption arrives and waits; the gateway gives up after 8 s
time.sleep(9.2)                      # past that, and still inside the permit's 10 s
daemon.send_signal(signal.SIGCONT)
reply = guest_reply(6)
tracer.terminate(); tracer.wait()
types = [e["event_type"] for e in events(fifth)[0]]
assert "PERMIT_ISSUED" in types and not [t for t in types if t.startswith("EFFECT_")], types
assert reply["reply"] != {"outcome": "SUCCEEDED"} and reply["seconds"] > 8, reply
record("abandoned_redemption_not_admitted", guest=reply["reply"], guest_waited_seconds=reply["seconds"],
       journal=[t for t in types if t in ("GOVERNANCE_DECISION", "PERMIT_ISSUED") or t.startswith("EFFECT_")])
guard("workload", "terminate", fifth); guard("workload", "release", fifth)

daemon.send_signal(signal.SIGTERM); daemon.wait(); controller.send_signal(signal.SIGTERM)
print("RESULT", json.dumps({"commit": os.environ.get("GUARD_COMMIT"), "kernel": os.uname().release, "checks": results}))
