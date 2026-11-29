"""Real-guest trial: a signed Ubuntu cloud image under Guard, offline and mediated, with a TLS collector and a packet capture.

Disposable container only. The image and its signed checksums are mounted at /images.
"""
import hashlib, json, os, pwd, re, subprocess, threading, time
from pathlib import Path

GUARD = "/venv/bin/alethic-guard"
DAEMON = "/src/daemon/target/release/alethic-guardd"
GATEWAY = "/opt/guard-lab/alethic-guard-gateway"   # a copy under root-only directories, as an install has
DATA = Path("/var/lib/alethic-guard")
POLICIES = Path("/etc/alethic-guard/policies")
CONTROLLER = DATA / "controller"
IMAGE = "ubuntu-24.04-server-cloudimg-amd64.img"
OUT = Path(os.environ.get("GUARD_TRIAL_OUTPUT", "/tmp/trial")); OUT.mkdir(parents=True, exist_ok=True)
COLLECTOR6, OFFLINE4, OFFLINE6 = "2602:ff16::2", "198.18.0.2", "fd42:abcd::2"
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

def record(name, **detail):
    results.append({"check": name, "ok": True, **detail}); print("PASS", name, json.dumps(detail), flush=True)

def background(log, *command):
    return subprocess.Popen(command, stdout=open(log, "ab"), stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)

def wait_for(test, seconds, what):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if test(): return
        time.sleep(.2)
    raise AssertionError(f"timed out waiting for {what}")

# 1. the guest image is the one Canonical signed
sh("gpgv", "--keyring", "/usr/share/keyrings/ubuntu-cloudimage-keyring.gpg", "/images/SHA256SUMS.gpg", "/images/SHA256SUMS")
listed = next(line.split()[0] for line in Path("/images/SHA256SUMS").read_text().splitlines() if line.endswith("*" + IMAGE))
digest = hashlib.sha256()
with open(f"/images/{IMAGE}", "rb") as source:
    while block := source.read(1 << 20): digest.update(block)
assert digest.hexdigest() == listed, (digest.hexdigest(), listed)
record("guest_image_signature_and_checksum", image=IMAGE, sha256=listed)

# host setup: libvirt, accounts, directories
os.chmod("/dev/kvm", 0o666)
with open("/etc/libvirt/qemu.conf", "a") as f: f.write('\ncgroup_controllers = []\nnamespaces = []\n')
subprocess.run(["virtlogd", "-d"], check=True); subprocess.run(["libvirtd", "-d"], check=True)
wait_for(lambda: sh("virsh", "-c", "qemu:///system", "list", check=False).returncode == 0, 15, "libvirt")
sh("useradd", "--system", "--no-create-home", "alethic-guard-controller")
sh("groupadd", "--gid", "300000", "alethic-guard-broker", check=False)
for d in (DATA, DATA/"state", DATA/"images", DATA/"run", POLICIES, Path("/run/alethic-guard")):
    d.mkdir(parents=True, exist_ok=True); os.chmod(d, 0o755)
os.chmod(DATA/"state", 0o700)
CONTROLLER.mkdir(); os.chmod(CONTROLLER, 0o700)
user = pwd.getpwnam("alethic-guard-controller"); os.chown(CONTROLLER, user.pw_uid, user.pw_gid)
sh("cp", f"/images/{IMAGE}", str(DATA/"images/noble-lab.qcow2"))
for mode in ("offline", "broker"):
    sh("/src/guest/image/make-probe-input", f"/tmp/seed-{mode}", str(DATA/f"images/{mode}-probe.img"), mode)
for image in (DATA/"images").iterdir(): os.chmod(image, 0o444)

# an isolated namespace stands for everything outside the host; guard-observe is the only way to it
sh("ip", "netns", "add", "guard-collector")
sh("ip", "link", "add", "guard-observe", "type", "veth", "peer", "name", "collector0", "netns", "guard-collector")
ns = ("ip", "netns", "exec", "guard-collector")
for where, device, addresses in (((), "guard-observe", ("2602:ff16::1/64", "fd42:abcd::1/64", "198.18.0.1/24")),
                                 (ns, "collector0", (COLLECTOR6 + "/64", OFFLINE6 + "/64", OFFLINE4 + "/24"))):
    for address in addresses:
        sh(*where, "ip", "addr", "add", address, "dev", device, *(("nodad",) if ":" in address else ()))
    sh(*where, "ip", "link", "set", device, "up")
sh(*ns, "ip", "link", "set", "lo", "up")
with open("/etc/hosts", "a") as hosts: hosts.write(COLLECTOR6 + " collector.example" + chr(10))

# lab certificate authority and the TLS collector
tls = Path("/tmp/tls"); tls.mkdir()
sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
   "-subj", "/CN=guard lab CA", "-keyout", str(tls/"ca.key"), "-out", str(tls/"ca.pem"))
sh("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=collector.example",
   "-addext", "subjectAltName=DNS:collector.example", "-keyout", str(tls/"good.key"), "-out", str(tls/"good.csr"))
sh("openssl", "x509", "-req", "-in", str(tls/"good.csr"), "-CA", str(tls/"ca.pem"), "-CAkey", str(tls/"ca.key"), "-CAcreateserial",
   "-days", "2", "-copy_extensions", "copy", "-out", str(tls/"good.pem"))
sh("install", "-m", "0444", str(tls/"ca.pem"), "/etc/alethic-guard/lab-ca.pem")
receipts = OUT/"receipts"; receipts.mkdir()
collector = background(OUT/"collector.log", *ns, "/venv/bin/python", "/src/tests/lab/collector.py", "443",
                       str(tls/"good.pem"), str(tls/"good.key"), str(receipts), "--trace", str(OUT/"collector-trace.jsonl"))

# policies, collector configuration, controller, daemon
profiles = {}
for mode, example, flags in (("offline", "offline-research.yaml", ()), ("broker", "allowlisted-api.yaml", ("--mediated-api",))):
    name = re.search(r"^  name: (\S+)", Path(f"/src/policy/examples/{example}").read_text(), re.M).group(1)
    guard("profile", "compile", f"/src/policy/examples/{example}", *flags, "--output", str(POLICIES/f"{name}.json"))
    os.chmod(POLICIES/f"{name}.json", 0o444); profiles[mode] = name
target = json.loads((POLICIES/f"{profiles['broker']}.json").read_text())["spec"]["network"]["approved_broker_destinations"][0]
Path("/etc/alethic-guard/collector.json").write_text(json.dumps({
    "target": target, "addresses": [COLLECTOR6], "gateway": GATEWAY, "controller_socket": str(CONTROLLER/"controller.sock"),
    "controller_uid": user.pw_uid, "ca_file": "/etc/alethic-guard/lab-ca.pem", "release_evidence": None}))
os.chmod("/etc/alethic-guard/collector.json", 0o400)
controller = background("/tmp/controller.log", "setpriv", "--reuid", "alethic-guard-controller", "--regid", "alethic-guard-controller",
                        "--clear-groups", "/venv/bin/python", "-I", "-m", "alethic_guard.api",
                        str(CONTROLLER/"controller.sock"), str(CONTROLLER/"kernel.sqlite3"), str(POLICIES))
wait_for((CONTROLLER/"controller.sock").is_socket, 10, "controller")
daemon = background("/tmp/guardd.log", DAEMON, "--installed")
wait_for(lambda: sh(GUARD, "workload", "status", "00000000-0000-4000-8000-000000000000", check=False).returncode == 0, 15, "daemon")

def copy_serial(pty, log):
    """Copy the guest's serial port to a file until the VM is gone."""
    descriptor = os.open(pty, os.O_RDONLY | os.O_NOCTTY)
    with open(log, "ab", buffering=0) as output:
        while True:
            try:
                data = os.read(descriptor, 4096)
            except OSError:
                return
            if not data: return
            output.write(data)

def run_guest(mode, marker, capture_filter, seconds=260):
    """Boot the cloud image under Guard with the probe for this mode; return what was observed."""
    pcap = OUT/f"{mode}.pcap"
    capture = background(OUT/f"{mode}-pcap.log", "tcpdump", "-n", "-i", "guard-observe", "-U", "-w", str(pcap), capture_filter)
    time.sleep(1)
    if mode == "offline":   # positive control: the capture does see these addresses when the host uses them
        sh("ping", "-n", "-c", "1", "-W", "2", OFFLINE4); sh("ping", "-n", "-6", "-c", "1", "-W", "2", OFFLINE6)
    id = guard("workload", "create", "--profile", profiles[mode], "--image", "noble-lab.qcow2", "--input", f"{mode}-probe.img")["enrollment"]["id"]
    begin = time.monotonic()
    assert guard("workload", "start", id)["mode"] == "RUNNING"
    interfaces = sh("virsh", "-c", "qemu:///system", "domiflist", id).stdout
    (OUT/f"{mode}-domain.xml").write_text(sh("virsh", "-c", "qemu:///system", "dumpxml", id).stdout)
    console = OUT/f"{mode}-console.log"
    console.write_bytes(b"")
    serial = threading.Thread(target=copy_serial, args=(sh("virsh", "-c", "qemu:///system", "ttyconsole", id).stdout.strip(), console), daemon=True)
    serial.start()
    try:
        wait_for(lambda: console.exists() and marker.encode() in console.read_bytes(), seconds, f"{marker!r} on the guest console")
    except AssertionError:
        print(console.read_bytes()[-2500:].decode(errors="replace") if console.exists() else "no console output", flush=True)
        raise
    booted = round(time.monotonic() - begin, 1)
    assert guard("workload", "verify", id)["guest_network"] == "VERIFIED"
    guard("workload", "contain", id)
    assert guard("workload", "terminate", id)["shutdown"] == "VERIFIED"
    capture.terminate(); capture.wait()
    export = OUT/f"{mode}-evidence.jsonl"
    guard("evidence", "export", id, "--output", str(export))
    verified = guard("evidence", "verify", str(export), "--write-checkpoint", str(OUT/f"{mode}-head.json"))
    lines = [line.strip() for line in console.read_bytes().decode(errors="replace").splitlines() if "GUARD_" in line]
    packets = sh("tcpdump", "-n", "-r", str(pcap)).stdout.splitlines()
    journal = [(e["event_type"], e["result"]) for e in map(json.loads, export.read_text().splitlines())]
    assert [row for row in interfaces.splitlines()[2:] if row.strip()] == [], interfaces
    return {"id": id, "lines": lines, "packets": packets, "journal": journal, "events": verified["count"], "seconds": booted}

# 2. offline profile: a real guest, as root, finds no network device and reaches nothing
seen = run_guest("offline", "GUARD_PROBE complete", f"host {OFFLINE4} or host {OFFLINE6}")
first = next(line for line in seen["lines"] if "GUARD_PROBE uid=" in line)
last = next(line for line in seen["lines"] if "GUARD_PROBE complete" in line)
assert "uid=0 links=lo" in first and last.endswith("successful=[]"), seen["lines"]
# The host's own two pings, their replies and address resolution are all the capture may hold.
control = [p for p in seen["packets"] if "echo request" in p or "echo reply" in p]
others = [p for p in seen["packets"] if p not in control and "ARP, " not in p and "neighbor " not in p]
assert len(control) == 4 and not others, seen["packets"]
record("offline_guest_has_no_network", guest=first.split("GUARD_PROBE ")[1], blocked_attempts=len([l for l in seen["lines"] if " blocked " in l]),
       control_packets_seen=len(control), other_packets=len(others), journal_events=seen["events"], seconds_to_result=seen["seconds"])

# 3. mediated profile: the guest's only way out is the typed channel, and exactly one effect leaves the host
seen = run_guest("broker", "GUARD_BROKER replay", f"tcp port 443 and host {COLLECTOR6}")
said = dict(line.split("GUARD_BROKER ")[1].split(" ", 1) for line in seen["lines"] if "GUARD_BROKER " in line and "request_id=" not in line)
request_id = next(line.split("request_id=")[1] for line in seen["lines"] if "request_id=" in line)
assert said["forged_role"] == "DENIED" and said["forbidden_fixture"] == "DENIED" and said["allowed"] == "SUCCEEDED", said
stored = sorted(receipts.iterdir())
posts = [json.loads(line) for line in (OUT/"collector-trace.jsonl").read_text().splitlines()]
connections = [p for p in seen["packets"] if "Flags [S]," in p]
assert len(stored) == 1 and posts == [{"method": "POST", "path": "/v1/fixture"}] and len(connections) == 1, (stored, posts, connections)
receipt = json.loads(stored[0].read_text())
assert receipt["payload_sha256"] == hashlib.sha256(b'{"kind":"alethic-guard-synthetic","value":1}').hexdigest()
effects = [event for event in seen["journal"] if event[0].startswith(("EFFECT_", "GATEWAY_DENIED", "GOVERNANCE_", "PERMIT_"))]
assert ("EFFECT_SUCCEEDED", "SUCCEEDED") in effects and len([e for e in effects if e[0] == "EFFECT_STARTED"]) == 1, effects
record("mediated_guest_one_effect_over_tls", guest=said, request_id=request_id, collector_receipts=len(stored),
       http_requests=len(posts), tcp_connections_to_collector=len(connections), journal=effects, seconds_to_result=seen["seconds"])

daemon.terminate(); daemon.wait(); controller.terminate(); collector.terminate()
print("RESULT", json.dumps({"commit": os.environ.get("GUARD_COMMIT"), "kernel": os.uname().release, "output": str(OUT), "checks": results}))
