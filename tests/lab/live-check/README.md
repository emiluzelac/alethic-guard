# Live check on real KVM

A quick check that a build of Guard works against real KVM, libvirt and QEMU, in a throwaway container on a KVM host. It installs nothing on the host. It is a development check for a change, and does not replace the [release qualification](../README.md): there is no real guest operating system, no TLS collector and no packet capture.

```sh
docker build -f tests/lab/live-check/Dockerfile -t guard-live-check .
run="docker run --rm --init --device /dev/kvm --cap-add SYS_ADMIN --cap-add NET_ADMIN \
  --security-opt apparmor=unconfined --security-opt seccomp=unconfined \
  --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
  --cpus 3 --memory 6g --pids-limit 2000 guard-live-check"
$run /venv/bin/python /lab.py     # lifecycle
$run /venv/bin/python /lab2.py    # mediated path
```

Each prints one `PASS` line per check and a final `RESULT` line with the commit and host kernel, and fails on the first check that does not hold. The container needs `SYS_ADMIN` and `NET_ADMIN` and runs without AppArmor and seccomp confinement, because libvirt and Guard's gateway sandbox create network namespaces and firewall rules inside it. Run it only on a host where that is acceptable.

`lifecycle.py` uses a firmware-only VM: start; a containment Guard starts by itself and its journal entry; `workload remove` and its overlay disks; `evidence purge` and its refusals; a killed daemon and the reconciliation on restart.

`mediated.py` runs the real daemon, gateway and controller. `gateway-wrapper` stands in for the guest: it becomes the real gateway process and a helper writes one guest request on the channel. There is no collector, so an admitted effect ends `FAILED`. It checks that the controller refuses when it has no installed policy and admits when it has; that a guest request queued behind a slow operator command (hashing a 1.2 GB image) is served; and that a purge also removes the controller's decision records.

Keep `--init`. Without it the script is process 1 of the container and never reaps the QEMU processes that libvirt leaves behind when a VM is destroyed. libvirt then waits on a process that has already exited, Guard's two- and three-second libvirt calls time out, containments are journaled `UNKNOWN`, and starts fail. That is a property of the container, not of Guard; it cost three wrong diagnoses on 2026-11-28.

First run: 2026-11-28, Ubuntu 24.04 userspace on Linux 7.0.0-42-generic, Intel KVM, libvirt 10.0.0, QEMU 8.2.2.
