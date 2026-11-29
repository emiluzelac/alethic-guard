# Build from the repository root:  docker build -f tests/lab/live-check/Dockerfile -t guard-live-check .
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      libvirt-daemon-system libvirt-clients qemu-system-x86 qemu-utils acl python3-venv \
      iproute2 nftables ca-certificates curl build-essential pkg-config procps strace \
      cloud-image-utils tcpdump gpgv ubuntu-keyring openssl iputils-ping \
    && rm -rf /var/lib/apt/lists/*
RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain 1.85.0
COPY . /src
WORKDIR /src
RUN /root/.cargo/bin/cargo build --release --locked --manifest-path daemon/Cargo.toml \
 && /root/.cargo/bin/cargo build --release --locked --manifest-path gateway/Cargo.toml
RUN python3 -m venv /venv && /venv/bin/pip install -q '.[controller]'
RUN install -D -m 0755 tests/lab/live-check/gateway-wrapper /opt/guard-lab/gateway-wrapper \
 && install -m 0755 gateway/target/release/alethic-guard-gateway /opt/guard-lab/alethic-guard-gateway \
 && cp tests/lab/live-check/lifecycle.py /lab.py && cp tests/lab/live-check/mediated.py /lab2.py \
 && cp tests/lab/live-check/guest.py /guest.py
CMD ["sh", "-c", "/venv/bin/python /lab.py"]
