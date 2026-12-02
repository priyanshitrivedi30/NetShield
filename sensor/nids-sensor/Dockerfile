FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
ENV TZ=UTC

# ── Step 1: base deps ──────────────────────────────────────────
RUN apt-get update && apt-get install -y --no-install-recommends \
    gnupg \
    curl \
    wget \
    ca-certificates \
    lsb-release \
    software-properties-common \
    && rm -rf /var/lib/apt/lists/*

# ── Step 2: Install all tools ──────────────────────────────────
RUN apt-get update && apt-get install -y --no-install-recommends \
    # IDS engine
    suricata \
    # Packet capture
    tshark \
    # On-demand port scanning
    nmap \
    # Network utilities
    netcat-openbsd \
    tcpreplay \
    iputils-ping \
    traceroute \
    dnsutils \
    # Python
    python3 \
    python3-pip \
    # System
    iproute2 \
    procps \
    && rm -rf /var/lib/apt/lists/*

# ── Step 3: Update Suricata rules (Emerging Threats community) ─
RUN suricata-update --no-merge 2>/dev/null || true

# ── Step 4: Copy configs ───────────────────────────────────────
COPY suricata.yaml /etc/suricata/suricata.yaml
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

VOLUME ["/var/log/suricata", "/captures"]

ENTRYPOINT ["/entrypoint.sh"]
