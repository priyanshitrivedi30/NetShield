FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive TZ=UTC

# Suricata (the IDS) plus nmap/curl so you can generate test attacks from inside this container.
RUN apt-get update && apt-get install -y --no-install-recommends \
        suricata nmap curl ca-certificates iproute2 \
    && rm -rf /var/lib/apt/lists/*

COPY suricata.yaml /etc/suricata/suricata.yaml
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
