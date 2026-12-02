FROM ubuntu:22.04
ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    suricata suricata-update curl \
    && rm -rf /var/lib/apt/lists/*

RUN suricata-update update-sources \
    && suricata-update enable-source et/open \
    && suricata-update || true

RUN mkdir -p /var/log/suricata && chmod 777 /var/log/suricata

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
