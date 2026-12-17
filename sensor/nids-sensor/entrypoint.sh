#!/bin/bash
set -e
IFACE="${IFACE:-eth0}"
mkdir -p /var/log/suricata
touch /var/log/suricata/eve.json

echo "[sensor] Starting Suricata (IDS mode, passive) on interface $IFACE"
# Foreground: if Suricata dies the container exits and Docker restarts it.
exec suricata -c /etc/suricata/suricata.yaml --af-packet="$IFACE"
