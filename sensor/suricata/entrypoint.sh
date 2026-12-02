#!/bin/bash
set -e
IFACE="${IFACE:-eth0}"
echo "[suricata] Starting on interface: $IFACE"
suricata-update || echo "[suricata] Rule update failed – using cached rules"
exec suricata -c /etc/suricata/suricata.yaml -i "$IFACE" --pidfile /var/run/suricata.pid -v
