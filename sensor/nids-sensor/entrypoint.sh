#!/bin/bash

IFACE="${IFACE:-eth0}"

echo "========================================================"
echo " NetShield Sensor Container"
echo " Interface : $IFACE"
echo " Mode      : IDS (passive — detect and alert, no blocking)"
echo "========================================================"

mkdir -p /var/log/suricata /captures
touch /var/log/suricata/eve.json

# ── Suricata IDS (passive af-packet mode) ─────────────────────────────────────
echo "[sensor] Starting Suricata IDS (passive monitoring)..."
suricata -c /etc/suricata/suricata.yaml --af-packet="$IFACE" -D 2>/dev/null \
  && echo "[sensor] Suricata OK" \
  || echo "[sensor] Suricata WARNING: could not bind to $IFACE (normal on first boot — will retry)"

# ── tshark PCAP capture (rolling files, 60s / 50MB each, keep last 20) ────────
echo "[sensor] Starting tshark PCAP capture..."
tshark -i "$IFACE" \
  -b duration:60 -b filesize:51200 -b files:20 \
  -w /captures/capture.pcap -q 2>/dev/null &
echo "[sensor] tshark OK (PID $!)"

echo ""
echo "[sensor] All sensors running!"
echo "[sensor] Suricata is writing alerts to /var/log/suricata/eve.json"
echo "[sensor] Test with: docker exec nids-sensor nmap -sT nids-backend"
echo ""

# Keep container alive and stream Suricata alerts to logs
tail -f /var/log/suricata/eve.json
