#!/bin/bash
set -e

IFACE="${IFACE:-eth0}"
DURATION="${CAPTURE_DURATION:-60}"
MAX_MB="${MAX_FILE_SIZE:-50}"

echo "[tshark] Starting rolling capture on $IFACE"
echo "[tshark] Rotation: every ${DURATION}s or ${MAX_MB}MB"

exec tshark \
    -i "$IFACE" \
    -b duration:"$DURATION" \
    -b filesize:"$((MAX_MB * 1024))" \
    -w /captures/capture.pcapng \
    -F pcapng \
    -q
