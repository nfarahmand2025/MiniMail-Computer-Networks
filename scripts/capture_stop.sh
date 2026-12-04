#!/usr/bin/env bash
set -euo pipefail
NAME="${1:-normal}"
mkdir -p results
docker compose exec -T mail-a pkill -INT tcpdump || true
sleep 1
docker cp minimail-mail-a:/tmp/capture.pcap "results/capture_${NAME}.pcap"
docker compose exec -T mail-a rm -f /tmp/capture.pcap
echo "Saved results/capture_${NAME}.pcap"
