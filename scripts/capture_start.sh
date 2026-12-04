#!/usr/bin/env bash
set -euo pipefail
docker compose exec -d mail-a tcpdump -U -i eth0 -w /tmp/capture.pcap
echo "tcpdump started on mail-a (eth0)."
