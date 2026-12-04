#!/usr/bin/env bash
set -euo pipefail
# Apply 10ms delay + 1% packet loss on egress of mail-a and mail-b (NOT reference)
for svc in mail-a mail-b; do
  docker compose exec -T "$svc" tc qdisc replace dev eth0 root netem delay 10ms loss 1%
done
echo "netem enabled (delay 10ms, loss 1%) on mail-a and mail-b."
