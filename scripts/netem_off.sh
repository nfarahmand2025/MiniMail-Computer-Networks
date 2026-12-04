#!/usr/bin/env bash
set -euo pipefail
for svc in mail-a mail-b; do
  docker compose exec -T "$svc" tc qdisc del dev eth0 root || true
done
echo "netem removed from mail-a and mail-b."
