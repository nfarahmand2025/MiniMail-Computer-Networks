#!/usr/bin/env bash
set -euo pipefail

# One-command runner for Part 4 (DNS check + reference interop + normal vs 1% loss pcap & CSV)
mkdir -p results
rm -f results/results.csv

echo "=== 1. Verifying DNS with dig ==="
docker compose exec -T mail-a dig @10.0.0.10 -p 53 b.test MX +short
docker compose exec -T mail-a dig @10.0.0.10 -p 53 mail.b.test A +short

echo "=== 2. Running full Docker & Reference Server (c.test) interoperability tests ==="
PYTHONPATH=. python3 tests/test_docker_all.py

echo "=== 3. Normal network: 1 MiB transfer + capture_normal.pcap ==="
bash scripts/netem_off.sh
bash scripts/capture_start.sh
sleep 1
PYTHONPATH=. python3 tests/run_part4_benchmark.py --label normal --runs 1 --csv results/results.csv
sleep 1
bash scripts/capture_stop.sh normal

echo "=== 4. Packet loss (delay 10ms, loss 1%): 1 MiB transfer + capture_loss.pcap ==="
bash scripts/netem_on.sh
bash scripts/capture_start.sh
sleep 1
PYTHONPATH=. python3 tests/run_part4_benchmark.py --label loss_1pct --runs 1 --csv results/results.csv
sleep 1
bash scripts/capture_stop.sh loss
bash scripts/netem_off.sh

echo "=== 5. Exporting container logs ==="
docker compose logs nameserver > results/nameserver.log
docker compose logs mail-a > results/mail-a.log
docker compose logs mail-b > results/mail-b.log
docker compose logs reference > results/reference.log

echo "=== Finished! results/results.csv: ==="
cat results/results.csv
