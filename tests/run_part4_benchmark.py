"""
Part 4 Benchmark Runner:
Transfers a 1 MiB (1,048,576 bytes) file from alice@a.test to bob@b.test,
verifies exact size and SHA-256 on bob@b.test, and appends one row to results/results.csv:
    file_bytes,duration_seconds,result
"""

import argparse
import csv
import os
import tempfile
import time
import uuid

from client.cli import MiniMailClient
from common.protocol import file_metadata

ONE_MIB = 1_048_576


def append_csv(path: str, file_bytes: int, duration: float, result: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    write_header = not os.path.exists(path) or os.path.getsize(path) == 0
    with open(path, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        if write_header:
            writer.writerow(["file_bytes", "duration_seconds", "result"])
        writer.writerow([file_bytes, f"{duration:.4f}", result])


def main() -> None:
    parser = argparse.ArgumentParser(description="Part 4 1 MiB transfer benchmark")
    parser.add_argument("--a-host", default="127.0.0.1")
    parser.add_argument("--a-port", type=int, default=2525)
    parser.add_argument("--b-host", default="127.0.0.1")
    parser.add_argument("--b-port", type=int, default=2526)
    parser.add_argument("--csv", default="results/results.csv")
    parser.add_argument("--label", default="normal")
    parser.add_argument("--runs", type=int, default=1)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="mm_bench_") as tmp:
        fpath = os.path.join(tmp, "test_1mib.bin")
        with open(fpath, "wb") as f:
            f.write(os.urandom(ONE_MIB))
        orig = file_metadata(fpath)
        print(f"[{args.label}] File: {orig['size']} bytes | sha256={orig['sha256']}")

        for i in range(1, args.runs + 1):
            ca = MiniMailClient(args.a_host, args.a_port, wait_timeout=90.0)
            cb = MiniMailClient(args.b_host, args.b_port, wait_timeout=90.0)
            mid = str(uuid.uuid4())
            started = time.perf_counter()
            result = "failure"
            try:
                assert ca.login("alice", "alice-pass")["code"] == 200
                resp, duration = ca.send_mail(
                    "bob@b.test", f"Part4 {args.label} #{i}", "1 MiB test", [fpath], msg_id=mid
                )
                if resp.get("code") == 200:
                    assert cb.login("bob", "bob-pass")["code"] == 200
                    fetched, saved = cb.fetch_mail(mid, download_dir=tmp)
                    if (
                        fetched.get("code") == 200
                        and len(saved) == 1
                        and file_metadata(saved[0])["size"] == orig["size"]
                        and file_metadata(saved[0])["sha256"] == orig["sha256"]
                    ):
                        result = "success"
                    else:
                        result = "hash_mismatch"
                else:
                    result = f"send_error_{resp.get('code')}"
            except Exception as exc:
                duration = time.perf_counter() - started
                result = f"error_{type(exc).__name__}"
                print(f"[{args.label}] Run #{i} error: {exc}")
            finally:
                ca.close()
                cb.close()

            append_csv(args.csv, ONE_MIB, duration, result)
            print(f"[{args.label}] Run #{i}: {ONE_MIB} bytes in {duration:.4f}s -> {result}")


if __name__ == "__main__":
    main()
