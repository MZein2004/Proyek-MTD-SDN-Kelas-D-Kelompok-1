#!/usr/bin/env python3
import csv
import os
import socket
import subprocess
import sys
import time

DOMAIN = "server.mtd.local"
PORT = 8080
EXPECTED_BYTES = 20971520  # 20 MB


def run_long_download(duration_sec=110, out_csv="/tmp/long_download.csv"):
    start = time.time()
    rows = []
    attempt = 0
    while time.time() - start < duration_sec:
        attempt += 1
        t0 = time.time()
        try:
            vip = socket.gethostbyname(DOMAIN)
            cmd = [
                "curl", "-s", "-o", "/dev/null",
                "--limit-rate", "200k", "-m", "150",
                "-w", "%{http_code}:%{size_download}",
                f"http://{vip}:{PORT}/big.bin"
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True)
            code_str, size_str = proc.stdout.strip().split(":")
            size_dl = int(size_str)
            status = "OK" if (code_str == "200" and size_dl >= EXPECTED_BYTES) else "FAIL"
        except Exception:
            vip, code_str, size_dl, status = "-", "000", 0, "FAIL"

        rows.append([attempt, vip, code_str, size_dl, status, round(time.time() - t0, 2)])
        if time.time() - start >= duration_sec:
            break

    out_dir = os.path.dirname(out_csv)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(out_csv, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["attempt", "resolved_ip", "http_code", "bytes_downloaded", "status", "duration_s"])
        writer.writerows(rows)


if __name__ == "__main__":
    dur = int(sys.argv[1]) if len(sys.argv) > 1 else 110
    out = sys.argv[2] if len(sys.argv) > 2 else "/tmp/long_download.csv"
    run_long_download(duration_sec=dur, out_csv=out)
