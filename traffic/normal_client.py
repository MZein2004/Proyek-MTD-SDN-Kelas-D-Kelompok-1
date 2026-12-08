#!/usr/bin/env python3
import csv
import os
import socket
import sys
import time
import urllib.request

DOMAIN = "server.mtd.local"
PORT = 8080

def run_client(duration_sec=60, interval_sec=1.0, out_csv="/tmp/normal_traffic.csv"):
    start = time.time()
    rows = []
    while time.time() - start < duration_sec:
        t0 = time.time()
        status = "FAIL"
        resolved_ip = "-"
        latency_ms = -1.0
        try:
            resolved_ip = socket.gethostbyname(DOMAIN)
            url = f"http://{resolved_ip}:{PORT}/"
            with urllib.request.urlopen(url, timeout=2.0) as resp:
                if resp.status == 200:
                    status = "OK"
            latency_ms = (time.time() - t0) * 1000.0
        except Exception:
            latency_ms = (time.time() - t0) * 1000.0

        rows.append([round(time.time() - start, 2), resolved_ip, status, round(latency_ms, 2)])
        time.sleep(interval_sec)

    out_dir = os.path.dirname(out_csv)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(out_csv, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["elapsed_s", "resolved_ip", "status", "latency_ms"])
        writer.writerows(rows)

if __name__ == "__main__":
    dur = int(sys.argv[1]) if len(sys.argv) > 1 else 60
    out = sys.argv[2] if len(sys.argv) > 2 else "/tmp/normal_traffic.csv"
    run_client(duration_sec=dur, out_csv=out)
