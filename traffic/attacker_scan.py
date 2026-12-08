#!/usr/bin/env python3
import csv
import os
import subprocess
import sys
import time

def run_scan(rounds=5, target_subnet="10.0.0.15-20", out_csv="/tmp/attacker_scan.csv"):
    rows = []
    for r in range(1, rounds + 1):
        t0 = time.time()
        cmd = ["nmap", "-sS", "-T4", "-p", "8080", "--open", target_subnet]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        elapsed = round(time.time() - t0, 2)
        discovered = sum(1 for line in proc.stdout.splitlines() if "Nmap scan report for" in line)
        rows.append([r, elapsed, discovered])
        time.sleep(2.0)

    out_dir = os.path.dirname(out_csv)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(out_csv, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["round", "scan_duration_s", "hosts_discovered"])
        writer.writerows(rows)

if __name__ == "__main__":
    rnd = int(sys.argv[1]) if len(sys.argv) > 1 else 5
    out = sys.argv[2] if len(sys.argv) > 2 else "/tmp/attacker_scan.csv"
    run_scan(rounds=rnd, out_csv=out)
