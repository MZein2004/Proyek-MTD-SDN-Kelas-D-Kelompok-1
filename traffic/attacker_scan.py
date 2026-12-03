#!/usr/bin/env python3
import csv
import subprocess
import time
import sys

def run_scan(rounds=5, target_subnet="10.0.1.10-50", out_csv="/tmp/attacker_scan.csv"):
    rows = []
    for r in range(1, rounds + 1):
        t0 = time.time()
        cmd = ["nmap", "-sS", "-T4", "-p", "22,80,443,8080", "--open", target_subnet]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        elapsed = round(time.time() - t0, 2)
        discovered = sum(1 for line in proc.stdout.splitlines() if "Nmap scan report for" in line)
        rows.append([r, elapsed, discovered])
        time.sleep(2.0)

    with open(out_csv, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["round", "scan_duration_s", "hosts_discovered"])
        writer.writerows(rows)

if __name__ == "__main__":
    rnd = int(sys.argv[1]) if len(sys.argv) > 1 else 5
    out = sys.argv[2] if len(sys.argv) > 2 else "/tmp/attacker_scan.csv"
    run_scan(rounds=rnd, out_csv=out)
