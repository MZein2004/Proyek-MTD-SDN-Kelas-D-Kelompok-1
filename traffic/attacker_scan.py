#!/usr/bin/env python3
import csv
import os
import re
import subprocess
import sys
import time
import urllib.request


def run_scan(rounds=3, target_subnet="10.1.0.0/20", delay_sec=30, nmap_opt="-T4", out_csv="/tmp/attacker_scan.csv"):
    rows = []
    for r in range(1, rounds + 1):
        t0 = time.time()
        cmd = ["nmap", "-sS", nmap_opt, "-p", "8080", "--open", "--min-rate", "800", target_subnet]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        t1 = time.time()
        elapsed = round(t1 - t0, 2)

        discovered_ips = re.findall(r"Nmap scan report for (?:[^\s]+ \()?(\d+\.\d+\.\d+\.\d+)\)?", proc.stdout)
        time.sleep(delay_sec)

        valid_count = 0
        for ip in discovered_ips:
            try:
                with urllib.request.urlopen(f"http://{ip}:8080/", timeout=1.5) as resp:
                    if resp.status == 200:
                        valid_count += 1
            except Exception:
                pass

        rows.append([r, round(t0, 3), round(t1, 3), elapsed, len(discovered_ips), valid_count, delay_sec])
        time.sleep(2.0)

    out_dir = os.path.dirname(out_csv)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(out_csv, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["round", "t_start", "t_end", "scan_duration_s", "hosts_discovered", "hosts_still_valid", "delay_sec"])
        writer.writerows(rows)


if __name__ == "__main__":
    rnd = int(sys.argv[1]) if len(sys.argv) > 1 else 3
    out = sys.argv[2] if len(sys.argv) > 2 else "/tmp/attacker_scan.csv"
    dly = int(sys.argv[3]) if len(sys.argv) > 3 else 30
    opt = sys.argv[4] if len(sys.argv) > 4 else "-T4"
    run_scan(rounds=rnd, delay_sec=dly, nmap_opt=opt, out_csv=out)
