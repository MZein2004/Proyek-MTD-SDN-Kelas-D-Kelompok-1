#!/usr/bin/env python3
import csv
import os
import re
import shlex
import subprocess
import sys
import time


def run_scan(rounds=3, target_subnet="10.1.0.0/20", delay_sec=30, nmap_opt="-T4", out_csv="/tmp/attacker_scan.csv"):
    rows = []
    for r in range(1, rounds + 1):
        t0 = time.time()
        cmd = [
            "nmap",
            "-sn",
            "-n",
            *shlex.split(nmap_opt),
            "--max-retries",
            "0",
            target_subnet,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode:
            raise RuntimeError(f"nmap failed ({proc.returncode}): {proc.stderr.strip()}")
        t1 = time.time()
        elapsed = round(t1 - t0, 2)

        discovered_ips = re.findall(
            r"^Nmap scan report for (\d+\.\d+\.\d+\.\d+)$",
            proc.stdout,
            re.MULTILINE,
        )
        discovered_ips = sorted(set(discovered_ips))
        discovered_ips = [ip for ip in discovered_ips if ip != "10.1.15.253"]
        time.sleep(delay_sec)

        valid_count = 0
        for ip in discovered_ips:
            ping = subprocess.run(
                ["ping", "-c", "1", "-W", "1", ip],
                capture_output=True,
                text=True,
            )
            if ping.returncode == 0:
                valid_count += 1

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
    target = sys.argv[5] if len(sys.argv) > 5 else "10.1.0.0/20"
    run_scan(
        rounds=rnd,
        delay_sec=dly,
        nmap_opt=opt,
        target_subnet=target,
        out_csv=out,
    )
