#!/usr/bin/env python3
import csv
import os
import statistics

def summarize_normal(csv_path):
    if not os.path.exists(csv_path):
        return None
    with open(csv_path) as f:
        rows = list(csv.DictReader(f))
    total = len(rows)
    ok = sum(1 for r in rows if r["status"] == "OK")
    latencies = [float(r["latency_ms"]) for r in rows if r["status"] == "OK"]
    avg_lat = round(statistics.mean(latencies), 2) if latencies else 0.0
    availability = round((ok / total) * 100.0, 2) if total else 0.0
    return {"total": total, "ok": ok, "availability_pct": availability, "avg_latency_ms": avg_lat}

def summarize_attacker(csv_path):
    if not os.path.exists(csv_path):
        return None
    with open(csv_path) as f:
        rows = list(csv.DictReader(f))
    discovered = sum(int(r["hosts_discovered"]) for r in rows)
    return {"rounds": len(rows), "total_discovered": discovered}

if __name__ == "__main__":
    for mode in ("static", "fixed", "adaptive"):
        norm = summarize_normal(f"experiments/results_{mode}/normal_traffic.csv")
        att = summarize_attacker(f"experiments/results_{mode}/attacker_scan.csv")
        print(f"[{mode.upper()}] Normal={norm} | Attacker={att}")
