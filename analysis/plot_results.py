#!/usr/bin/env python3
import csv
import os
import re
import statistics


def analyze_mode(mode):
    base = f"experiments/results_{mode}"
    if not os.path.exists(base):
        return

    print("=" * 65)
    print(f"HASIL METRIK LENGKAP — MODE: {mode.upper()}")
    print("=" * 65)

    # 1. Ketersediaan Layanan & Latensi (DNS + HTTP)
    norm_f = f"{base}/normal_traffic.csv"
    if os.path.exists(norm_f):
        rows = list(csv.DictReader(open(norm_f)))
        ok = sum(1 for r in rows if r["status"] == "OK")
        lats = [float(r["latency_ms"]) for r in rows if r["status"] == "OK"]
        avail = (ok / len(rows) * 100.0) if rows else 0.0
        avg_lat = statistics.mean(lats) if lats else 0.0
        print(f"1. Ketersediaan Layanan   : {avail:.2f}% ({ok}/{len(rows)} OK)")
        print(f"2. Latensi DNS + HTTP     : {avg_lat:.2f} ms")

    # 2. Keutuhan Sesi Panjang (Unduhan 20 MB)
    dl_f = f"{base}/long_download.csv"
    if os.path.exists(dl_f):
        rows = list(csv.DictReader(open(dl_f)))
        ok = sum(1 for r in rows if r["status"] == "OK")
        pct = (ok / len(rows) * 100.0) if rows else 0.0
        print(f"3. Keutuhan Sesi Panjang  : {pct:.2f}% ({ok}/{len(rows)} unduhan 20MB utuh)")

    # 3. Pengintaian: P(ditemukan), P(valid), Laju r, & Waktu Mulai Scan
    att_f = f"{base}/attacker_scan.csv"
    scan_starts = []
    if os.path.exists(att_f):
        rows = list(csv.DictReader(open(att_f)))
        tot_found = sum(int(r["hosts_discovered"]) for r in rows)
        tot_valid = sum(int(r["hosts_still_valid"]) for r in rows)
        p_found = tot_found / len(rows) if rows else 0.0
        p_valid = (tot_valid / tot_found) if tot_found > 0 else 0.0
        rates = [240.0 / float(r["scan_duration_s"]) for r in rows if float(r["scan_duration_s"]) > 0]
        scan_starts = [float(r["t_start"]) for r in rows]
        print(f"4. P(ditemukan)           : {p_found:.3f} (rata-rata target ditemukan/sapuan)")
        print(f"5. P(valid setelah jeda)  : {p_valid:.3f} ({tot_valid}/{tot_found} masih valid)")
        print(f"   Laju Pemindaian (r)    : {statistics.mean(rates):.1f} IP/detik" if rates else "")

    # 4. Log Kontroler: Mutasi, Waktu Deteksi, Okupansi Flow
    ctrl_f = f"{base}/controller.log"
    if os.path.exists(ctrl_f):
        text = open(ctrl_f).read()
        muts = re.findall(r"MUTASI .*? durasi_ms=([\d.]+)", text)
        occs = [int(x) for x in re.findall(r"\[OCC\] dpid=\d+ active=(\d+)", text)]
        scans = [float(x) for x in re.findall(r"\[SCAN\] src=[\d.]+ t=([\d.]+)", text)]

        avg_mut_ms = statistics.mean([float(x) for x in muts]) if muts else 0.0
        avg_occ = statistics.mean(occs) if occs else 0.0
        max_occ = max(occs) if occs else 0
        print(f"6. Biaya Mutasi           : {len(muts)} kali mutasi (rata-rata {avg_mut_ms:.2f} ms)")
        print(f"7. Okupansi Tabel Flow    : rata-rata {avg_occ:.2f} entri/switch (maks {max_occ})")
        if scans and scan_starts:
            det_delay = max(0.0, scans[0] - scan_starts[0])
            print(f"8. Waktu Deteksi SCAN     : {det_delay:.3f} detik sejak pemindaian dimulai")
        else:
            print("8. Waktu Deteksi SCAN     : Tidak terpicu (normal untuk static/fixed/slow-scan)")

    # 5. CPU Kontroler
    cpu_f = f"{base}/cpu.log"
    if os.path.exists(cpu_f):
        cpu_vals = []
        for line in open(cpu_f):
            parts = line.split()
            if len(parts) >= 8 and parts[2].isdigit():
                try:
                    cpu_vals.append(float(parts[7].replace(",", ".")))
                except ValueError:
                    pass
        if cpu_vals:
            print(f"9. CPU Kontroler (Ryu)    : rata-rata {statistics.mean(cpu_vals):.2f}% (maks {max(cpu_vals):.2f}%)")
    print()


if __name__ == "__main__":
    for m in ("static", "fixed", "adaptive"):
        analyze_mode(m)
