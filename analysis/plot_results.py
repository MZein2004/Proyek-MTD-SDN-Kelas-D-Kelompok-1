#!/usr/bin/env python3
import csv
import os
import re
import statistics
import sys

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
if CURRENT_DIR not in sys.path:
    sys.path.insert(0, CURRENT_DIR)

try:
    from mc_model import simulate as mc_simulate
    from mc_model import simulate_adaptive as mc_simulate_adaptive
except ImportError:
    mc_simulate = None
    mc_simulate_adaptive = None


def parse_pidstat_cpu(cpu_path):
    """Mengekstrak nilai %CPU dari keluaran pidstat (tahan format 24-jam maupun AM/PM)."""
    cpu_vals = []
    cpu_col_idx = None
    with open(cpu_path, encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.split()
            if not parts:
                continue
            if "%CPU" in parts:
                cpu_col_idx = parts.index("%CPU")
                continue
            if cpu_col_idx is not None and len(parts) > cpu_col_idx:
                if any(p.isdigit() for p in parts[1:4]):
                    try:
                        val = float(parts[cpu_col_idx].replace(",", "."))
                        cpu_vals.append(val)
                    except ValueError:
                        pass
    return cpu_vals


def analyze_folder(base_dir, label, mode_raw, pool_size=240, is_m8=False):
    if not os.path.exists(base_dir):
        return None

    metrics = {
        "mode": label,
        "mode_raw": mode_raw,
        "is_m8": is_m8,
        "avail": 0.0,
        "latency_ms": 0.0,
        "longdl_pct": 0.0,
        "p_found": 0.0,
        "p_valid": 0.0,
        "scan_rate": 0.0,
        "delay_sec": 30.0,
        "mut_count": 0,
        "mut_per_hour": 0.0,
        "mut_dur_ms": 0.0,
        "occ_avg": 0.0,
        "occ_max": 0,
        "det_delay": None,
        "cpu_avg": 0.0,
        "cpu_max": 0.0,
    }

    title_prefix = "SKENARIO M8 (TANPA SERANGAN)" if is_m8 else "SKENARIO SERANGAN (M1–M6)"
    print("=" * 68)
    print(f"{title_prefix} — MODE: {label}")
    print("=" * 68)

    # 1. Ketersediaan Layanan & Latensi (DNS + HTTP)
    norm_f = f"{base_dir}/normal_traffic.csv"
    if os.path.exists(norm_f):
        with open(norm_f, encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        ok = sum(1 for r in rows if r.get("status") == "OK")
        lats = [float(r["latency_ms"]) for r in rows if r.get("status") == "OK"]
        metrics["avail"] = (ok / len(rows) * 100.0) if rows else 0.0
        metrics["latency_ms"] = statistics.mean(lats) if lats else 0.0
        print(f"1. Ketersediaan Layanan   : {metrics['avail']:.2f}% ({ok}/{len(rows)} OK)")
        print(f"2. Latensi DNS + HTTP     : {metrics['latency_ms']:.2f} ms")

    # 2. Keutuhan Sesi Panjang (Unduhan 20 MB)
    dl_f = f"{base_dir}/long_download.csv"
    if os.path.exists(dl_f):
        with open(dl_f, encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        ok = sum(1 for r in rows if r.get("status") == "OK")
        metrics["longdl_pct"] = (ok / len(rows) * 100.0) if rows else 0.0
        print(f"3. Keutuhan Sesi Panjang  : {metrics['longdl_pct']:.2f}% ({ok}/{len(rows)} unduhan 20MB utuh)")
    else:
        print("3. Keutuhan Sesi Panjang  : (belum dijalankan / file long_download.csv belum ada)")

    # 3. Pengintaian (hanya untuk skenario serangan)
    att_f = f"{base_dir}/attacker_scan.csv"
    scan_starts = []
    if not is_m8 and os.path.exists(att_f):
        with open(att_f, encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        tot_found = sum(int(r["hosts_discovered"]) for r in rows)
        tot_valid = sum(int(r["hosts_still_valid"]) for r in rows)
        mutated_hosts = 17
        metrics["p_found"] = (
            tot_found / (len(rows) * mutated_hosts) if rows else 0.0
        )
        metrics["p_valid"] = (
            tot_valid / tot_found if tot_found > 0 else 0.0
        )
        rates = [
            float(pool_size) / float(r["scan_duration_s"])
            for r in rows if float(r["scan_duration_s"]) > 0
        ]
        metrics["scan_rate"] = statistics.mean(rates) if rates else 0.0
        if rows and "delay_sec" in rows[0]:
            metrics["delay_sec"] = float(rows[0]["delay_sec"])
        scan_starts = [float(r["t_start"]) for r in rows]

        print(f"4. P(ditemukan)           : {metrics['p_found']:.3f} (rata-rata target ditemukan/sapuan)")
        print(f"5. P(valid setelah jeda)  : {metrics['p_valid']:.3f} ({tot_valid}/{tot_found} masih valid)")
        if rates:
            print(f"   Laju Pemindaian (r)    : {metrics['scan_rate']:.1f} IP/detik")

    # 4. Log Kontroler: Mutasi, Waktu Deteksi, Okupansi Flow
    ctrl_f = f"{base_dir}/controller.log"
    if os.path.exists(ctrl_f):
        with open(ctrl_f, encoding="utf-8", errors="replace") as f:
            text = f.read()
        muts = re.findall(r"MUTASI .*? durasi_ms=([\d.]+)", text)
        mut_ts = [float(x) for x in re.findall(r"MUTASI .*? t=([\d.]+)", text)]
        occs = [int(x) for x in re.findall(r"\[OCC\] dpid=\d+ active=(\d+)", text)]
        occ_ts = [float(x) for x in re.findall(r"\[OCC\] dpid=\d+ active=\d+ t=([\d.]+)", text)]
        scans = [float(x) for x in re.findall(r"\[SCAN\] src=[\d.]+ t=([\d.]+)", text)]

        metrics["mut_count"] = len(muts)
        metrics["mut_dur_ms"] = statistics.mean([float(x) for x in muts]) if muts else 0.0
        metrics["occ_avg"] = statistics.mean(occs) if occs else 0.0
        metrics["occ_max"] = max(occs) if occs else 0

        # Estimasi durasi aktif eksperimen untuk menghitung mutasi/jam
        all_ts = mut_ts + occ_ts
        if len(all_ts) >= 2 and (max(all_ts) - min(all_ts)) > 5.0:
            dur_hours = (max(all_ts) - min(all_ts)) / 3600.0
            metrics["mut_per_hour"] = len(muts) / dur_hours
        else:
            metrics["mut_per_hour"] = float(len(muts)) * (3600.0 / 600.0 if is_m8 else 3600.0 / 110.0)

        idx_mut = "4" if is_m8 else "6"
        idx_occ = "5" if is_m8 else "7"
        print(
            f"{idx_mut}. Biaya Mutasi           : {metrics['mut_count']} kali "
            f"(~{metrics['mut_per_hour']:.1f}/jam, rata-rata {metrics['mut_dur_ms']:.2f} ms)"
        )
        print(f"{idx_occ}. Okupansi Tabel Flow    : rata-rata {metrics['occ_avg']:.2f} entri/switch (maks {metrics['occ_max']})")

        if not is_m8:
            if scans and scan_starts:
                relevant_scans = [s for s in scans if s >= scan_starts[0] - 2.0]
                first_scan = relevant_scans[0] if relevant_scans else scans[0]
                metrics["det_delay"] = max(0.0, first_scan - scan_starts[0])
                print(f"8. Waktu Deteksi SCAN     : {metrics['det_delay']:.3f} detik sejak pemindaian dimulai")
            else:
                print("8. Waktu Deteksi SCAN     : Tidak terpicu (normal untuk static/fixed/slow-scan)")

    # 5. CPU Kontroler
    cpu_f = f"{base_dir}/cpu.log"
    if os.path.exists(cpu_f):
        cpu_vals = parse_pidstat_cpu(cpu_f)
        if cpu_vals:
            metrics["cpu_avg"] = statistics.mean(cpu_vals)
            metrics["cpu_max"] = max(cpu_vals)
            idx_cpu = "6" if is_m8 else "9"
            print(f"{idx_cpu}. CPU Kontroler (Ryu)    : rata-rata {metrics['cpu_avg']:.2f}% (maks {metrics['cpu_max']:.2f}%)")
    print()
    return metrics


def generate_charts(attack_results, m8_results):
    try:
        import matplotlib.pyplot as plt
        import numpy as np
    except ImportError:
        print("[INFO] matplotlib belum terpasang; melewati pembuatan grafik PNG.")
        return

    # --- GRAFIK 1: Ringkasan 4 Metrik Skenario Serangan ---
    if attack_results:
        modes = [r["mode"] for r in attack_results]
        x = np.arange(len(modes))
        width = 0.35

        fig, axes = plt.subplots(2, 2, figsize=(11, 8))
        fig.suptitle("Evaluasi Moving Target Defense (RHM-SDN) — Skenario Serangan", fontsize=13, fontweight="bold")

        ax = axes[0, 0]
        ax.bar(x - width / 2, [r["p_found"] for r in attack_results], width, label="P(ditemukan)", color="#4C72B0")
        ax.bar(x + width / 2, [r["p_valid"] for r in attack_results], width, label="P(valid saat dipakai)", color="#DD8452")
        ax.set_title("Efektivitas Anti-Reconnaissance (Emulasi)")
        ax.set_xticks(x)
        ax.set_xticklabels(modes)
        ax.set_ylim(0, 1.15)
        ax.set_ylabel("Proporsi / Peluang")
        ax.legend()
        ax.grid(axis="y", linestyle="--", alpha=0.5)

        ax = axes[0, 1]
        bars = ax.bar(modes, [r["avail"] for r in attack_results], color="#55A868", width=0.5)
        ax.set_title("Ketersediaan Layanan Klien Sah (DNS + HTTP)")
        ax.set_ylim(0, 110)
        ax.set_ylabel("Ketersediaan (%)")
        ax.grid(axis="y", linestyle="--", alpha=0.5)
        for b in bars:
            ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.5, f"{b.get_height():.1f}%", ha="center", fontsize=9)

        ax = axes[1, 0]
        bars = ax.bar(modes, [r["mut_count"] for r in attack_results], color="#C44E52", width=0.5)
        ax.set_title("Biaya Kontrol: Total Mutasi Alamat IP")
        ax.set_ylabel("Jumlah Mutasi")
        ax.grid(axis="y", linestyle="--", alpha=0.5)
        for b in bars:
            ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 0.3, f"{int(b.get_height())}", ha="center", fontsize=9)

        ax = axes[1, 1]
        ax.bar(x - width / 2, [r["occ_avg"] for r in attack_results], width, label="Rata-rata Entri", color="#8172B3")
        ax.bar(x + width / 2, [r["occ_max"] for r in attack_results], width, label="Maksimum Entri", color="#937860")
        ax.set_title("Okupansi Tabel Flow OpenFlow per Switch")
        ax.set_xticks(x)
        ax.set_xticklabels(modes)
        ax.set_ylabel("Jumlah Flow Entries")
        ax.legend()
        ax.grid(axis="y", linestyle="--", alpha=0.5)

        plt.tight_layout(rect=[0, 0, 1, 0.95])
        out_summary = "experiments/summary_comparison.png"
        plt.savefig(out_summary, dpi=150)
        plt.close(fig)
        print(f"[OK] Grafik ringkasan serangan tersimpan di: {out_summary}")

    # --- GRAFIK 2: Validasi Model Monte Carlo vs Emulasi ---
    if attack_results and mc_simulate is not None:
        modes = [r["mode"] for r in attack_results]
        x = np.arange(len(modes))
        valid_rates = [r["scan_rate"] for r in attack_results if r["scan_rate"] > 0]
        avg_rate = statistics.mean(valid_rates) if valid_rates else 25.0
        delay_s = attack_results[0]["delay_sec"]
        t_fixed_env = float(os.getenv("RHM_T", 30.0))

        mode_to_T = {
            "static": float("inf"),
            "fixed": t_fixed_env,
            "adaptive": float(os.getenv("RHM_T_ALERT", 15.0)),
        }

        print("=" * 68)
        print(f"VALIDASI MODEL MONTE CARLO VS EMULASI (r={avg_rate:.1f} IP/s, delay={delay_s:.0f}s)")
        print("=" * 68)

        mc_pf_list, mc_pv_list = [], []
        emu_pf_list, emu_pv_list = [], []

        for r in attack_results:
            t_val = mode_to_T.get(r["mode_raw"], 30.0)
            if r["mode_raw"] == "adaptive" and mc_simulate_adaptive is not None:
                mc_pf, mc_pv = mc_simulate_adaptive(
                    N=4093,
                    H=17,
                    rate=avg_rate,
                    T_base=float(os.getenv("RHM_T_BASE", 300.0)),
                    T_alert=t_val,
                    alert_hold=60.0,
                    delay=delay_s,
                    runs=1000,
                    seed=42,
                )
            else:
                mc_pf, mc_pv = mc_simulate(
                    N=4093,
                    H=17,
                    rate=avg_rate,
                    T=t_val,
                    delay=delay_s,
                    runs=1000,
                    seed=42,
                )
            mc_pf_list.append(mc_pf)
            mc_pv_list.append(mc_pv)
            emu_pf_list.append(r["p_found"])
            emu_pv_list.append(r["p_valid"])
            diff_pv = abs(r["p_valid"] - mc_pv)
            print(
                f"{r['mode']:<8} (T={t_val:>5}): "
                f"Emulasi P(valid)={r['p_valid']:.3f} | MC P(valid)={mc_pv:.3f} | Selisih={diff_pv:.3f}"
            )

        t_sweep = [120, 60, 30, 15, 10]
        sweep_pf, sweep_pv = [], []
        for t_s in t_sweep:
            pf_s, pv_s = mc_simulate(N=4093, H=17, rate=max(avg_rate, 100.0), T=float(t_s), delay=delay_s, runs=500, seed=42)
            sweep_pf.append(pf_s)
            sweep_pv.append(pv_s)

        fig2, axes2 = plt.subplots(1, 2, figsize=(12, 4.8))
        fig2.suptitle("Validasi Model Analitis Monte Carlo vs Emulasi Mininet-Ryu", fontsize=13, fontweight="bold")

        ax_l = axes2[0]
        w = 0.2
        ax_l.bar(x - 1.5 * w, emu_pf_list, w, label="Emulasi P(ditemukan)", color="#4C72B0")
        ax_l.bar(x - 0.5 * w, mc_pf_list, w, label="Monte Carlo P(ditemukan)", color="#8FAADC", hatch="//")
        ax_l.bar(x + 0.5 * w, emu_pv_list, w, label="Emulasi P(valid)", color="#DD8452")
        ax_l.bar(x + 1.5 * w, mc_pv_list, w, label="Monte Carlo P(valid)", color="#F4B183", hatch="//")
        ax_l.set_title(f"Perbandingan Mode (N=4093, r≈{avg_rate:.0f} IP/s, Δ={delay_s:.0f}s)")
        ax_l.set_xticks(x)
        ax_l.set_xticklabels(modes)
        ax_l.set_ylim(0, 1.2)
        ax_l.set_ylabel("Peluang")
        ax_l.legend(fontsize=8)
        ax_l.grid(axis="y", linestyle="--", alpha=0.5)

        ax_r = axes2[1]
        ax_r.plot(t_sweep, sweep_pf, marker="o", linewidth=2, color="#4C72B0", label="MC P(ditemukan) — /20")
        ax_r.plot(t_sweep, sweep_pv, marker="s", linewidth=2, color="#C44E52", label="MC P(valid setelah Δ) — /20")
        ax_r.axhline(0.2, color="gray", linestyle=":", label="Batas target hipotesis RQ1 (0.2)")
        ax_r.set_title("Ekstrapolasi Monte Carlo Ruang VIP /20 (N=4093, H=17)")
        ax_r.set_xlabel("Periode Mutasi T (detik)")
        ax_r.set_ylabel("Peluang")
        ax_r.set_ylim(-0.05, 1.1)
        ax_r.invert_xaxis()
        ax_r.legend(fontsize=8)
        ax_r.grid(True, linestyle="--", alpha=0.5)

        plt.tight_layout(rect=[0, 0, 1, 0.93])
        out_mc = "experiments/mc_vs_emulation.png"
        plt.savefig(out_mc, dpi=150)
        plt.close(fig2)
        print(f"[OK] Grafik validasi Monte Carlo tersimpan di: {out_mc}")

    # --- GRAFIK 3: Biaya Murni Tanpa Serangan (Skenario M8 / RQ2) ---
    cost_source = m8_results if m8_results else attack_results
    if cost_source:
        c_modes = [r["mode"] for r in cost_source]
        cx = np.arange(len(c_modes))
        w = 0.35
        subtitle = "Skenario M8 (Tanpa Penyerang)" if m8_results else "Data Skenario Aktif (Jalankan M8 untuk Biaya Murni)"

        fig3, axes3 = plt.subplots(2, 2, figsize=(11, 8))
        fig3.suptitle(f"Analisis Biaya & Kualitas Layanan Pengguna Sah (RQ2) — {subtitle}", fontsize=12, fontweight="bold")

        # 1. CPU Kontroler Ryu (%CPU Rata-rata & Maksimum)
        ax = axes3[0, 0]
        ax.bar(cx - w / 2, [r["cpu_avg"] for r in cost_source], w, label="Rata-rata %CPU", color="#4C72B0")
        ax.bar(cx + w / 2, [r["cpu_max"] for r in cost_source], w, label="Maksimum %CPU", color="#C44E52")
        ax.set_title("Beban CPU Kontroler Ryu (pidstat)")
        ax.set_xticks(cx)
        ax.set_xticklabels(c_modes)
        ax.set_ylabel("Penggunaan CPU (%)")
        ax.legend()
        ax.grid(axis="y", linestyle="--", alpha=0.5)

        # 2. Keutuhan Sesi Panjang (20 MB) vs Ketersediaan Layanan
        ax = axes3[0, 1]
        ax.bar(cx - w / 2, [r["avail"] for r in cost_source], w, label="Ketersediaan Web (%)", color="#55A868")
        ax.bar(cx + w / 2, [r["longdl_pct"] for r in cost_source], w, label="Unduhan 20MB Utuh (%)", color="#8172B3")
        ax.axhline(95.0, color="gray", linestyle=":", label="Target Hipotesis RQ2 (95%)")
        ax.set_title("Keutuhan Sesi Panjang & Ketersediaan Layanan")
        ax.set_xticks(cx)
        ax.set_xticklabels(c_modes)
        ax.set_ylim(0, 115)
        ax.set_ylabel("Persentase Berhasil (%)")
        ax.legend(fontsize=8)
        ax.grid(axis="y", linestyle="--", alpha=0.5)

        # 3. Laju Mutasi per Jam
        ax = axes3[1, 0]
        bars = ax.bar(c_modes, [r["mut_per_hour"] for r in cost_source], color="#DD8452", width=0.5)
        ax.set_title("Frekuensi Mutasi Terproyeksi per Jam")
        ax.set_ylabel("Jumlah Mutasi / Jam")
        ax.grid(axis="y", linestyle="--", alpha=0.5)
        for b in bars:
            ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.0, f"{b.get_height():.1f}", ha="center", fontsize=9)

        # 4. Latensi Rata-rata DNS + HTTP (ms)
        ax = axes3[1, 1]
        bars = ax.bar(c_modes, [r["latency_ms"] for r in cost_source], color="#64B5CD", width=0.5)
        ax.set_title("Rerata Latensi Respons Klien Sah (DNS + HTTP)")
        ax.set_ylabel("Latensi (ms)")
        ax.grid(axis="y", linestyle="--", alpha=0.5)
        for b in bars:
            ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 0.5, f"{b.get_height():.2f} ms", ha="center", fontsize=9)

        plt.tight_layout(rect=[0, 0, 1, 0.95])
        out_m8 = "experiments/m8_cost_rq2.png"
        plt.savefig(out_m8, dpi=150)
        plt.close(fig3)
        print(f"[OK] Grafik biaya & sesi panjang (RQ2 / M8) tersimpan di: {out_m8}")


if __name__ == "__main__":
    attack_res = []
    for m in ("static", "fixed", "adaptive"):
        res = analyze_folder(f"experiments/results_{m}", m.upper(), m, is_m8=False)
        if res:
            attack_res.append(res)

    m8_res = []
    for m in ("static", "fixed", "adaptive"):
        res = analyze_folder(f"experiments/m8_{m}", m.upper(), m, is_m8=True)
        if res:
            m8_res.append(res)

    generate_charts(attack_res, m8_res)
