#!/usr/bin/env python3
import numpy as np


def simulate(N=4093, H=17, rate=200.0, T=15.0, delay=30.0, runs=2000, seed=0):
    """N alamat dipindai berurutan dengan laju rate/s; vIP H host diacak ulang setiap T detik
    (T = inf untuk statis); alamat temuan dipakai delay detik setelah pemindaian selesai."""
    rng = np.random.default_rng(seed)
    S = N / rate                                  # durasi satu sapuan
    t_scan = np.arange(N) / rate                  # waktu alamat ke-i dipindai
    found = valid = 0
    for _ in range(runs):
        t_mut = (
            np.arange(rng.uniform(0, T), S + delay, T)
            if np.isfinite(T)
            else np.empty(0)
        )                                         # jadwal mutasi dengan fase acak
        ep = np.searchsorted(t_mut, t_scan, side='right')     # epoch saat alamat i dipindai
        ep_use = np.searchsorted(t_mut, S + delay, side='right')
        pos = rng.integers(0, N, size=(len(t_mut) + 1, H))    # posisi host per epoch
        hit = pos[ep] == np.arange(N)[:, None]                # (N, H): alamat i memuat host h?
        first = np.where(hit.any(0), hit.argmax(0), -1)       # temuan pertama tiap host
        ok = first >= 0
        found += ok.sum()
        valid += (ep[first[ok]] == ep_use).sum()              # tidak ada mutasi sejak ditemukan
    return found / (runs * H), valid / (runs * H)


def simulate_adaptive(
    N=4093,
    H=17,
    rate=200.0,
    T_base=300.0,
    T_alert=15.0,
    alert_hold=60.0,
    delay=30.0,
    runs=2000,
    seed=0,
    max_targets=20,
):
    """Monte Carlo untuk mutasi adaptif: deteksi setelah max_targets tujuan unik,
    mutasi segera, lalu mutasi pada T_alert selama periode alert_hold."""
    rng = np.random.default_rng(seed)
    S = N / rate
    t_scan = np.arange(N) / rate
    found = valid = 0

    for _ in range(runs):
        detection = min(max_targets / rate, S)
        mut_phase = rng.uniform(0, T_base)
        base_mutations = np.arange(mut_phase, S + delay + T_base, T_base)
        alert_mutations = np.arange(
            detection,
            detection + alert_hold,
            T_alert,
        )
        t_mut = np.unique(np.concatenate((base_mutations, alert_mutations)))
        t_mut = t_mut[t_mut <= S + delay]

        ep = np.searchsorted(t_mut, t_scan, side="right")
        ep_use = np.searchsorted(t_mut, S + delay, side="right")
        pos = rng.integers(0, N, size=(len(t_mut) + 1, H))
        hit = pos[ep] == np.arange(N)[:, None]
        first = np.where(hit.any(0), hit.argmax(0), -1)
        ok = first >= 0
        found += ok.sum()
        valid += (ep[first[ok]] == ep_use).sum()

    return found / (runs * H), valid / (runs * H)


if __name__ == '__main__':
    print("=== Simulasi Parameter Modul (/20, N=4093) ===")
    for T in [float('inf'), 120, 60, 30, 15]:
        pf, pv = simulate(N=4093, H=17, rate=200.0, T=T, delay=30.0, runs=500)
        print(f"T={T:>5}: P(ditemukan)={pf:.3f}  P(valid saat dipakai)={pv:.3f}")

    pf, pv = simulate_adaptive(
        N=4093,
        H=17,
        rate=200.0,
        T_base=300.0,
        T_alert=15.0,
        alert_hold=60.0,
        delay=30.0,
        runs=500,
    )
    print(f"Adaptive: P(ditemukan)={pf:.3f}  P(valid saat dipakai)={pv:.3f}")
