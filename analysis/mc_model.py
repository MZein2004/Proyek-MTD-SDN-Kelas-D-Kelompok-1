#!/usr/bin/env python3
import numpy as np


def simulate(N=239, H=17, rate=200.0, T=15.0, delay=30.0, runs=2000, seed=0):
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


if __name__ == '__main__':
    print("=== Simulasi Parameter Emulasi Proyek (N=239) ===")
    for T in [float('inf'), 60, 30, 15, 3]:
        pf, pv = simulate(N=239, H=17, rate=200.0, T=T, delay=2.0, runs=500)
        print(f"T={T:>5}: P(ditemukan)={pf:.3f}  P(valid saat dipakai)={pv:.3f}")

    print("\n=== Simulasi Ekstrapolasi Modul (/20, N=4093) ===")
    for T in [float('inf'), 120, 60, 30, 15]:
        pf, pv = simulate(N=4093, H=17, rate=200.0, T=T, delay=30.0, runs=500)
        print(f"T={T:>5}: P(ditemukan)={pf:.3f}  P(valid saat dipakai)={pv:.3f}")
