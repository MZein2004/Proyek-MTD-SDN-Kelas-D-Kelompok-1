# Kerangka Makalah — Moving Target Defense Berbasis SDN (Random Host Mutation)

1. **Pendahuluan:** Keterbatasan pertahanan jaringan statis terhadap *reconnaissance* (`nmap`/`hping3`) dan konsep RHM pada arsitektur SDN.
2. **Desain Sistem & Topologi:** Arsitektur *1 Core + 6 Edge Switch + 18 Host*, mekanisme translasi vIP $\leftrightarrow$ rIP OpenFlow 1.3, dan pembaruan DNS dinamis (`dnsmasq`).
3. **Skenario Pengujian:** Perbandingan 3 mode (`Static`, `Fixed-Interval RHM`, dan `Adaptive RHM` berbasis deteksi *port/IP scan*).
4. **Hasil & Analisis:** Perbandingan tingkat keberhasilan pemindaian penyerang (*attacker discovery rate*), ketersediaan layanan klien sah (*service availability*), dan *overhead* latensi kontroler.
5. **Kesimpulan:** Efektivitas mutasi adaptif dalam menggagalkan pemetaan jaringan tanpa mengorbankan kualitas layanan pengguna sah.
