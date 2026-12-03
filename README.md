[readme_proyek_mtd_sdn.md](https://github.com/user-attachments/files/35774956/readme_proyek_mtd_sdn.md)
# MTD-SDN — Kelas D Kelompok 1 (Judul 7: Random Host Mutation / RHM)

Repositori proyek **Moving Target Defense (MTD) Berbasis SDN melalui Mutasi Alamat IP Acak (RHM)** menggunakan Mininet, Open vSwitch, dan Ryu Controller.

---

## 1. Rekomendasi VM Sebelum Memulai (Penting!)
* **Langsung unduh VM Ubuntu 22.04 LTS:** Jika mengambil file VM dari Google Drive mata kuliah/kelompok, **langsung unduh image Ubuntu 22.04 LTS**—jangan mengunduh VM Ubuntu 20.04 lalu melakukan *upgrade* manual. Mengunduh Ubuntu 20.04 akan membuat Anda mengunduh dua kali, memakan waktu lama saat *in-place upgrade*, serta memicu *error* jalur Python Mininet lama dan matinya *Shared Clipboard* VirtualBox.
* **Alokasi Resource VM:** Atur VM ke **4 vCPU, RAM 8 GB, dan Storage 50 GB** (minimal RAM 6 GB agar emulasi 18 host + 7 switch + layanan `dnsmasq` + skrip serangan berjalan lancar).

---

## 2. Struktur Direktori Proyek
* `mtd-sdn/` - Folder induk proyek untuk sub-folder dibawah. 
* `common/` — Modul pembantu (*helper*), pemetaan topologi, dan logika detektor pemindaian (*port/IP scan*).
* `controller/` — Aplikasi utama kontroler Ryu (`rhm.py`) untuk translasi vIP $\leftrightarrow$ IP asli, mutasi IP acak, dan pembaruan DNS dinamis.
* `topology/` — Skrip topologi kustom Mininet (`topo.py`: 1 *core switch* `s1`, 6 *edge switch* `s2`–`s7`, 18 host).
* `traffic/` — Skrip pembangkit trafik normal (HTTP/iperf) dan skrip penyerang (`nmap`/`hping3`).
* `analysis/` — Skrip pengolahan log pengujian dan pembuatan grafik evaluasi.
* `experiments/` — Skrip otomatisasi skenario pengujian (`static`, `fixed`, `adaptive`).
* `paper/` — Draf makalah dan aset gambar hasil eksperimen.

---

## 3. Cara Instalasi Environment

### Opsi A: Instalasi Otomatis via `setup.sh` (Direkomendasikan)
1. *Clone* repositori ini ke folder lokal `mtd-sdn` (ganti `<URL_REPO>` dengan URL repositori GitHub kelompok):
   ```bash
   git clone <URL_REPO> mtd-sdn
   cd mtd-sdn
   ```
2. Jalankan skrip otomatisasi instalasi:
   ```bash
   chmod +x setup.sh
   ./setup.sh
   ```
   *(Catatan: Jika di tengah proses muncul layar biru **`Configuring wireshark-common`** saat memasang `tshark`, pilih **`<No>`** lalu tekan **Enter**).*

### Opsi B: Instalasi Manual Langkah demi Langkah
Jika ingin memasang secara manual atau mengecek per tahap:

1. **Instal Mininet, Open vSwitch, dan Perkakas Jaringan:**
   ```bash
   sudo apt update && sudo apt install -y \
     mininet openvswitch-switch \
     hping3 iperf3 curl tshark sysstat \
     dnsmasq-base dnsutils nmap \
     software-properties-common
   ```
2. **Instal Python 3.9:**
   ```bash
   sudo add-apt-repository -y ppa:deadsnakes/ppa
   sudo apt update && sudo apt install -y python3.9 python3.9-venv python3.9-dev
   ```
3. **Buat Virtual Environment & Pasang Ryu 4.34:**
   ```bash
   python3.9 -m venv ~/ryu-env
   source ~/ryu-env/bin/activate
   pip install --upgrade pip
   pip install setuptools==58.2.0 pbr wheel
   pip install --no-build-isolation -r requirements-lock.txt
   ```

---

## 4. Verifikasi Environment (Sanity Check)
Setelah instalasi selesai, buka **2 terminal** secara berdampingan untuk memastikan Mininet, Open vSwitch, dan Ryu saling terhubung:

* **Terminal 1 (Jalankan Kontroler Ryu):**
  ```bash
  source ~/ryu-env/bin/activate
  ryu-manager ryu.app.simple_switch_13
  ```
* **Terminal 2 (Jalankan Topologi Uji Mininet):**
  ```bash
  sudo mn --controller=remote,ip=127.0.0.1,port=6653 --switch ovsk,protocols=OpenFlow13 --topo tree,depth=2,fanout=3
  ```
  Di dalam prompt `mininet>`, jalankan:
  ```text
  pingall
  ```
  **Kriteria berhasil:** Hasil menampilkan **`0% dropped (72/72 received)`**. Setelah selesai, ketik `exit`, bersihkan sisa interface virtual dengan `sudo mn -c`, lalu ambil **Snapshot VM Bersih** di VirtualBox/VMware sebelum mulai menjalankan eksperimen proyek.

---

## 5. Panduan Troubleshooting (Solusi Kendala Umum)

### 1. Error saat Instalasi Ryu (`AttributeError: ... get_script_args` atau `Multiple top-level packages discovered in a flat-layout`)
* **Penyebab:** Versi `setuptools` terbaru menolak struktur folder paket `ryu==4.34` dan `pip` memakai *build isolation* yang mengunduh `setuptools` terbaru secara otomatis.
* **Solusi:** Pastikan `(ryu-env)` aktif, turunkan `setuptools` ke `58.2.0`, pasang `pbr`, dan gunakan *flag* `--no-build-isolation`:
  ```bash
  source ~/ryu-env/bin/activate
  pip install setuptools==58.2.0 pbr wheel
  pip install --no-build-isolation -r requirements-lock.txt
  ```

### 2. Error `ModuleNotFoundError: No module named 'mininet'` saat Menjalankan `mn`
* **Penyebab:** Menggunakan VM hasil *upgrade* dari Ubuntu 20.04 sehingga biner `/usr/local/bin/mn` lama masih mengarah ke Python 3.8, bukan Python 3.10 bawaan Ubuntu 22.04.
* **Solusi:** Hapus sisa instalasi Mininet lama dan pasang ulang dari repositori Ubuntu 22.04:
  ```bash
  sudo rm -f /usr/local/bin/mn
  sudo rm -rf /usr/local/lib/python3.8/dist-packages/mininet*
  sudo apt update && sudo apt install -y --reinstall mininet openvswitch-switch
  ```

### 3. Shared Clipboard VirtualBox Mati (Tidak Bisa Copy-Paste Host $\leftrightarrow$ VM)
* **Penyebab:** Ubuntu 22.04 memakai sesi **Wayland** secara default atau modul kernel Guest Additions belum dikompilasi ulang untuk kernel Linux 5.15+.
* **Solusi:**
  1. **Ganti sesi login ke Xorg:** *Log Out* dari Ubuntu $\rightarrow$ klik nama user $\rightarrow$ klik ikon **roda gigi (⚙️)** di pojok kanan bawah $\rightarrow$ pilih **Ubuntu on Xorg** sebelum memasukkan kata sandi (cek dengan `echo $XDG_SESSION_TYPE`, hasilnya harus `x11`).
  2. **Kompilasi ulang VirtualBox Guest Additions:**
     ```bash
     sudo apt update && sudo apt install -y build-essential dkms linux-headers-$(uname -r)
     ```
     Pada menu atas VirtualBox klik **Devices $\rightarrow$ Insert Guest Additions CD Image...**, lalu jalankan:
     ```bash
     sudo mount /dev/cdrom /mnt
     sudo /mnt/VBoxLinuxAdditions.run
     sudo reboot
     ```
     *(Ketik `yes` jika muncul konfirmasi untuk menimpa versi lama).*
