# Konfigurasi Jaringan RHM (Random Host Mutation)
REAL_SUBNET = "10.0.0.0/24"
VIRTUAL_POOL = [f"10.0.1.{i}" for i in range(10, 250)]

# Pemetaan Host Utama
HOST_MAP = {
    f"h{i}": {
        "real_ip": f"10.0.0.{i}",
        "mac": f"00:00:00:00:00:{i:02x}",
        "edge_switch": ((i - 1) // 3) + 2,  # s2..s7 (masing-masing 3 host)
        "port": ((i - 1) % 3) + 1
    }
    for i in range(1, 19)
}

DNS_SERVER_IP = "10.0.0.16"
TARGET_SERVER_HOST = "h18"
TARGET_DOMAIN = "server.mtd.local"

# Interval Mutasi (detik)
FIXED_MUTATION_INTERVAL = 30.0
ADAPTIVE_MIN_INTERVAL = 15.0
ADAPTIVE_MAX_INTERVAL = 300.0
SCAN_THRESHOLD_PORTS = 20     # Jumlah IP/tujuan unik dalam jendela deteksi
SCAN_THRESHOLD_MISSES = 10    # Jumlah alamat kosong dalam jendela deteksi
SCAN_WINDOW_SEC = 10.0
