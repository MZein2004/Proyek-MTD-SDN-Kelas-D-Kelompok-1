import time
from collections import defaultdict
from common.config import SCAN_THRESHOLD_PORTS, SCAN_WINDOW_SEC

class ScanDetector:
    """Mendeteksi aktivitas reconnaissance (port/IP scan) untuk mode RHM Adaptif."""
    def __init__(self):
        self.events = defaultdict(list)  # src_ip -> list of (timestamp, dst_target)

    def record_probe(self, src_ip: str, dst_target: str) -> bool:
        now = time.time()
        self.events[src_ip].append((now, dst_target))
        # Bersihkan event di luar jendela waktu
        self.events[src_ip] = [
            (ts, tgt) for ts, tgt in self.events[src_ip]
            if now - ts <= SCAN_WINDOW_SEC
        ]
        unique_targets = {tgt for _, tgt in self.events[src_ip]}
        return len(unique_targets) >= SCAN_THRESHOLD_PORTS
