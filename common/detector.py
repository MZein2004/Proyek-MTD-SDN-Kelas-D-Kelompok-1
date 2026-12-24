import time
from collections import defaultdict
from common.config import (
    SCAN_THRESHOLD_PORTS,
    SCAN_THRESHOLD_MISSES,
    SCAN_WINDOW_SEC,
)

class ScanDetector:
    """Mendeteksi aktivitas reconnaissance (port/IP scan) untuk mode RHM Adaptif."""
    def __init__(
        self,
        window=SCAN_WINDOW_SEC,
        max_targets=SCAN_THRESHOLD_PORTS,
        max_misses=SCAN_THRESHOLD_MISSES,
    ):
        self.window = window
        self.max_targets = max_targets
        self.max_misses = max_misses
        self.events = defaultdict(list)  # src_ip -> list of (timestamp, dst_target, miss)

    def record_probe(self, src_ip: str, dst_target: str, miss: bool = False) -> bool:
        now = time.time()
        self.events[src_ip].append((now, dst_target, miss))
        # Bersihkan event di luar jendela waktu
        self.events[src_ip] = [
            (ts, tgt, missed) for ts, tgt, missed in self.events[src_ip]
            if now - ts <= self.window
        ]
        unique_targets = {tgt for _, tgt, _ in self.events[src_ip]}
        misses = sum(1 for _, _, missed in self.events[src_ip] if missed)
        return (
            len(unique_targets) >= self.max_targets
            or misses >= self.max_misses
        )
