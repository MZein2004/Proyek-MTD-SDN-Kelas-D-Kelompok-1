#!/usr/bin/env bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
cd "$PROJECT_ROOT"

MODE=${1:-adaptive} # static | fixed | adaptive
T_VAL=${2:-15}      # interval fixed (detik), default 15
OUT_DIR="experiments/results_${MODE}"
mkdir -p "$OUT_DIR"

echo "=== Menjalankan Skenario Eksperimen: $MODE (T=$T_VAL s) ==="
source ~/ryu-env/bin/activate
export PYTHONPATH="$PROJECT_ROOT"
export RHM_MODE="$MODE"
export RHM_T="$T_VAL"

pkill -f "ryu-manager" 2>/dev/null || true
pkill -f "pidstat" 2>/dev/null || true

ryu-manager controller.rhm > "$OUT_DIR/controller.log" 2>&1 &
RYU_PID=$!
sleep 2

if ! kill -0 "$RYU_PID" 2>/dev/null; then
    echo "[ERROR] Kontroler Ryu gagal berjalan! Isi $OUT_DIR/controller.log:"
    cat "$OUT_DIR/controller.log"
    exit 1
fi

pidstat -u -r -p "$RYU_PID" 1 > "$OUT_DIR/cpu.log" 2>&1 &
PIDSTAT_PID=$!

echo "Kontroler & pidstat aktif (PID Ryu: $RYU_PID)."
echo "Jalankan topologi di terminal terpisah dengan: sudo python3 topology/topo.py"
echo "Tekan Enter setelah pengujian selesai untuk menghentikan kontroler..."
read -r

kill "$PIDSTAT_PID" 2>/dev/null || true
kill "$RYU_PID" 2>/dev/null || true
sudo mn -c
echo "Semua log tersimpan di $OUT_DIR"
