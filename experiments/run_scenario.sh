#!/usr/bin/env bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
cd "$PROJECT_ROOT"

MODE=${1:-adaptive} # static | fixed | adaptive
OUT_DIR="experiments/results_${MODE}"
mkdir -p "$OUT_DIR"

echo "=== Menjalankan Skenario Eksperimen: $MODE ==="
source ~/ryu-env/bin/activate
export PYTHONPATH="$PROJECT_ROOT"
export RHM_MODE="$MODE"

pkill -f "ryu-manager" 2>/dev/null || true

ryu-manager controller.rhm > "$OUT_DIR/controller.log" 2>&1 &
RYU_PID=$!
sleep 2

if ! kill -0 "$RYU_PID" 2>/dev/null; then
    echo "[ERROR] Kontroler Ryu gagal berjalan! Isi $OUT_DIR/controller.log:"
    cat "$OUT_DIR/controller.log"
    exit 1
fi

echo "Kontroler berjalan aktif (PID: $RYU_PID). Jalankan topologi di terminal terpisah dengan:"
echo "sudo python3 topology/topo.py"
echo "Tekan Enter setelah pengujian selesai untuk menghentikan kontroler..."
read -r

kill "$RYU_PID" 2>/dev/null || true
sudo mn -c
echo "Log tersimpan di $OUT_DIR"
