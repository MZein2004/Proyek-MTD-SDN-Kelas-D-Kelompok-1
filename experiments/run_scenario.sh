#!/usr/bin/env bash
set -e

MODE=${1:-adaptive} # static | fixed | adaptive
OUT_DIR="experiments/results_${MODE}"
mkdir -p "$OUT_DIR"

echo "=== Menjalankan Skenario Eksperimen: $MODE ==="
source ~/ryu-env/bin/activate
export PYTHONPATH=$(pwd)
export RHM_MODE="$MODE"

ryu-manager controller/rhm.py > "$OUT_DIR/controller.log" 2>&1 &
RYU_PID=$!
sleep 2

echo "Kontroler berjalan (PID: $RYU_PID). Jalankan topologi di terminal terpisah dengan:"
echo "sudo python3 topology/topo.py"
echo "Tekan Enter setelah pengujian selesai untuk menghentikan kontroler..."
read -r

kill $RYU_PID 2>/dev/null || true
sudo mn -c
echo "Log tersimpan di $OUT_DIR"
