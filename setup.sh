#!/usr/bin/env bash
set -e

echo "=== 1. Instalasi Mininet, Open vSwitch, dan Perkakas Jaringan ==="
sudo apt update
sudo apt install -y \
  mininet openvswitch-switch \
  hping3 iperf3 curl tshark sysstat \
  dnsmasq-base dnsutils nmap \
  software-properties-common

echo "=== 2. Instalasi Python 3.9 ==="
sudo add-apt-repository -y ppa:deadsnakes/ppa
sudo apt update
sudo apt install -y python3.9 python3.9-venv python3.9-dev

echo "=== 3. Setup Virtual Environment & Ryu 4.34 ==="
python3.9 -m venv ~/ryu-env
source ~/ryu-env/bin/activate
pip install --upgrade pip
pip install setuptools==58.2.0 pbr wheel
pip install --no-build-isolation -r requirements-lock.txt

echo "=== Selesai! Jalankan 'source ~/ryu-env/bin/activate' sebelum memulai. ==="
