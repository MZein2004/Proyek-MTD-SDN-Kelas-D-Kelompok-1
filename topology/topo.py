#!/usr/bin/env python3
import os
from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import RemoteController, OVSKernelSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info

MTD_HOSTS_PATH = "/tmp/mtd_dns/hosts"
DNSMASQ_PID_PATH = "/tmp/mtd_dnsmasq.pid"

class MtdTreeTopo(Topo):
    """Topologi 1 Core Switch (s1), 6 Edge Switch (s2..s7), dan 18 Host (h1..h18)."""
    def build(self):
        core = self.addSwitch("s1", protocols="OpenFlow13")
        host_idx = 1
        for sw_num in range(2, 8):
            edge = self.addSwitch(f"s{sw_num}", protocols="OpenFlow13")
            self.addLink(core, edge)
            for _ in range(3):
                h_name = f"h{host_idx}"
                host = self.addHost(
                    h_name,
                    ip=f"10.0.0.{host_idx}/16",
                    mac=f"00:00:00:00:00:{host_idx:02x}"
                )
                self.addLink(edge, host)
                host_idx += 1

def configure_services(net: Mininet):
    """Menyiapkan server DNS internal (h16) dan server target HTTP (h18)."""
    h16 = net.get("h16")
    h18 = net.get("h18")

    # Buat /tmp/mtd_dns/hosts hanya jika belum dibuat oleh kontroler Ryu
    if not os.path.exists(MTD_HOSTS_PATH) or os.path.getsize(MTD_HOSTS_PATH) == 0:
        os.makedirs("/tmp/mtd_dns", exist_ok=True)
    if not os.path.exists(MTD_HOSTS_PATH) or os.path.getsize(MTD_HOSTS_PATH) == 0:
        with open(MTD_HOSTS_PATH, "w") as f:
                f.write("10.0.0.18 server.mtd.local\n")
    os.chmod(MTD_HOSTS_PATH, 0o666)

    # Hentikan instance dnsmasq sebelumnya jika ada
    h16.cmd(f"if [ -f {DNSMASQ_PID_PATH} ]; then kill $(cat {DNSMASQ_PID_PATH}) 2>/dev/null || true; fi")
    h16.cmd("pkill -f 'dnsmasq.*mtd_hosts' 2>/dev/null || true")

    # Jalankan dnsmasq dengan TTL 1 detik agar klien selalu mengambil vIP terbaru
    dns_cmd = (
        f"dnsmasq --no-daemon --no-resolv --no-hosts "
        f"--addn-hosts={MTD_HOSTS_PATH} "
        f"--pid-file={DNSMASQ_PID_PATH} "
        f"--local-ttl=1 --cache-size=0 "
        f"--listen-address=10.0.0.16 --bind-interfaces &"
    )
    h16.cmd(dns_cmd)

    # Arahkan seluruh host agar memakai DNS internal h16
    for h in net.hosts:
        h.cmd("echo 'nameserver 10.0.0.16' > /etc/resolv.conf")

    # Jalankan web server sederhana di h18 sebagai target layanan
    h18.cmd("pkill -f 'http.server 8080' 2>/dev/null || true")
    h18.cmd("python3 -m http.server 8080 >/tmp/h18_http.log 2>&1 &")
    info("*** Layanan DNS (h16, TTL=1s) dan HTTP Target (h18:8080) aktif.\n")

def run():
    setLogLevel("info")
    topo = MtdTreeTopo()
    net = Mininet(
        topo=topo,
        controller=lambda name: RemoteController(name, ip="127.0.0.1", port=6653),
        switch=OVSKernelSwitch,
        autoSetMacs=False
    )
    net.start()
    configure_services(net)
    CLI(net)
    net.stop()

if __name__ == "__main__":
    run()
