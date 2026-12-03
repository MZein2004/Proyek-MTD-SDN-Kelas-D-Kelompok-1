#!/usr/bin/env python3
from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import RemoteController, OVSKernelSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info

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

    # Konfigurasi hosts DNS lokal di h16
    with open("/tmp/mtd_hosts", "w") as f:
        f.write("10.0.0.18 server.mtd.local\n")

    h16.cmd("killall dnsmasq 2>/dev/null || true")
    h16.cmd("dnsmasq --no-daemon --no-resolv --no-hosts --addn-hosts=/tmp/mtd_hosts --listen-address=10.0.0.16 &")

    # Arahkan seluruh host agar memakai DNS internal h16
    for h in net.hosts:
        h.cmd("echo 'nameserver 10.0.0.16' > /etc/resolv.conf")

    # Jalankan web server sederhana di h18 sebagai target layanan
    h18.cmd("python3 -m http.server 8080 >/tmp/h18_http.log 2>&1 &")
    info("*** Layanan DNS (h16) dan HTTP Target (h18:8080) aktif.\n")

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
