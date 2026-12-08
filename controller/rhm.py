import os
import random
import signal
import time
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, arp, ipv4, tcp, ether_types
from ryu.lib import hub

from common.config import (
    HOST_MAP, VIRTUAL_POOL, DNS_SERVER_IP, TARGET_SERVER_HOST, TARGET_DOMAIN,
    FIXED_MUTATION_INTERVAL, ADAPTIVE_MIN_INTERVAL, ADAPTIVE_MAX_INTERVAL
)
from common.detector import ScanDetector

MTD_HOSTS_PATH = "/tmp/mtd_dns/hosts"
DNSMASQ_PID_PATH = "/tmp/mtd_dnsmasq.pid"


class RHMController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mode = os.getenv("RHM_MODE", "adaptive").lower()
        self.datapaths = {}
        self.mac_to_port = {}
        self.real_to_vip = {}
        self.vip_to_real = {}
        self.rip_to_mac = {}
        self.detector = ScanDetector()
        self.current_interval = FIXED_MUTATION_INTERVAL
        self.last_mutation = time.time()
        self.mutation_count = 0

        for _, info in HOST_MAP.items():
            rip = info["real_ip"]
            host_idx = int(rip.split(".")[-1])
            self.rip_to_mac[rip] = info.get("mac", f"00:00:00:00:00:{host_idx:02x}")

        self._init_ip_mapping()
        if self.mode in ("fixed", "adaptive"):
            self.mutation_thread = hub.spawn(self._mutation_loop)
        self.logger.info(f"[RHM] Kontroler aktif dalam mode: {self.mode.upper()}")

    def _init_ip_mapping(self):
        for _, info in HOST_MAP.items():
            rip = info["real_ip"]
            self.real_to_vip[rip] = rip
            self.vip_to_real[rip] = rip
        if self.mode != "static":
            self._mutate_ips(reason="initial_boot")
        else:
            self._update_dns_record()

    def _mutate_ips(self, reason="timer"):
        available_pool = [ip for ip in VIRTUAL_POOL if ip != DNS_SERVER_IP]
        candidates = random.sample(available_pool, len(HOST_MAP))
        self.real_to_vip.clear()
        self.vip_to_real.clear()

        for (_, info), vip in zip(HOST_MAP.items(), candidates):
            rip = info["real_ip"]
            if rip == DNS_SERVER_IP:
                self.real_to_vip[rip] = rip
                self.vip_to_real[rip] = rip
            else:
                self.real_to_vip[rip] = vip
                self.vip_to_real[vip] = rip

        self.mutation_count += 1
        self.last_mutation = time.time()
        self._update_dns_record()
        target_rip = HOST_MAP[TARGET_SERVER_HOST]["real_ip"]
        self.logger.info(
            f"[RHM #{self.mutation_count}] Mutasi ({reason}) -> "
            f"{TARGET_DOMAIN} ({target_rip}) kini beralamat vIP {self.real_to_vip[target_rip]}"
        )

    def _update_dns_record(self):
        target_rip = HOST_MAP[TARGET_SERVER_HOST]["real_ip"]
        target_vip = self.real_to_vip[target_rip]
        try:
            os.makedirs("/tmp/mtd_dns", exist_ok=True)
            with open(MTD_HOSTS_PATH, "w") as f:
                f.write(f"{target_vip} {TARGET_DOMAIN}\n")
            try:
                os.chmod(MTD_HOSTS_PATH, 0o666)
            except OSError:
                pass
            os.system("sudo pkill -HUP dnsmasq 2>/dev/null || true")
        except Exception as e:
            self.logger.warning(f"Gagal memperbarui DNS: {e}")

    def _mutation_loop(self):
        while True:
            hub.sleep(1.0)
            elapsed = time.time() - self.last_mutation
            if elapsed >= self.current_interval:
                self._mutate_ips(reason=f"interval_{self.current_interval:.0f}s")
                if self.mode == "adaptive" and self.current_interval < ADAPTIVE_MAX_INTERVAL:
                    self.current_interval = min(ADAPTIVE_MAX_INTERVAL, self.current_interval + 3.0)

    def _prepopulate_mac_table(self, dpid):
        self.mac_to_port.setdefault(dpid, {})
        # Topologi tree: s1 (dpid=1) terhubung ke s2..s7 pada port 1..6
        # Setiap edge switch s2..s7 (dpid=2..7) terhubung ke s1 pada port 1,
        # dan host-hostnya pada port 2, 3, 4.
        for h_idx in range(1, 19):
            mac = f"00:00:00:00:00:{h_idx:02x}"
            edge_dpid = ((h_idx - 1) // 3) + 2
            host_port = ((h_idx - 1) % 3) + 2
            if dpid == 1:
                self.mac_to_port[dpid][mac] = edge_dpid - 1
            elif dpid == edge_dpid:
                self.mac_to_port[dpid][mac] = host_port
            else:
                self.mac_to_port[dpid][mac] = 1

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        dp = ev.msg.datapath
        self.datapaths[dp.id] = dp
        self._prepopulate_mac_table(dp.id)
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        self.add_flow(dp, 0, match, actions)

    def add_flow(self, dp, priority, match, actions, idle_timeout=0, hard_timeout=0):
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(
            datapath=dp, priority=priority, match=match,
            instructions=inst, idle_timeout=idle_timeout, hard_timeout=hard_timeout
        )
        dp.send_msg(mod)

    def _reply_proxy_arp(self, dp, in_port, eth_pkt, arp_pkt):
        target_ip = arp_pkt.dst_ip
        if target_ip in self.vip_to_real:
            real_ip = self.vip_to_real[target_ip]
            target_mac = self.rip_to_mac.get(real_ip, "00:00:00:00:00:12")
        elif target_ip in VIRTUAL_POOL:
            target_mac = "00:00:00:00:00:12"
        elif target_ip in self.rip_to_mac:
            target_mac = self.rip_to_mac[target_ip]
        else:
            return False

        ofp = dp.ofproto
        parser = dp.ofproto_parser
        reply = packet.Packet()
        reply.add_protocol(ethernet.ethernet(
            ethertype=ether_types.ETH_TYPE_ARP,
            dst=eth_pkt.src,
            src=target_mac
        ))
        reply.add_protocol(arp.arp(
            opcode=arp.ARP_REPLY,
            src_mac=target_mac,
            src_ip=target_ip,
            dst_mac=arp_pkt.src_mac,
            dst_ip=arp_pkt.src_ip
        ))
        reply.serialize()
        actions = [parser.OFPActionOutput(in_port)]
        out = parser.OFPPacketOut(
            datapath=dp, buffer_id=ofp.OFP_NO_BUFFER,
            in_port=ofp.OFPP_CONTROLLER, actions=actions, data=reply.data
        )
        dp.send_msg(out)
        return True

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        dp = msg.datapath
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        in_port = msg.match["in_port"]
        dpid = dp.id

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if not eth or eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][eth.src] = in_port

        arp_pkt = pkt.get_protocol(arp.arp)
        if arp_pkt and arp_pkt.opcode == arp.ARP_REQUEST:
            if self._reply_proxy_arp(dp, in_port, eth, arp_pkt):
                return

        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        tcp_pkt = pkt.get_protocol(tcp.tcp)

        if ip_pkt and self.mode == "adaptive" and ip_pkt.dst != DNS_SERVER_IP:
            dst_port = tcp_pkt.dst_port if tcp_pkt else 0
            target_sig = f"{ip_pkt.dst}:{dst_port}"
            if self.detector.record_probe(ip_pkt.src, target_sig):
                self.current_interval = ADAPTIVE_MIN_INTERVAL
                self._mutate_ips(reason=f"scan_detected_from_{ip_pkt.src}")

        actions = []
        target_rip = HOST_MAP[TARGET_SERVER_HOST]["real_ip"]
        if ip_pkt and self.mode != "static":
            dst_ip = ip_pkt.dst
            src_ip = ip_pkt.src
            # Translasi 2 arah untuk layanan target (vIP <-> 10.0.0.18)
            if dst_ip in self.vip_to_real and self.vip_to_real[dst_ip] == target_rip and dst_ip != target_rip:
                actions.append(parser.OFPActionSetField(ipv4_dst=target_rip))
            elif src_ip == target_rip and target_rip in self.real_to_vip:
                actions.append(parser.OFPActionSetField(ipv4_src=self.real_to_vip[target_rip]))

        out_port = self.mac_to_port[dpid].get(eth.dst, ofp.OFPP_FLOOD)
        actions.append(parser.OFPActionOutput(out_port))

        if out_port != ofp.OFPP_FLOOD and ip_pkt:
            match = parser.OFPMatch(
                in_port=in_port,
                eth_type=ether_types.ETH_TYPE_IP,
                ipv4_src=ip_pkt.src,
                ipv4_dst=ip_pkt.dst
            )
            is_dns = (ip_pkt.src == DNS_SERVER_IP or ip_pkt.dst == DNS_SERVER_IP)
            timeout = 0 if is_dns else int(self.current_interval)
            self.add_flow(
                dp, 10, match, actions,
                idle_timeout=timeout,
                hard_timeout=timeout
            )

        data = None if msg.buffer_id != ofp.OFP_NO_BUFFER else msg.data
        out = parser.OFPPacketOut(
            datapath=dp, buffer_id=msg.buffer_id, in_port=in_port,
            actions=actions, data=data
        )
        dp.send_msg(out)
