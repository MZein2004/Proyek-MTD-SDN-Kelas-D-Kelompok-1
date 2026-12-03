import os
import random
import time
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ipv4, tcp, udp, arp, ether_types
from ryu.lib import hub

from common.config import (
    HOST_MAP, VIRTUAL_POOL, TARGET_SERVER_HOST, TARGET_DOMAIN,
    FIXED_MUTATION_INTERVAL, ADAPTIVE_MIN_INTERVAL, ADAPTIVE_MAX_INTERVAL
)
from common.detector import ScanDetector

class RHMController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Mode: 'static', 'fixed', atau 'adaptive' (atur via env var RHM_MODE)
        self.mode = os.getenv("RHM_MODE", "adaptive").lower()
        self.datapaths = {}
        self.mac_to_port = {}
        self.real_to_vip = {}
        self.vip_to_real = {}
        self.detector = ScanDetector()
        self.current_interval = FIXED_MUTATION_INTERVAL
        self.last_mutation = time.time()
        self.mutation_count = 0

        self._init_ip_mapping()
        if self.mode in ("fixed", "adaptive"):
            self.mutation_thread = hub.spawn(self._mutation_loop)
        self.logger.info(f"[RHM] Kontroler aktif dalam mode: {self.mode.upper()}")

    def _init_ip_mapping(self):
        for h_name, info in HOST_MAP.items():
            rip = info["real_ip"]
            self.real_to_vip[rip] = rip
            self.vip_to_real[rip] = rip
        if self.mode != "static":
            self._mutate_ips(reason="initial_boot")

    def _mutate_ips(self, reason="timer"):
        candidates = random.sample(VIRTUAL_POOL, len(HOST_MAP))
        self.real_to_vip.clear()
        self.vip_to_real.clear()

        for (h_name, info), vip in zip(HOST_MAP.items(), candidates):
            rip = info["real_ip"]
            self.real_to_vip[rip] = vip
            self.vip_to_real[vip] = rip

        self.mutation_count += 1
        self.last_mutation = time.time()
        self._update_dns_record()
        self._flush_dynamic_flows()
        target_rip = HOST_MAP[TARGET_SERVER_HOST]["real_ip"]
        self.logger.info(
            f"[RHM #{self.mutation_count}] Mutasi ({reason}) -> "
            f"{TARGET_DOMAIN} ({target_rip}) kini beralamat vIP {self.real_to_vip[target_rip]}"
        )

    def _update_dns_record(self):
        target_rip = HOST_MAP[TARGET_SERVER_HOST]["real_ip"]
        target_vip = self.real_to_vip[target_rip]
        try:
            with open("/tmp/mtd_hosts", "w") as f:
                f.write(f"{target_vip} {TARGET_DOMAIN}\n")
            os.system("pkill -HUP dnsmasq 2>/dev/null || true")
        except Exception as e:
            self.logger.warning(f"Gagal memperbarui DNS: {e}")

    def _flush_dynamic_flows(self):
        for dp in self.datapaths.values():
            ofp = dp.ofproto
            parser = dp.ofproto_parser
            mod = parser.OFPFlowMod(
                datapath=dp,
                command=ofp.OFPFC_DELETE,
                out_port=ofp.OFPP_ANY,
                out_group=ofp.OFPG_ANY,
                priority=10
            )
            dp.send_msg(mod)

    def _mutation_loop(self):
        while True:
            hub.sleep(1.0)
            elapsed = time.time() - self.last_mutation
            if elapsed >= self.current_interval:
                self._mutate_ips(reason=f"interval_{self.current_interval:.0f}s")
                if self.mode == "adaptive" and self.current_interval < ADAPTIVE_MAX_INTERVAL:
                    self.current_interval = min(ADAPTIVE_MAX_INTERVAL, self.current_interval + 3.0)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        dp = ev.msg.datapath
        self.datapaths[dp.id] = dp
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        self.add_flow(dp, 0, match, actions)

    def add_flow(self, dp, priority, match, actions, idle_timeout=0):
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(
            datapath=dp, priority=priority, match=match,
            instructions=inst, idle_timeout=idle_timeout
        )
        dp.send_msg(mod)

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
        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][eth.src] = in_port

        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        tcp_pkt = pkt.get_protocol(tcp.tcp)

        # Deteksi pemindaian pada mode adaptif
        if ip_pkt and self.mode == "adaptive":
            dst_port = tcp_pkt.dst_port if tcp_pkt else 0
            target_sig = f"{ip_pkt.dst}:{dst_port}"
            if self.detector.record_probe(ip_pkt.src, target_sig):
                self.current_interval = ADAPTIVE_MIN_INTERVAL
                self._mutate_ips(reason=f"scan_detected_from_{ip_pkt.src}")

        actions = []
        if ip_pkt and self.mode != "static":
            dst_ip = ip_pkt.dst
            # Translasi vIP -> rIP saat menuju host tujuan
            if dst_ip in self.vip_to_real:
                real_dst = self.vip_to_real[dst_ip]
                if real_dst != dst_ip:
                    actions.append(parser.OFPActionSetField(ipv4_dst=real_dst))
            # Translasi rIP -> vIP saat paket keluar dari host sumber
            if ip_pkt.src in self.real_to_vip:
                vip_src = self.real_to_vip[ip_pkt.src]
                if vip_src != ip_pkt.src:
                    actions.append(parser.OFPActionSetField(ipv4_src=vip_src))

        out_port = self.mac_to_port[dpid].get(eth.dst, ofp.OFPP_FLOOD)
        actions.append(parser.OFPActionOutput(out_port))

        if out_port != ofp.OFPP_FLOOD and ip_pkt:
            match = parser.OFPMatch(
                eth_type=ether_types.ETH_TYPE_IP,
                ipv4_src=ip_pkt.src,
                ipv4_dst=ip_pkt.dst
            )
            self.add_flow(dp, 10, match, actions, idle_timeout=int(self.current_interval))

        data = None if msg.buffer_id != ofp.OFP_NO_BUFFER else msg.data
        out = parser.OFPPacketOut(
            datapath=dp, buffer_id=msg.buffer_id, in_port=in_port,
            actions=actions, data=data
        )
        dp.send_msg(out)
