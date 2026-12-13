import os
import random
import time
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, DEAD_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, arp, ipv4, tcp, ether_types
from ryu.lib import hub

from common.config import (
    HOST_MAP, VIRTUAL_POOL, DNS_SERVER_IP, TARGET_SERVER_HOST, TARGET_DOMAIN,
    FIXED_MUTATION_INTERVAL, ADAPTIVE_MIN_INTERVAL, ADAPTIVE_MAX_INTERVAL
)
from common.detector import ScanDetector

MTD_HOSTS_PATH = "/tmp/mtd_dns/hosts"
GRACE_IDLE = 30
GRACE_HARD = 300


class RHMController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mode = os.getenv("RHM_MODE", "adaptive").lower()
        self.fixed_t = float(os.getenv("RHM_T", FIXED_MUTATION_INTERVAL))
        self.datapaths = {}
        self.mac_to_port = {}
        self.real_to_vip = {}
        self.vip_to_real = {}
        self.grace_vips = {}      # old_vip -> (real_ip, expire_ts)
        self.active_peers = set() # (src_ip, vip) yang sudah berkomunikasi
        self.rip_to_mac = {}
        self.detector = ScanDetector()
        self.current_interval = self.fixed_t if self.mode == "fixed" else ADAPTIVE_MAX_INTERVAL
        self.last_mutation = time.time()
        self.alert_until = 0.0
        self.mutation_count = 0

        for _, info in HOST_MAP.items():
            rip = info["real_ip"]
            host_idx = int(rip.split(".")[-1])
            self.rip_to_mac[rip] = info.get("mac", f"00:00:00:00:00:{host_idx:02x}")

        self._init_ip_mapping()
        self.monitor_thread = hub.spawn(self._monitor_loop)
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
        t0 = time.perf_counter()
        now = time.time()
        self.grace_vips = {v: info for v, info in self.grace_vips.items() if info[1] > now}

        available_pool = [ip for ip in VIRTUAL_POOL if ip != DNS_SERVER_IP and ip not in self.grace_vips]
        candidates = random.sample(available_pool, len(HOST_MAP))

        # Simpan vIP lama ke masa tenggang untuk menjaga sesi panjang
        for old_vip, rip in self.vip_to_real.items():
            if rip != DNS_SERVER_IP and old_vip != rip:
                self.grace_vips[old_vip] = (rip, now + GRACE_HARD)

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
        self.last_mutation = now
        self._update_dns_record()
        dur_ms = (time.perf_counter() - t0) * 1000.0
        target_rip = HOST_MAP[TARGET_SERVER_HOST]["real_ip"]
        self.logger.info(
            f"[RHM #{self.mutation_count}] MUTASI reason={reason} durasi_ms={dur_ms:.2f} t={now:.3f} "
            f"target={TARGET_DOMAIN}->{self.real_to_vip[target_rip]}"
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

    def _monitor_loop(self):
        tick = 0
        while True:
            hub.sleep(1.0)
            tick += 1
            now = time.time()

            if self.mode in ("fixed", "adaptive"):
                if self.mode == "adaptive" and now >= self.alert_until:
                    self.current_interval = ADAPTIVE_MAX_INTERVAL
                if now - self.last_mutation >= self.current_interval:
                    self._mutate_ips(reason=f"interval_{self.current_interval:.0f}s")

            # Rekam okupansi tabel flow setiap 5 detik untuk semua mode
            if tick % 5 == 0:
                for dp in list(self.datapaths.values()):
                    dp.send_msg(dp.ofproto_parser.OFPTableStatsRequest(dp, 0))

    def _prepopulate_mac_table(self, dpid):
        self.mac_to_port.setdefault(dpid, {})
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
        self.add_flow(dp, 0, parser.OFPMatch(), [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)])

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def state_change_handler(self, ev):
        if ev.state == DEAD_DISPATCHER:
            self.datapaths.pop(ev.datapath.id, None)

    @set_ev_cls(ofp_event.EventOFPTableStatsReply, MAIN_DISPATCHER)
    def table_stats_handler(self, ev):
        active = ev.msg.body[0].active_count if ev.msg.body else 0
        self.logger.info(f"[OCC] dpid={ev.msg.datapath.id} active={active} t={time.time():.3f}")

    def add_flow(self, dp, priority, match, actions, idle_timeout=0, hard_timeout=0):
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(
            datapath=dp, priority=priority, match=match,
            instructions=inst, idle_timeout=idle_timeout, hard_timeout=hard_timeout
        )
        dp.send_msg(mod)

    def _resolve_target_rip(self, dst_ip, src_ip):
        if dst_ip in self.vip_to_real:
            return self.vip_to_real[dst_ip], False
        if dst_ip in self.grace_vips:
            rip, exp = self.grace_vips[dst_ip]
            if exp > time.time() and (src_ip, dst_ip) in self.active_peers:
                return rip, True
        return None, False

    def _reply_proxy_arp(self, dp, in_port, eth_pkt, arp_pkt):
        target_ip = arp_pkt.dst_ip
        rip, _ = self._resolve_target_rip(target_ip, arp_pkt.src_ip)
        if rip:
            target_mac = self.rip_to_mac.get(rip, "00:00:00:00:00:12")
        elif target_ip in self.rip_to_mac:
            target_mac = self.rip_to_mac[target_ip]
        else:
            return False

        ofp = dp.ofproto
        parser = dp.ofproto_parser
        reply = packet.Packet()
        reply.add_protocol(ethernet.ethernet(ethertype=ether_types.ETH_TYPE_ARP, dst=eth_pkt.src, src=target_mac))
        reply.add_protocol(arp.arp(
            opcode=arp.ARP_REPLY, src_mac=target_mac, src_ip=target_ip,
            dst_mac=arp_pkt.src_mac, dst_ip=arp_pkt.src_ip
        ))
        reply.serialize()
        out = parser.OFPPacketOut(
            datapath=dp, buffer_id=ofp.OFP_NO_BUFFER,
            in_port=ofp.OFPP_CONTROLLER, actions=[parser.OFPActionOutput(in_port)], data=reply.data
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
                now = time.time()
                if now >= self.alert_until:
                    self.logger.warning(f"[SCAN] src={ip_pkt.src} t={now:.3f}")
                self.current_interval = ADAPTIVE_MIN_INTERVAL
                self.alert_until = now + 60.0
                self._mutate_ips(reason=f"scan_detected_from_{ip_pkt.src}")

        actions = []
        target_rip = HOST_MAP[TARGET_SERVER_HOST]["real_ip"]
        is_grace_flow = False

        if ip_pkt and self.mode != "static":
            dst_ip = ip_pkt.dst
            src_ip = ip_pkt.src
            resolved_rip, is_grace_flow = self._resolve_target_rip(dst_ip, src_ip)

            if resolved_rip == target_rip and dst_ip != target_rip:
                self.active_peers.add((src_ip, dst_ip))
                actions.append(parser.OFPActionSetField(ipv4_dst=target_rip))
            elif src_ip == target_rip:
                # Balasan dari server diarahkan memakai vIP yang dikenal lawan bicara
                matched_vip = next((v for (peer, v) in self.active_peers if peer == dst_ip), self.real_to_vip.get(target_rip))
                if matched_vip:
                    actions.append(parser.OFPActionSetField(ipv4_src=matched_vip))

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
            if is_dns:
                idle_t, hard_t = 0, 0
            elif is_grace_flow:
                idle_t, hard_t = GRACE_IDLE, GRACE_HARD
            else:
                idle_t, hard_t = int(self.current_interval), GRACE_HARD
            self.add_flow(dp, 10, match, actions, idle_timeout=idle_t, hard_timeout=hard_t)

        data = None if msg.buffer_id != ofp.OFP_NO_BUFFER else msg.data
        out = parser.OFPPacketOut(
            datapath=dp, buffer_id=msg.buffer_id, in_port=in_port,
            actions=actions, data=data
        )
        dp.send_msg(out)
