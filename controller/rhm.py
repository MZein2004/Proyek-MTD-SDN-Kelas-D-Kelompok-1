import ipaddress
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

MTD_HOSTS_DIR = "/tmp/mtd_dns"
MTD_HOSTS_PATH = "/tmp/mtd_dns/hosts"
GRACE_IDLE = 30
GRACE_HARD = 300
ALERT_HOLD = 60.0
VMAC = "02:00:00:00:00:fe"


class RHMController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mode = os.getenv("RHM_MODE", "adaptive").lower()
        self.fixed_t = float(os.getenv("RHM_T", FIXED_MUTATION_INTERVAL))
        self.t_base = float(os.getenv("RHM_T_BASE", ADAPTIVE_MAX_INTERVAL))
        self.t_alert = float(os.getenv("RHM_T_ALERT", ADAPTIVE_MIN_INTERVAL))
        random.seed(int(os.getenv("SEED", 0)))

        # Gunakan VIRTUAL_POOL dari config.py, atau perluas ke /20 jika populasi terlalu kecil
        base_pool = [ip for ip in VIRTUAL_POOL if ip != DNS_SERVER_IP]
        if len(base_pool) < 512:
            base_pool = [
                str(ip) for ip in ipaddress.ip_network("10.1.0.0/20").hosts()
                if str(ip) != DNS_SERVER_IP
            ]
        self.pool = base_pool

        self.datapaths = {}
        self.mac_to_port = {}
        self.real_to_vip = {}
        self.vip_to_real = {}
        self.grace_vips = {}         # old_vip -> (real_ip, expire_ts)
        self.active_peers = set()    # (src_ip, vip) yang pernah berkomunikasi
        self.peer_latest_vip = {}    # src_ip -> vip terakhir yang dipakai klien ke server
        self.rip_to_mac = {}

        self.detector = ScanDetector(
            window=float(os.getenv("SCAN_WINDOW_SEC", 10.0)),
            max_targets=int(os.getenv("SCAN_MAX_TARGETS", 20)),
            max_misses=int(os.getenv("SCAN_MAX_MISSES", 10)),
        )
        self.current_interval = self.fixed_t if self.mode == "fixed" else self.t_base
        self.last_mutation = time.time()
        self.alert_until = 0.0
        self.mutation_count = 0
        self.packet_in_count = 0
        self.packet_in_total = 0

        for _, info in HOST_MAP.items():
            rip = info["real_ip"]
            host_idx = int(rip.split(".")[-1])
            self.rip_to_mac[rip] = info.get("mac", f"00:00:00:00:00:{host_idx:02x}")

        self._init_ip_mapping()
        self.monitor_thread = hub.spawn(self._monitor_loop)
        self.logger.info(
            f"[RHM] Kontroler aktif dalam mode: {self.mode.upper()} "
            f"(pool={len(self.pool)} IP, T_fixed={self.fixed_t}s, "
            f"T_base={self.t_base}s, T_alert={self.t_alert}s)"
        )

    def _init_ip_mapping(self):
        for _, info in HOST_MAP.items():
            rip = info["real_ip"]
            self.real_to_vip[rip] = rip
            self.vip_to_real[rip] = rip

        # Pada semua mode (termasuk static), tetapkan vIP dari ruang virtual 10.1.x.x
        # agar pemindaian ruang vIP pada mode static tetap menemukan host (baseline).
        self._mutate_ips(reason="initial_boot")

    def _mutate_ips(self, reason="timer"):
        t0 = time.perf_counter()
        now = time.time()

        # Bersihkan entri masa tenggang yang sudah kedaluwarsa
        self.grace_vips = {v: info for v, info in self.grace_vips.items() if info[1] > now}

        # Simpan vIP aktif sebelumnya ke masa tenggang (kecuali mode static)
        if self.mode != "static":
            for old_vip, rip in self.vip_to_real.items():
                if rip != DNS_SERVER_IP and old_vip != rip:
                    self.grace_vips[old_vip] = (rip, now + GRACE_HARD)

        # Pastikan kandidat IP yang tersedia selalu mencukupi; buang grace tertua jika penuh
        needed = len(HOST_MAP)
        available_pool = [
            ip for ip in self.pool
            if ip != DNS_SERVER_IP and ip not in self.grace_vips
        ]
        if len(available_pool) < needed:
            sorted_grace = sorted(self.grace_vips.items(), key=lambda item: item[1][1])
            to_evict = needed - len(available_pool) + 32
            for old_v, _ in sorted_grace[:to_evict]:
                self.grace_vips.pop(old_v, None)
            available_pool = [
                ip for ip in self.pool
                if ip != DNS_SERVER_IP and ip not in self.grace_vips
            ]

        candidates = random.sample(available_pool, needed)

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
        tmp_path = os.path.join(MTD_HOSTS_DIR, ".hosts.tmp")
        try:
            os.makedirs(MTD_HOSTS_DIR, exist_ok=True)
            with open(tmp_path, "w") as f:
                for h_name, info in HOST_MAP.items():
                    rip = info["real_ip"]
                    vip = self.real_to_vip.get(rip, rip)
                    f.write(f"{vip} {h_name}.mtd\n")
                f.write(f"{target_vip} {TARGET_DOMAIN}\n")
            os.chmod(tmp_path, 0o666)
            os.replace(tmp_path, MTD_HOSTS_PATH)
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
                    self.current_interval = self.t_base
                if now - self.last_mutation >= self.current_interval:
                    self._mutate_ips(reason=f"interval_{self.current_interval:.0f}s")

            # Rekam okupansi tabel flow setiap 5 detik untuk semua mode
            if tick % 5 == 0:
                for dp in list(self.datapaths.values()):
                    dp.send_msg(dp.ofproto_parser.OFPTableStatsRequest(dp, 0))
                count = self.packet_in_count
                self.packet_in_count = 0
                self.packet_in_total += count
                self.logger.info(
                    f"[PACKET_IN] interval=5 count={count} rate={count / 5.0:.2f} "
                    f"total={self.packet_in_total} t={now:.3f}"
                )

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
        self.add_flow(
            dp, 0, parser.OFPMatch(),
            [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        )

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
            target_mac = self.rip_to_mac.get(rip, VMAC)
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

    def _on_adaptive_probe(self, src_ip, target_ip, miss=False):
        if self.mode != "adaptive":
            return
        target_sig = target_ip
        if self.detector.record_probe(src_ip, target_sig, miss=miss):
            now = time.time()
            if now >= self.alert_until:
                self.logger.warning(f"[SCAN] src={src_ip} t={now:.3f}")
                self.current_interval = self.t_alert
                self.alert_until = now + ALERT_HOLD
                self._mutate_ips(reason=f"scan_detected_from_{src_ip}")
            else:
                self.alert_until = now + ALERT_HOLD

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        self.packet_in_count += 1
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
            if arp_pkt.dst_ip.startswith("10.1."):
                resolved_rip = self.vip_to_real.get(arp_pkt.dst_ip)
                miss = resolved_rip is None and arp_pkt.dst_ip not in self.grace_vips
                self._on_adaptive_probe(arp_pkt.src_ip, arp_pkt.dst_ip, miss=miss)
            if self._reply_proxy_arp(dp, in_port, eth, arp_pkt):
                return

        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        tcp_pkt = pkt.get_protocol(tcp.tcp)

        # Deteksi pemindaian pada mode adaptive dengan cooldown agar tidak spam mutasi
        if ip_pkt and self.mode == "adaptive" and ip_pkt.dst != DNS_SERVER_IP:
            dst_port = tcp_pkt.dst_port if tcp_pkt else 0
            target_sig = f"{ip_pkt.dst}:{dst_port}"
            resolved_rip = self.vip_to_real.get(ip_pkt.dst)
            if ip_pkt.dst.startswith("10.1.") and resolved_rip is None:
                miss = ip_pkt.dst not in self.grace_vips
            else:
                miss = False
            self._on_adaptive_probe(ip_pkt.src, target_sig, miss=miss)

        actions = []
        target_rip = HOST_MAP[TARGET_SERVER_HOST]["real_ip"]
        is_grace_flow = False
        drop_unmapped_vip = False

        if ip_pkt:
            dst_ip = ip_pkt.dst
            src_ip = ip_pkt.src

            if dst_ip.startswith("10.1."):
                resolved_rip, is_grace_flow = self._resolve_target_rip(dst_ip, src_ip)
                if resolved_rip:
                    self.active_peers.add((src_ip, dst_ip))
                    self.peer_latest_vip[src_ip] = dst_ip
                    actions.append(parser.OFPActionSetField(ipv4_dst=resolved_rip))
                else:
                    # vIP kosong atau sudah kedaluwarsa bagi penyerang -> diam/drop
                    drop_unmapped_vip = True
            elif src_ip == target_rip and dst_ip != DNS_SERVER_IP:
                # Balasan dari server diarahkan memakai vIP yang sedang dipakai klien tujuan
                matched_vip = self.peer_latest_vip.get(dst_ip, self.real_to_vip.get(target_rip))
                if matched_vip and matched_vip != target_rip:
                    actions.append(parser.OFPActionSetField(ipv4_src=matched_vip))

        if drop_unmapped_vip:
            return

        out_port = self.mac_to_port[dpid].get(eth.dst, ofp.OFPP_FLOOD)
        actions.append(parser.OFPActionOutput(out_port))

        if out_port != ofp.OFPP_FLOOD and ip_pkt:
            match_kwargs = {
                "in_port": in_port,
                "eth_type": ether_types.ETH_TYPE_IP,
                "ipv4_src": ip_pkt.src,
                "ipv4_dst": ip_pkt.dst,
            }
            if tcp_pkt:
                match_kwargs["ip_proto"] = 6
                match_kwargs["tcp_src"] = tcp_pkt.src_port
                match_kwargs["tcp_dst"] = tcp_pkt.dst_port

            match = parser.OFPMatch(**match_kwargs)
            is_dns = (ip_pkt.src == DNS_SERVER_IP or ip_pkt.dst == DNS_SERVER_IP)
            if is_dns or self.mode == "static":
                idle_t, hard_t = 0, 0
            elif is_grace_flow:
                idle_t, hard_t = GRACE_IDLE, GRACE_HARD
            else:
                idle_t, hard_t = GRACE_IDLE, GRACE_HARD
            self.add_flow(dp, 10, match, actions, idle_timeout=idle_t, hard_timeout=hard_t)

        data = None if msg.buffer_id != ofp.OFP_NO_BUFFER else msg.data
        out = parser.OFPPacketOut(
            datapath=dp, buffer_id=msg.buffer_id, in_port=in_port,
            actions=actions, data=data
        )
        dp.send_msg(out)
