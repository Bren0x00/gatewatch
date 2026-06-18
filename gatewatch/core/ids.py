import time
import logging
import platform
from collections import defaultdict
from threading import Thread
from typing import Callable, Optional

logger = logging.getLogger(__name__)


class IntrusionDetector:
    def __init__(self, config: dict, blocklist_manager, interface: str,
                 on_alert: Optional[Callable] = None):
        self.cfg       = config
        self.blocklist = blocklist_manager
        self.on_alert  = on_alert
        self.running   = False
        self.iface     = config.get("interface_override", interface)
        self.packet_count = 0

        self._port_scan_tracker = defaultdict(lambda: {"ports": set(), "ts": 0.0})
        self._syn_tracker       = defaultdict(lambda: {"count": 0, "ts": 0.0})
        self._flood_tracker     = defaultdict(lambda: {"count": 0, "ts": 0.0})

    def start(self):
        self.running = True
        Thread(target=self._capture_loop, daemon=True).start()
        # Thread separada para logar estatísticas de captura
        Thread(target=self._stats_loop, daemon=True).start()
        logger.info(f"IDS iniciado na interface {self.iface}")

    def stop(self):
        self.running = False
        logger.info("IDS encerrado.")

    # ─────────────────────────────────────────────
    # Captura
    # ─────────────────────────────────────────────

    def _capture_loop(self):
        from scapy.all import sniff
        try:
            logger.info(f"Iniciando captura de pacotes em {self.iface}...")
            sniff(
                iface=self.iface,
                prn=self._analyze_packet,
                store=False,
                stop_filter=lambda _: not self.running
            )
        except PermissionError:
            logger.error("Permissão negada! Rode com: sudo venv/bin/python3 main.py")
        except Exception as e:
            logger.error(f"Erro na captura: {e}")

    def _stats_loop(self):
        """Loga quantos pacotes estão sendo capturados a cada 10s."""
        while self.running:
            time.sleep(10)
            logger.info(f"[IDS] {self.packet_count} pacotes capturados até agora.")

    # ─────────────────────────────────────────────
    # Análise
    # ─────────────────────────────────────────────

    def _analyze_packet(self, pkt):
        from scapy.all import IP, IPv6, TCP, UDP, ICMP, ICMPv6EchoRequest

        self.packet_count += 1

        # Extrai IP de origem
        if pkt.haslayer(IP):
            src_ip = pkt[IP].src
        elif pkt.haslayer(IPv6):
            src_ip = pkt[IPv6].src
        else:
            return

        now = time.time()

        # Roda TODAS as verificações — sem return antecipado
        self._check_icmp_flood(pkt, src_ip, now)

        if not self.blocklist.is_blocked(src_ip):
            self._check_port_scan(pkt, src_ip, now)
            self._check_syn_flood(pkt, src_ip, now)

    # ─────────────────────────────────────────────
    # Detecções
    # ─────────────────────────────────────────────

    def _check_port_scan(self, pkt, src_ip: str, now: float):
        from scapy.all import TCP, UDP
        if not (pkt.haslayer(TCP) or pkt.haslayer(UDP)):
            return

        dport = pkt[TCP].dport if pkt.haslayer(TCP) else pkt[UDP].dport
        tracker = self._port_scan_tracker[src_ip]
        window = self.cfg['scan_detection']['time_window']

        if now - tracker["ts"] > window:
            tracker["ports"] = set()
            tracker["ts"] = now

        tracker["ports"].add(dport)

        logger.info(
            f"[SCAN] src={src_ip} portas={len(tracker['ports'])} limite={self.cfg['scan_detection']['port_threshold']}")

        # >= em vez de > para disparar exatamente no threshold
        if len(tracker["ports"]) >= self.cfg['scan_detection']['port_threshold']:
            self._alert(src_ip, "PORT_SCAN",
                        f"{len(tracker['ports'])} portas em {window}s")
            tracker["ports"] = set()
        # Log de debug
        logger.info(
            f"[SCAN] src={src_ip} portas={len(tracker['ports'])} limite={self.cfg['scan_detection']['port_threshold']}")

        if len(tracker["ports"]) > self.cfg['scan_detection']['port_threshold']:
            self._alert(src_ip, "PORT_SCAN",
                        f"{len(tracker['ports'])} portas em {window}s")
            tracker["ports"] = set()

    def _check_syn_flood(self, pkt, src_ip: str, now: float):
        from scapy.all import TCP
        if not (pkt.haslayer(TCP) and pkt[TCP].flags == "S"):
            return

        syn = self._syn_tracker[src_ip]
        if now - syn["ts"] > 1:
            syn["count"] = 0
            syn["ts"] = now

        syn["count"] += 1
        threshold = self.cfg['alert_threshold'] * 5

        # Log de debug
        logger.info(f"[SYN] src={src_ip} count={syn['count']} limite={threshold}")

        if syn["count"] >= threshold:
            self._alert(src_ip, "SYN_FLOOD",
                        f"{syn['count']} SYNs/s (limite: {threshold})")
            syn["count"] = 0

    def _check_icmp_flood(self, pkt, src_ip: str, now: float):
        from scapy.all import ICMP, ICMPv6EchoRequest

        is_icmp = pkt.haslayer(ICMP) or pkt.haslayer(ICMPv6EchoRequest)
        if not is_icmp:
            return

        flood = self._flood_tracker[src_ip]
        if now - flood["ts"] > 1:
            flood["count"] = 0
            flood["ts"] = now

        flood["count"] += 1
        threshold = self.cfg['alert_threshold'] * 2  # threshold bem baixo para teste

        logger.info(f"[ICMP] src={src_ip} count={flood['count']} threshold={threshold}")

        if flood["count"] >= threshold:

            self._alert(src_ip, "ICMP_FLOOD",
                        f"{flood['count']} ICMP/s (limite: {threshold})")
            flood["count"] = 0

        # Log temporário para debug
        logger.info(f"[ICMP] {src_ip} → {flood['count']} pacotes (limite: {threshold})")

        if flood["count"] > threshold:
            self._alert(src_ip, "ICMP_FLOOD",
                        f"{flood['count']} ICMP/s (limite: {threshold})")
            flood["count"] = 0

    # ─────────────────────────────────────────────
    # Alerta
    # ─────────────────────────────────────────────

    def _alert(self, src_ip: str, attack_type: str, detail: str):
        print(f"\n🚨 [{attack_type}] {src_ip} — {detail}", flush=True)
        logger.warning(f"[IDS ALERT] {attack_type} | IP: {src_ip} | {detail}")

        try:
            self.blocklist.block_local(src_ip, reason=attack_type)
        except Exception as e:
            logger.error(f"Erro ao bloquear IP {src_ip}: {e}")

        try:
            if self.on_alert:
                self.on_alert(attack_type, {"ip": src_ip, "detail": detail})
            else:
                logger.error("on_alert não está configurado!")
        except Exception as e:
            logger.error(f"Erro ao enviar evento para o dashboard: {e}")