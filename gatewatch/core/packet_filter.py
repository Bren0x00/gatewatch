import subprocess
import logging
import platform

logger = logging.getLogger(__name__)
IS_LINUX = platform.system() == "Linux"

# IPs por instrução "add element" ao recarregar os feeds
FEED_BATCH = 500

# Modo MONITOR (aditivo): NÃO usa flush ruleset — preserva NAT e demais tabelas.
# Cria apenas a tabela 'inet gatewatch', com política accept, dropando só os
# conjuntos de IPs maliciosos no input e no forward. Coexiste com o NAT do
# roteador (hostapd/dnsmasq/masquerade).
MONITOR_TEMPLATE = """\
table inet gatewatch {
    set blocked_ips { type ipv4_addr; flags interval; auto-merge; }
    set feed_ips    { type ipv4_addr; flags interval; auto-merge; }

    chain input {
        type filter hook input priority 0; policy accept;
        iifname "lo" accept
        ct state established,related accept
        udp dport { 67, 68 } accept
        ip saddr @blocked_ips%(log_in)s drop
        ip saddr @feed_ips%(log_in)s drop
    }

    chain forward {
        type filter hook forward priority 0; policy accept;
        ct state established,related accept
        udp dport { 67, 68 } accept
        ip saddr @blocked_ips%(log_src)s drop
        ip daddr @blocked_ips%(log_dst)s drop
        ip saddr @feed_ips%(log_src)s drop
        ip daddr @feed_ips%(log_dst)s drop
    }
}
"""

# Modo GATEWAY (bridge transparente, firewall pleno). Também NÃO usa flush
# ruleset — gerencia apenas a própria tabela.
GATEWAY_TEMPLATE = """\
table inet gatewatch {
    set blocked_ips { type ipv4_addr; flags interval; auto-merge; }
    set feed_ips    { type ipv4_addr; flags interval; auto-merge; }

    chain input {
        type filter hook input priority 0; policy %(policy)s;
%(established)s        iifname "lo" accept
        udp dport { 67, 68 } accept
        ip saddr @blocked_ips%(log_in)s drop
        ip saddr @feed_ips%(log_in)s drop
        tcp dport 22 accept
        %(final)s
    }

    chain forward {
        type filter hook forward priority 0; policy %(policy)s;
%(established)s        udp dport { 67, 68 } accept
        ip saddr @blocked_ips%(log_src)s drop
        ip daddr @blocked_ips%(log_dst)s drop
        ip saddr @feed_ips%(log_src)s drop
        ip daddr @feed_ips%(log_dst)s drop
        iifname "%(lan)s" ip saddr {10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16} accept
        iifname "%(wan)s" ip saddr {10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16} drop
        meter flood_meter { ip saddr limit rate over 1000/second burst 2000 packets } drop
        %(final)s
    }
}
"""


class PacketFilter:
    def __init__(self, net_config: dict, filter_config: dict | None = None,
                 mode: str = "monitor"):
        self.cfg = net_config
        self.wan = net_config.get('wan_interface', '')
        self.lan = net_config.get('lan_interface', '')
        self.mode = "gateway" if str(mode).lower() == "gateway" else "monitor"

        fc = filter_config or {}
        policy = str(fc.get('default_policy', 'drop')).strip().lower()
        self.default_policy    = policy if policy in ('drop', 'accept') else 'drop'
        self.allow_established = bool(fc.get('allow_established', True))
        self.log_dropped       = bool(fc.get('log_dropped', True))

    def _log_parts(self):
        return (
            ' log prefix "BLOCKED_IN: "'  if self.log_dropped else "",
            ' log prefix "BLOCKED_SRC: "' if self.log_dropped else "",
            ' log prefix "BLOCKED_DST: "' if self.log_dropped else "",
        )

    def _build_ruleset(self) -> str:
        log_in, log_src, log_dst = self._log_parts()
        if self.mode == "monitor":
            return MONITOR_TEMPLATE % {
                "log_in": log_in, "log_src": log_src, "log_dst": log_dst,
            }
        # gateway
        established = ""
        if self.allow_established:
            established = (
                "        ct state established,related accept\n"
                "        ct state invalid drop\n"
            )
        final = "drop" if self.default_policy == "drop" else "accept"
        return GATEWAY_TEMPLATE % {
            "policy": self.default_policy, "established": established,
            "log_in": log_in, "log_src": log_src, "log_dst": log_dst,
            "final": final, "lan": self.lan, "wan": self.wan,
        }

    def apply_base_rules(self) -> bool:
        rules = self._build_ruleset()
        if not IS_LINUX:
            logger.info("[SIMULACAO] Tabela 'inet gatewatch' aplicada (modo=%s).", self.mode)
            return True
        # Reseta APENAS a própria tabela — preserva NAT e demais tabelas do sistema
        subprocess.run(["nft", "delete", "table", "inet", "gatewatch"],
                       capture_output=True)
        try:
            subprocess.run(["nft", "-f", "-"], input=rules.encode(),
                           capture_output=True, check=True)
            logger.info("Tabela 'inet gatewatch' aplicada (modo=%s).", self.mode)
            return True
        except subprocess.CalledProcessError as e:
            logger.error(f"Falha ao aplicar nftables: {e.stderr.decode()}")
            return False

    def apply_feed(self, ips) -> int:
        ip_list = list(ips)
        if not IS_LINUX:
            logger.info("[SIMULACAO] %d IPs de feeds aplicados.", len(ip_list))
            return len(ip_list)
        lines = ["flush set inet gatewatch feed_ips"]
        for i in range(0, len(ip_list), FEED_BATCH):
            batch = ip_list[i:i + FEED_BATCH]
            lines.append("add element inet gatewatch feed_ips { %s }" % ", ".join(batch))
        script = "\n".join(lines) + "\n"
        try:
            subprocess.run(["nft", "-f", "-"], input=script.encode(),
                           capture_output=True, check=True)
            logger.info("%d IPs de feeds aplicados ao filtro.", len(ip_list))
            return len(ip_list)
        except subprocess.CalledProcessError as e:
            logger.error(f"Erro ao aplicar feeds: {e.stderr.decode()}")
            return 0

    def block_ip(self, ip: str):
        if not IS_LINUX:
            logger.warning(f"[SIMULACAO] IP bloqueado: {ip}")
            return
        cmd = f"nft add element inet gatewatch blocked_ips {{ {ip} }}"
        try:
            subprocess.run(cmd.split(), check=True)
            logger.warning(f"IP bloqueado no filtro de pacotes: {ip}")
        except subprocess.CalledProcessError as e:
            logger.error(f"Erro ao bloquear IP {ip}: {e}")

    def unblock_ip(self, ip: str):
        if not IS_LINUX:
            logger.info(f"[SIMULACAO] IP desbloqueado: {ip}")
            return
        cmd = f"nft delete element inet gatewatch blocked_ips {{ {ip} }}"
        try:
            subprocess.run(cmd.split(), check=True)
            logger.info(f"IP desbloqueado: {ip}")
        except subprocess.CalledProcessError as e:
            logger.error(f"Erro ao desbloquear IP {ip}: {e}")
