import requests
import ipaddress
import logging
import subprocess
import platform
from pathlib import Path
from datetime import datetime

logger = logging.getLogger(__name__)
IS_LINUX = platform.system() == "Linux"


class BlocklistManager:
    def __init__(self, config: dict, packet_filter):
        self.sources    = config['sources']
        self.local_file = Path(config['local_blocklist'])
        self.packet_filter   = packet_filter
        # Fonte da verdade — dicionário {ip: {reason, timestamp}}
        self.blocked: dict = {}
        # Quantidade de IPs das listas externas aplicados ao filtro
        self.feed_count: int = 0
        # Carrega arquivo local ao iniciar
        self._load_file()

    # ─────────────────────────────────────────────
    # Inicialização
    # ─────────────────────────────────────────────

    def _load_file(self):
        """Carrega arquivo local para memória ao iniciar."""
        if not self.local_file.exists():
            return
        for line in self.local_file.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            parts  = line.split('|')
            ip     = parts[0].strip()
            reason = parts[1].strip() if len(parts) > 1 else "local"
            ts     = parts[2].strip() if len(parts) > 2 else "—"
            try:
                ipaddress.ip_network(ip, strict=False)
                self.blocked[ip] = {"reason": reason, "timestamp": ts}
            except ValueError:
                continue
        logger.info(f"{len(self.blocked)} IPs locais carregados.")

    def _save_file(self):
        """Reescreve o arquivo com o estado atual da memória."""
        self.local_file.parent.mkdir(parents=True, exist_ok=True)
        lines = []
        for ip, data in self.blocked.items():
            lines.append(f"{ip} | {data['reason']} | {data['timestamp']}")
        self.local_file.write_text("\n".join(lines) + "\n")

    # ─────────────────────────────────────────────
    # Blocklists externas
    # ─────────────────────────────────────────────

    def fetch_and_update(self):
        """Baixa as listas externas e aplica os IPs ao filtro (set feed_ips).

        Não afeta os bloqueios locais (IDS/manual), que vivem em blocked_ips.
        """
        logger.info("Atualizando blocklists externas...")
        feed_ips: set = set()
        for url in self.sources:
            try:
                logger.info(f"Baixando: {url}")
                resp = requests.get(url, timeout=15)
                for line in resp.text.splitlines():
                    line = line.strip()
                    if not line or line.startswith('#'):
                        continue
                    ip_str = line.split()[0]
                    try:
                        net = ipaddress.ip_network(ip_str, strict=False)
                    except ValueError:
                        continue
                    # só IPv4 público; ignora duplicatas locais
                    if net.version != 4 or ip_str in self.blocked:
                        continue
                    # ignora faixas NÃO roteáveis (bogon/privadas). Sem isso, o feed
                    # dropa tráfego local legítimo — inclusive DHCP, cuja origem é 0.0.0.0
                    # (presente como 0.0.0.0/8 em listas como a FireHOL).
                    if (net.is_private or net.is_loopback or net.is_link_local or
                            net.is_multicast or net.is_reserved or net.is_unspecified):
                        continue
                    feed_ips.add(ip_str)
            except requests.RequestException as e:
                logger.error(f"Erro ao buscar {url}: {e}")

        self.feed_count = self.packet_filter.apply_feed(feed_ips)
        logger.info(f"{self.feed_count} IPs externos aplicados ao filtro.")

    # ─────────────────────────────────────────────
    # Bloquear
    # ─────────────────────────────────────────────

    def block_local(self, ip: str, reason: str = "IDS"):
        """Bloqueia IP — salva em memória e arquivo."""
        if ip in self.blocked:
            return

        ts = datetime.now().strftime("%Y-%m-%d %H:%M")

        # Filtro de pacotes
        self.packet_filter.block_ip(ip)

        # Memória
        self.blocked[ip] = {"reason": reason, "timestamp": ts}

        # Arquivo
        self._save_file()

        logger.warning(f"[BLOCK] {ip} | {reason} | {ts}")

    # ─────────────────────────────────────────────
    # Desbloquear
    # ─────────────────────────────────────────────

    def unblock(self, ip: str):
        """Remove IP do filtro de pacotes, memória e arquivo."""
        if ip not in self.blocked:
            logger.warning(f"IP {ip} não está na blocklist.")
            return

        # Filtro de pacotes
        self.packet_filter.unblock_ip(ip)

        # Memória
        del self.blocked[ip]

        # Arquivo — reescreve sem o IP
        self._save_file()

        logger.info(f"[UNBLOCK] {ip} removido.")

    # ─────────────────────────────────────────────
    # Consulta
    # ─────────────────────────────────────────────

    def is_blocked(self, ip: str) -> bool:
        return ip in self.blocked

    @property
    def loaded_ips(self):
        """Compatibilidade com código existente."""
        return set(self.blocked.keys())

    def get_blocked_list(self) -> list:
        """Retorna lista direto da memória."""
        return [
            {
                "ip":        ip,
                "reason":    data["reason"],
                "timestamp": data["timestamp"],
            }
            for ip, data in sorted(self.blocked.items())
        ]