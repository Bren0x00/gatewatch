import yaml
import logging
import schedule
import time
import signal
import sys
from pathlib import Path
from rich.logging import RichHandler

from core.bridge import NetworkBridge, BridgeConfig
from core.packet_filter import PacketFilter
from core.blocklist import BlocklistManager
from core.ids import IntrusionDetector
from web.server import init_web, start_server, push_event


# ─────────────────────────────────────────────
# Logging
# ─────────────────────────────────────────────

def setup_logging(config: dict):
    log_file = Path(config['file'])
    log_file.parent.mkdir(parents=True, exist_ok=True)

    logging.basicConfig(
        level=config['level'],
        format="%(asctime)s | %(name)s | %(message)s",
        handlers=[
            RichHandler(rich_tracebacks=True),
            logging.FileHandler(log_file, encoding='utf-8')
        ]
    )


# ─────────────────────────────────────────────
# Config
# ─────────────────────────────────────────────

def load_config(path="config/settings.yaml") -> dict:
    with open(path) as f:
        return yaml.safe_load(f)


# ─────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────

def main():
    # 1. Carrega configurações
    cfg = load_config()
    setup_logging(cfg['logging'])

    logger = logging.getLogger("gatewatch")
    logger.info("🛡️  Iniciando Gatewatch...")

    net_cfg = cfg['network']
    mode = str(net_cfg.get('mode', 'monitor')).lower()

    # 2. Modo de operação
    #    monitor → sem bridge, filtro aditivo, escuta a interface monitorada
    #              (preserva o NAT/roteamento já configurado no sistema)
    #    gateway → bridge transparente entre wan/lan
    bridge = None
    if mode == "gateway":
        bridge = NetworkBridge(BridgeConfig(
            wan_iface=net_cfg['wan_interface'],
            lan_iface=net_cfg['lan_interface'],
            bridge_name=net_cfg['bridge_name']
        ))
        bridge.setup()
        capture_iface = net_cfg['bridge_name']
    else:
        capture_iface = net_cfg.get('monitor_interface',
                                    net_cfg.get('wan_interface'))

    logger.info(f"Modo: {mode} | interface de captura: {capture_iface}")

    # 3. Aplica a tabela do filtro de pacotes (não destrutiva — preserva o NAT)
    pf = PacketFilter(net_cfg, cfg.get('packet_filter'), mode=mode)
    pf.apply_base_rules()

    # 4. Carrega blocklists
    bl = BlocklistManager(cfg['blocklist'], pf)
    bl.fetch_and_update()

    # 5. Inicia o IDS — agora com hook para o dashboard
    ids = IntrusionDetector(
        config=cfg['ids'],
        blocklist_manager=bl,
        interface=capture_iface,
        on_alert=push_event        # ← envia alertas para o dashboard
    )
    ids.start()

    # 6. Inicia o servidor web
    init_web(blocklist=bl, packet_filter=pf)
    start_server(host="0.0.0.0", port=5000)

    # 7. Agenda atualização da blocklist
    schedule.every(cfg['blocklist']['update_interval_hours']).hours.do(
        bl.fetch_and_update
    )

    # 8. Graceful shutdown
    def shutdown(sig, frame):
        logger.info("Encerrando Gatewatch...")
        ids.stop()
        if bridge:
            bridge.teardown()
        logger.info("Gatewatch encerrado.")
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    logger.info("🛡️  Gatewatch ativo!")
    logger.info("🌐 Dashboard em http://localhost:5000")

    # 9. Loop principal
    while True:
        schedule.run_pending()
        time.sleep(1)


if __name__ == "__main__":
    main()