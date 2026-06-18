import subprocess
import logging
import platform
from dataclasses import dataclass

logger = logging.getLogger(__name__)

# Detecta se está rodando no Mac ou no Linux (Raspberry Pi)
IS_LINUX = platform.system() == "Linux"


@dataclass
class BridgeConfig:
    wan_iface: str
    lan_iface: str
    bridge_name: str


class NetworkBridge:
    def __init__(self, config: BridgeConfig):
        self.cfg = config

    def _run(self, cmd: str) -> bool:
        """Executa comando de sistema — simula no Mac, executa de verdade no Linux."""
        if not IS_LINUX:
            logger.debug(f"[SIMULAÇÃO] {cmd}")
            return True

        try:
            subprocess.run(cmd.split(), check=True, capture_output=True)
            return True
        except subprocess.CalledProcessError as e:
            logger.error(f"Comando falhou: {cmd} → {e.stderr.decode()}")
            return False

    def setup(self) -> bool:
        if not IS_LINUX:
            logger.info(f"[SIMULAÇÃO] Bridge {self.cfg.bridge_name} criada "
                        f"({self.cfg.wan_iface} + {self.cfg.lan_iface})")
            return True

        logger.info(f"Criando bridge {self.cfg.bridge_name}...")
        steps = [
            f"ip link add name {self.cfg.bridge_name} type bridge",
            f"ip link set {self.cfg.wan_iface} master {self.cfg.bridge_name}",
            f"ip link set {self.cfg.lan_iface} master {self.cfg.bridge_name}",
            f"ip link set {self.cfg.wan_iface} up",
            f"ip link set {self.cfg.lan_iface} up",
            f"ip link set {self.cfg.bridge_name} up",
            f"ip addr flush dev {self.cfg.bridge_name}",
        ]
        for step in steps:
            if not self._run(step):
                logger.error("Falha no setup da bridge.")
                return False

        logger.info("Bridge configurada com sucesso.")
        return True

    def teardown(self):
        if not IS_LINUX:
            logger.info("[SIMULAÇÃO] Bridge removida.")
            return

        self._run(f"ip link set {self.cfg.bridge_name} down")
        self._run(f"ip link delete {self.cfg.bridge_name} type bridge")
        logger.info("Bridge removida.")