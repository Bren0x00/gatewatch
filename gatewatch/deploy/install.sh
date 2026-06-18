#!/usr/bin/env bash
# Instalador do Gatewatch para Raspberry Pi OS / Debian.
# Uso (como root):  sudo bash deploy/install.sh
set -euo pipefail

TARGET=/opt/gatewatch
PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

log() { echo -e "[Gatewatch] $*"; }

if [ "$(id -u)" -ne 0 ]; then
    echo "Execute como root: sudo bash deploy/install.sh"; exit 1
fi

log "Instalando dependencias do sistema..."
apt-get update
apt-get install -y python3 python3-venv python3-pip nftables

log "Copiando arquivos para $TARGET ..."
mkdir -p "$TARGET"
cp -r "$PROJECT_DIR"/. "$TARGET"/
mkdir -p "$TARGET/data"
touch "$TARGET/data/blocked_ips.txt"

log "Criando ambiente virtual e instalando dependencias Python..."
python3 -m venv "$TARGET/venv"
"$TARGET/venv/bin/pip" install --upgrade pip
"$TARGET/venv/bin/pip" install -r "$TARGET/requirements.txt"

log "Instalando o servico systemd..."
cp "$TARGET/deploy/gatewatch.service" /etc/systemd/system/gatewatch.service
systemctl daemon-reload
systemctl enable nftables 2>/dev/null || true
systemctl start  nftables 2>/dev/null || true
systemctl enable gatewatch
systemctl restart gatewatch

sleep 2
if systemctl is-active --quiet gatewatch; then
    log "Servico ATIVO."
    log "  Status: systemctl status gatewatch"
    log "  Logs:   journalctl -u gatewatch -f"
    log "  Painel: http://<ip-do-dispositivo>:5000/"
else
    log "ATENCAO: o servico nao iniciou. Verifique:"
    log "  journalctl -u gatewatch -n 40 --no-pager"
fi
