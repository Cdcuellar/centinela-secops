#!/bin/bash
# ESCRITURA (requiere aprobación explícita del usuario por Telegram):
# bloquea un puerto TCP con UFW, asegurando que el firewall quede activo sin cortar AnyDesk.
PORT="$1"
if ! [[ "$PORT" =~ ^[0-9]+$ ]] || [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
  echo "Uso: ufw_block_port.sh <puerto>"; exit 1
fi
case "$PORT" in 7070|18789|11434) echo "Puerto $PORT protegido (AnyDesk/OpenClaw/Ollama). No se bloquea."; exit 1;; esac
sudo ufw allow 7070/tcp comment 'AnyDesk' >/dev/null
sudo ufw deny "$PORT"/tcp comment "Bloqueado por agente SecOps"
sudo ufw --force enable
echo "Regla aplicada. Estado actual:"
sudo ufw status numbered
