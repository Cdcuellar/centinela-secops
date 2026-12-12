#!/bin/bash
# Auditoría de solo lectura: escaneo nmap de los servicios locales de la VM.
# Uso: audit_network.sh [objetivo]   (por defecto 127.0.0.1)
TARGET="${1:-127.0.0.1}"
MYIP=$(hostname -I | awk '{print $1}')
case "$TARGET" in
  127.0.0.1|localhost|"$MYIP") ;;
  *) echo "Objetivo no permitido: este agente solo audita la propia VM (127.0.0.1 o $MYIP)."; exit 1;;
esac
echo "== Escaneo nmap de $TARGET (puertos TCP más comunes, detección de versión) =="
sudo nmap -sS -sV -T4 --top-ports 200 "$TARGET"
echo
echo "== Prueba de FTP anónimo (si el puerto 21 está abierto) =="
sudo nmap -p 21 --script ftp-anon "$TARGET" | grep -E "21/tcp|ftp-anon|Anonymous" || echo "Puerto 21 cerrado"
echo
echo "== Reglas UFW activas (para saber qué está bloqueado desde fuera) =="
sudo ufw status verbose | grep -E "^Status|^Default" 
sudo ufw status | grep -E "DENY|REJECT" || echo "Sin reglas de bloqueo"
