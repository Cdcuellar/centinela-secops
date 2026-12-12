#!/bin/bash
# Auditoría de solo lectura: últimos eventos de autenticación.
N="${1:-30}"
echo "== Últimas $N líneas relevantes de /var/log/auth.log =="
sudo grep -iE "failed|invalid|accepted|sudo|ftp" /var/log/auth.log | tail -n "$N"
