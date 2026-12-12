#!/bin/bash
# Auditoría de solo lectura: estado del firewall (resumido para Telegram).
echo "== ufw status =="
sudo ufw status numbered
echo
echo "== iptables -L INPUT (política) =="
sudo iptables -L INPUT -n | head -1
echo
echo "== iptables -L ufw-user-input (reglas creadas por el usuario/agente) =="
sudo iptables -L ufw-user-input -n --line-numbers
