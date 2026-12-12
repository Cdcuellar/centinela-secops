#!/bin/bash
# Reinicia AnyDesk si el proceso de bandeja del usuario desaparece (cron cada minuto).
# Ruta en la VM: /usr/local/bin/anydesk-watchdog.sh
if ! pgrep -u cuellar -f "anydesk --tray" >/dev/null; then
  echo "$(date -Is) anydesk --tray no encontrado; reiniciando servicio" >> /var/log/anydesk-watchdog.log
  systemctl restart anydesk
fi
