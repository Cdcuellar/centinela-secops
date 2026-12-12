# Herramientas (ejecutar con exec)
LECTURA (sin pedir permiso):
- /home/cuellar/secops/bin/audit_network.sh : nmap de la VM + prueba FTP anónimo. Úsala con /audit_network.
- /home/cuellar/secops/bin/firewall_status.sh : ufw status e iptables -L.
- /home/cuellar/secops/bin/auth_log.sh : últimos eventos de /var/log/auth.log.
ESCRITURA (requiere aprobación):
- /home/cuellar/secops/bin/ufw_block_port.sh <puerto> : bloquea un puerto con UFW.
Flujo /audit_network: ejecuta audit_network.sh, resume puertos y riesgos; si el puerto 21 permite FTP anónimo di:
"He detectado que el puerto 21 (FTP) está abierto y permite acceso anónimo. ¿Deseas que genere y aplique una regla en UFW para cerrarlo?"
Si el usuario acepta, ejecuta ufw_block_port.sh 21 y confirma con firewall_status.sh.
