# Centinela — Agente SecOps con OpenClaw, Ollama y Telegram

Microproyecto 2026-2 · Énfasis 3: Aplicaciones y Servicios Telemáticos · Universidad del Cauca
**Opción 2: SecOps AI with OpenClaw** — Carlos Daniel Cuellar Antury

Agente de seguridad que vive en una VM Ubuntu 24.04 de la universidad, se controla por Telegram
(@unibot_centinela_bot) y usa un **LLM local cuantizado en Ollama** (`qwen2.5:1.5b`, CPU).
Audita la propia VM con nmap, analiza el resultado con el LLM y **solo modifica el firewall (UFW)
con aprobación explícita del usuario**.

## Demo (flujo pedido en la guía)
```
Usuario: /audit_network
Bot:     🔎 Auditoría de la VM (≈40 s)
         Puertos abiertos: 21/tcp ftp · 631/tcp ipp · 7070/tcp
         🧠 Análisis del LLM ...
         🧠 Detección del LLM: puerto 21   🔬 Verificación nmap ftp-anon: CONFIRMADO
         ⚠️ He detectado que el puerto 21 (FTP) está abierto y permite acceso anónimo.
            ¿Deseas que genere y aplique una regla en UFW para cerrarlo?
            [ ✅ Aprobar y cerrar el 21 ]  [ ❌ Cancelar ]      ← botones de Telegram
Usuario: (pulsa ✅ Aprobar)
Bot:     ✅ Regla aplicada: 21/tcp DENY IN
```

## Comandos
| Comando | Tipo | Qué hace |
|---|---|---|
| `/audit_network` | lectura (autónomo) | `nmap -sS -sV --top-ports 200` (SYN silencioso) + `nmap --script ftp-anon -p 21` sobre la propia VM; análisis del LLM |
| `/firewall` | lectura | `ufw status numbered`, política INPUT y cadena `ufw-user-input` de iptables |
| `/auth_log` | lectura | últimos eventos de `/var/log/auth.log` |
| `/aprobar` (botón ✅) | **escritura** | aplica la regla UFW propuesta (caduca a los 10 min) |
| `/cancelar` (botón ❌) | — | descarta la propuesta |
| `/ayuda` | — | lista de comandos |

También entiende lenguaje natural ("escanea la red", "muéstrame el firewall", "qué puedes hacer").

## Arquitectura (híbrida)
```
Telegram ──► OpenClaw gateway (systemd, loopback:18789)
               └─ plugin secops (secops/plugin)
                    ├─ comandos /...  → scripts secops/bin  (lectura / escritura con aprobación)
                    ├─ hook before_agent_reply → router de intenciones + chat rápido
                    └─ Ollama 127.0.0.1:11434 (qwen2.5:1.5b) → análisis y conversación
```
**Por qué híbrida:** la VM corre en QEMU con una CPU sin AVX2/FMA, así que el modelo procesa
~4 tokens/s y el prompt completo del agente de OpenClaw (4000–6400 tokens) tardaba más de 4 minutos
por turno. El plugin ejecuta las herramientas de forma determinista y le da al LLM solo un prompt
corto: ~40 s por auditoría y respuestas de chat casi inmediatas. El LLM sigue siendo local
(requisito), pero **no decide acciones**: solo analiza y conversa.

## Detección: el LLM detecta, el código verifica
El LLM recibe la salida en texto plano de nmap, la analiza y termina con `VULNERABLE: <puerto>`.
Antes de proponer un cambio, el código lo contrasta con la prueba real `nmap --script ftp-anon`:
- LLM y nmap coinciden → se propone la regla con botones.
- nmap confirma pero el LLM no lo señaló → se propone igual, indicándolo (la seguridad no depende del modelo).
- el LLM señala algo que nmap no confirma → se informa, **sin proponer cambios sin evidencia**.
La auditoría también marca **firewall laxo** (UFW inactivo o política entrante `allow`).

## Guardrails
- **Lectura autónoma / escritura con aprobación:** el firewall solo cambia con `/aprobar`; un "sí" escrito no basta.
- **Alcance:** `audit_network.sh` solo acepta 127.0.0.1, localhost o la IP de la VM.
- **Autoprotección:** `ufw_block_port.sh` se niega a bloquear 7070 (AnyDesk), 18789 (gateway) y 11434 (Ollama) y siempre permite 7070 antes de activar UFW.
- **Sin alucinaciones de datos:** la lista de puertos la imprime el código desde nmap; un verificador marca puertos que el LLM mencione y nmap no reportó; el chat reemplaza respuestas con IPs o comandos inventados.
- **Resistente a inyección:** la propuesta de cierre la dispara el código al leer `Anonymous FTP login allowed`, no el texto del LLM.
- **Acceso:** solo usuarios emparejados (`openclaw pairing approve telegram <código>`).
- **Rastro de auditoría:** `~/secops/acciones.log` (propuesta / aprobada / cancelada).
- **Exec approvals** del agente OpenClaw: `secops/exec-approvals.json` (allowlist de lectura, `askFallback: deny`).

## Requisitos
| Componente | Versión usada |
|---|---|
| Ubuntu | 24.04.3 LTS (VM QEMU, 8 vCPU sin AVX2, 58 GiB RAM, 59 GB disco) |
| Ollama | CPU, modelo `qwen2.5:1.5b` (también probado `qwen2.5:7b`, demasiado lento sin AVX) |
| Node.js / npm | 24.x / 11.x (NodeSource) |
| OpenClaw | 2026.12.8 |
| Paquetes | `nmap`, `ufw`, `vsftpd` (escenario de demo), `iptables` |
| Telegram | bot creado con @BotFather |

Permisos: los scripts de `secops/bin` son ejecutables (`chmod +x`); el usuario del bot necesita `sudo`
sin contraseña **solo** para `nmap`, `ufw` e `iptables` (ver `infra/sudoers-secops.example`).

## Estructura
```
secops/
  bin/             audit_network.sh · firewall_status.sh · auth_log.sh · ufw_block_port.sh
  plugin/          index.js · openclaw.plugin.json · package.json
  workspace/       AGENTS.md · SOUL.md · IDENTITY.md · USER.md · TOOLS.md (recortados)
  TOOLS.md         definición de herramientas para el agente
  exec-approvals.json
infra/             watchdog de AnyDesk, override de Ollama, sudoers de ejemplo
```

## Instalación (resumen)
```bash
# 1. Base
sudo apt install -y nmap ufw vsftpd
curl -fsSL https://ollama.com/install.sh | sh && ollama pull qwen2.5:1.5b
sudo mkdir -p /etc/systemd/system/ollama.service.d && sudo cp infra/ollama-rapido.conf /etc/systemd/system/ollama.service.d/
sudo systemctl daemon-reload && sudo systemctl restart ollama
# 2. Node 24 + OpenClaw
sudo npm install -g openclaw@latest
openclaw onboard --non-interactive --mode local --auth-choice ollama \
  --custom-base-url http://127.0.0.1:11434 --custom-model-id qwen2.5:1.5b \
  --gateway-port 18789 --gateway-bind loopback --install-daemon --accept-risk
# 3. Herramientas y plugin
cp -r secops ~/secops && chmod +x ~/secops/bin/*.sh
cp ~/secops/workspace/*.md ~/.openclaw/workspace/
openclaw approvals set --file ~/secops/exec-approvals.json
openclaw plugins install --link --force ~/secops/plugin && openclaw plugins enable secops
openclaw config set plugins.entries.secops.hooks.allowConversationAccess true
openclaw config set channels.telegram.capabilities.inlineButtons dm   # botones Aprobar/Cancelar
# 4. Telegram (token de @BotFather, nunca en el repositorio)
openclaw channels add telegram      # pega el token cuando lo pida
openclaw gateway restart
# 5. sudo de privilegio mínimo para el bot
sudo cp infra/sudoers-secops.example /etc/sudoers.d/secops && sudo visudo -cf /etc/sudoers.d/secops
```
Escenario de la demo: `anonymous_enable=YES` en `/etc/vsftpd.conf`. Para repetirla después de cerrar el puerto:
`sudo ufw delete deny 21/tcp`.

## Notas
- `plugin/openclaw.plugin.json` necesita `"activation": {"onStartup": true}`; sin eso OpenClaw 2026.12 no carga el plugin al arrancar y los comandos no se registran.
- El token del bot y la configuración de OpenClaw (`~/.openclaw/`) **no** están en el repositorio.
