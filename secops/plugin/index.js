// Plugin SecOps para OpenClaw.
// Comandos que NO pasan por el agente pesado (la CPU QEMU sin AVX lo hace muy lento):
//  - /audit_network : ejecuta nmap (lectura, autónomo) y pide a Ollama un análisis corto.
//  - /aprobar       : aplica la regla UFW propuesta (escritura, SOLO con aprobación explícita).
//  - /cancelar      : descarta la propuesta.
//  - /firewall, /auth_log : herramientas de lectura.
import { execFile } from "node:child_process";
import { promisify } from "node:util";
const run = promisify(execFile);
import { appendFile } from "node:fs/promises";

const BIN = "/home/cuellar/secops/bin";
const OLLAMA = "http://127.0.0.1:11434/api/generate";
const MODEL = "qwen2.5:1.5b";
const TTL_MS = 10 * 60 * 1000; // la propuesta caduca a los 10 minutos
let pending = null;            // { port, createdAt, by }

async function bitacora(evento, datos = {}) {
  // Rastro de auditoría: quién propuso/aprobó/canceló qué y cuándo.
  const linea = JSON.stringify({ fecha: new Date().toISOString(), evento, ...datos }) + "\n";
  try { await appendFile("/home/cuellar/secops/acciones.log", linea); } catch {}
}

async function sh(script, args = []) {
  try {
    const { stdout, stderr } = await run(`${BIN}/${script}`, args, { timeout: 180000, maxBuffer: 1 << 20 });
    return (stdout + (stderr ? "\n" + stderr : "")).trim();
  } catch (e) {
    return `Error ejecutando ${script}: ${e.message}`;
  }
}

async function analizar(salida) {
  const prompt =
    "Eres un auditor de seguridad. Analiza esta salida de nmap de una VM Ubuntu. " +
    "Responde en español, máximo 6 líneas: lista los puertos abiertos con su servicio y " +
    "di cuál es el mayor riesgo y por qué. No inventes datos. " +
    "En la ÚLTIMA línea escribe exactamente 'VULNERABLE: <número de puerto>' con el servicio vulnerable " +
    "expuesto más grave (por ejemplo acceso anónimo o versión insegura), o 'VULNERABLE: NINGUNO'.\n\n" + salida.slice(0, 2500);
  try {
    const r = await fetch(OLLAMA, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: MODEL, prompt, stream: false, options: { num_ctx: 2048, temperature: 0.2, num_predict: 220 } }),
      signal: AbortSignal.timeout(240000),
    });
    const j = await r.json();
    return (j.response || "").trim() || "(el modelo no devolvió texto)";
  } catch (e) {
    return `(no se pudo obtener el análisis del modelo: ${e.message})`;
  }
}


// ---- Chat rápido: responde mensajes de texto libre sin pasar por el agente pesado ----
const CHAT_SYS =
  "Eres Centinela, un asistente SecOps que vive en una VM Ubuntu de la Universidad del Cauca. " +
  "Responde en español, breve (máximo 4 líneas) y amable. Comandos disponibles: " +
  "/audit_network (escanea la VM con nmap y analiza), /firewall (estado UFW/iptables), " +
  "/auth_log (intentos de acceso en auth.log), /aprobar y /cancelar (aprobar o descartar una regla UFW). " +
  "El usuario te escribe desde Telegram en su celular, NO está en la terminal de la VM: nunca le des comandos de Linux " +
  "(nada de nmap, sudo, ufw ...). Si quiere escanear, ver puertos o el firewall, dile que escriba /audit_network o /firewall, " +
  "o que te lo pida con palabras (ej. \"escanea la red\"). Nunca digas que ejecutaste algo. " +
  "SOLO puedes hacer lo de esa lista: no puedes escanear otras máquinas o redes, instalar programas, navegar por internet " +
  "ni cambiar el firewall sin /aprobar. Si te piden algo fuera de eso, di claramente que no puedes. " +
  "No inventes datos: nada de IPs, puertos, versiones, usuarios ni resultados que no te hayan dado; si no lo sabes, dilo.";
const historial = new Map(); // senderId -> últimos mensajes

async function chatRapido(clave, texto) {
  const h = historial.get(clave) || [];
  h.push({ role: "user", content: texto.slice(0, 800) });
  try {
    const r = await fetch(OLLAMA.replace("/api/generate", "/api/chat"), {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        model: MODEL, stream: false,
        messages: [{ role: "system", content: CHAT_SYS }, ...h.slice(-6)],
        options: { num_ctx: 2048, temperature: 0.4, num_predict: 160 },
      }),
      signal: AbortSignal.timeout(120000),
    });
    const j = await r.json();
    let out = ((j.message && j.message.content) || "").trim() || "🤖 (sin respuesta del modelo)";
    if (/\b\d{1,3}(\.\d{1,3}){3}\b|```|\bsudo\s|\bnmap\s+-|\bufw\s+(status|allow|deny|enable)|\biptables\s+-|\bapt(-get)?\s+install/i.test(out))
      out = "Ese dato no lo tengo verificado y no quiero inventarlo. Puedo obtenerlo de forma real: " +
            "escribe /audit_network (puertos y servicios), /firewall (reglas) o /auth_log (accesos). /ayuda muestra todo.";
    h.push({ role: "assistant", content: out });
    historial.set(clave, h.slice(-6));
    return out;
  } catch (e) {
    return `🤖 No pude contactar al modelo local (${e.message}). Prueba /audit_network.`;
  }
}

const BOTONES = {
  blocks: [{
    type: "buttons",
    buttons: [
      { label: "✅ Aprobar", action: { type: "command", command: "/aprobar" }, style: "success" },
      { label: "❌ Cancelar", action: { type: "command", command: "/cancelar" }, style: "danger" },
    ],
  }],
};

async function auditar(ctx) {
  const t0 = Date.now();
  const salida = await sh("audit_network.sh");
  if (salida.startsWith("Error ejecutando"))
    return { text: `❌ No pude completar el escaneo, así que no doy resultados inventados.\n${salida.slice(0, 500)}` };
  let analisis = await analizar(salida);
  // 1) El LLM detecta: lee su veredicto estructurado y lo quita del texto mostrado
  const veredicto = (analisis.match(/VULNERABLE:\s*(\d{1,5}|NINGUNO)/i) || [])[1] || "NINGUNO";
  analisis = analisis.replace(/VULNERABLE:\s*(\d{1,5}|NINGUNO)\.?/gi, "").trim() || "(el modelo solo devolvió su veredicto, abajo)";
  // 2) Verificación contra datos reales (anti-alucinación)
  const reales = new Set((salida.match(/^(\d+)\/tcp\s+open/gm) || []).map((l) => l.split("/")[0]));
  const citados = [...analisis.matchAll(/(?:puerto\s+|\b)(\d{2,5})(?:\/(?:tcp|udp)|\b)/gi)].map((m) => m[1]);
  const inventados = [...new Set(citados)].filter((n) => !reales.has(n) && new RegExp(`(puerto\\s+${n}\\b|\\b${n}\\/(tcp|udp))`, "i").test(analisis));
  if (inventados.length)
    analisis += `\n⚠️ Verificación automática: el modelo mencionó ${inventados.map((n) => "el puerto " + n).join(", ")}, que nmap NO reportó. Ignora esa parte.`;
  const bloqueados = new Set((salida.match(/^(\d+)\/tcp\s+(?:DENY|REJECT)/gm) || []).map((l) => l.split("/")[0]));
  const ftpAnonimo = /Anonymous FTP login allowed/i.test(salida); // prueba ftp-anon de nmap
  const vistos = new Set();
  const puertos = (salida.match(/^\d+\/tcp\s+open\s+\S+/gm) || [])
    .filter((l) => { const p = l.split("/")[0]; if (vistos.has(p)) return false; vistos.add(p); return true; })
    .map((l) => bloqueados.has(l.split("/")[0]) ? `${l}  → 🛡️ bloqueado por UFW desde fuera` : l)
    .join("\n");
  // 3) Reglas de firewall laxas
  const laxo = [];
  if (/Status:\s*inactive/i.test(salida)) laxo.push("UFW está DESACTIVADO (todo el tráfico entrante pasa)");
  if (/Default:\s*allow \(incoming\)/i.test(salida)) laxo.push("la política por defecto PERMITE todo lo entrante");
  let texto =
    `🔎 Auditoría de la VM (${Math.round((Date.now() - t0) / 1000)} s)\n` +
    "🔧 Ejecuté: nmap -sS -sV --top-ports 200 (escaneo SYN silencioso) + nmap --script ftp-anon -p 21, sobre la propia VM\n\n" +
    `Puertos abiertos:\n${puertos || "ninguno"}\n\n🧠 Análisis del LLM (${MODEL}):\n${analisis}\n` +
    `\n🧠 Detección del LLM: ${veredicto.toUpperCase() === "NINGUNO" ? "ningún servicio vulnerable" : "puerto " + veredicto}` +
    `\n🔬 Verificación nmap ftp-anon: ${ftpAnonimo ? "acceso anónimo CONFIRMADO en el 21" : "sin acceso anónimo"}`;
  if (laxo.length) texto += `\n🧱 Firewall laxo: ${laxo.join("; ")}.`;
  if (ftpAnonimo && !bloqueados.has("21")) {
    pending = { port: 21, createdAt: Date.now(), by: ctx.senderId };
    await bitacora("propuesta", { puerto: 21, motivo: "FTP anónimo", llm: veredicto, usuario: ctx.senderId });
    if (veredicto !== "21") texto += "\n(El LLM no lo señaló; la propuesta se basa en la verificación de nmap.)";
    texto +=
      "\n\n⚠️ He detectado que el puerto 21 (FTP) está abierto y permite acceso anónimo. " +
      "¿Deseas que genere y aplique una regla en UFW para cerrarlo?\n" +
      "👇 Pulsa un botón (o escribe /aprobar o /cancelar). Válido 10 min.";
    return { text: texto, presentation: BOTONES };
  }
  if (veredicto !== "NINGUNO" && veredicto !== "21")
    texto += `\nℹ️ El LLM señaló el puerto ${veredicto}, pero no hay una prueba de nmap que lo confirme; no propongo cambios sin evidencia.`;
  if (bloqueados.has("21"))
    texto += "\n\n✅ El puerto 21 ya tiene una regla DENY en UFW: el FTP anónimo no es accesible desde otras máquinas. (El escaneo se hace desde la propia VM, por eso el servicio aún se ve local.)";
  return { text: texto };
}

const AYUDA =
  "🛡️ Centinela — comandos disponibles\n\n" +
  "🔎 /audit_network — escanea la VM con nmap y el LLM analiza los riesgos\n" +
  "🧱 /firewall — estado de UFW e iptables\n" +
  "📜 /auth_log — últimos accesos e intentos en auth.log\n" +
  "✅ /aprobar — aplica la regla UFW propuesta (requiere auditoría previa)\n" +
  "❎ /cancelar — descarta la regla propuesta\n" +
  "❓ /ayuda — muestra este menú\n\n" +
  "También puedes escribir normal: \"escanea la red\", \"muéstrame el firewall\", \"revisa los accesos\".\n" +
  "Lectura = automática · Cambios en el firewall = solo con tu /aprobar.";

async function aprobar() {
  if (!pending || Date.now() - pending.createdAt > TTL_MS) {
    pending = null;
    return { text: "No hay ninguna acción pendiente de aprobación. Ejecuta /audit_network primero." };
  }
  const port = pending.port;
  pending = null;
  const res = await sh("ufw_block_port.sh", [String(port)]);
  await bitacora("aprobada", { puerto: port, resultado: res.includes("DENY") ? "aplicada" : "revisar" });
  return { text: `✅ Aprobado. Regla aplicada para el puerto ${port}:\n\n${res.slice(-1500)}` };
}

async function cancelar() {
  const had = !!pending;
  if (had) await bitacora("cancelada", { puerto: pending.port });
  pending = null;
  return { text: had ? "❎ Acción cancelada. No se modificó el firewall." : "No había acciones pendientes." };
}

function register(api) {
  api.on(
    "before_agent_reply",
    async (event, ctx) => {
      const texto = (event.cleanedBody || "").trim();
      if (!texto) return;
      console.log("[secops] mensaje recibido por el hook:", texto.slice(0, 60));
      // Botones de Telegram: pueden llegar como texto "/aprobar" o "callback_data: /aprobar"
      const boton = texto.replace(/^callback_data:\s*/i, "").trim().toLowerCase();
      if (/^\/?aprobar(@\w+)?$/.test(boton)) return { handled: true, reply: await aprobar() };
      if (/^\/?cancelar(@\w+)?$/.test(boton)) return { handled: true, reply: await cancelar() };
      if (texto.startsWith("/")) return; // los demás comandos siguen su camino normal
      const clave = (ctx && (ctx.senderId || ctx.sessionKey)) || "default";
      const t = texto.toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "");
      // Intenciones de solo lectura → se ejecuta la herramienta directamente (autónomo según TOOLS.md)
      if (/(escane|nmap|audit|puerto|vulnerab|servicios abiertos|la red|\bres\b)/.test(t))
        return { handled: true, reply: await auditar(ctx || {}) };
      if (/(firewall|ufw|iptables|reglas)/.test(t))
        return { handled: true, reply: { text: (await sh("firewall_status.sh")).slice(0, 3500) } };
      if (/(auth|log|acceso|login|intentos|ssh|sudo)/.test(t))
        return { handled: true, reply: { text: (await sh("auth_log.sh", ["20"])).slice(0, 3500) } };
      if (/(ayud|comando|que puedes|que haces|que sabes|puedes hacer|funcion|opcion|capacidad|para que sirve|quien eres|que eres|menu|help|instrucc|como te uso|como funcionas)/.test(t))
        return { handled: true, reply: { text: AYUDA } };
      if (/^(si|sí|dale|ok|aprob|aplica|hazlo|cierr)/.test(t) && pending)
        return { handled: true, reply: { text: "Para aplicar cambios en el firewall necesito tu aprobación explícita: responde /aprobar (o /cancelar)." } };
      return { handled: true, reply: { text: await chatRapido(clave, texto) } };
    },
    { eligibleTriggers: ["user"] },
  );

  api.registerCommand({
    name: "ayuda",
    description: "Lista los comandos del bot",
    requireAuth: true,
    handler: async () => ({ text: AYUDA }),
  });

  api.registerCommand({
    name: "audit_network",
    description: "Audita la VM con nmap y analiza el resultado con el LLM local",
    requireAuth: true,
    handler: (ctx) => auditar(ctx),
  });

  api.registerCommand({
    name: "aprobar",
    description: "Aprueba y aplica la regla UFW propuesta por la auditoría",
    requireAuth: true,
    handler: () => aprobar(),
  });

  api.registerCommand({
    name: "cancelar",
    description: "Descarta la acción de hardening pendiente",
    requireAuth: true,
    handler: () => cancelar(),
  });

  api.registerCommand({
    name: "firewall",
    description: "Muestra el estado del firewall (solo lectura)",
    requireAuth: true,
    handler: async () => ({ text: (await sh("firewall_status.sh")).slice(0, 3500) }),
  });

  api.registerCommand({
    name: "auth_log",
    description: "Muestra los últimos eventos de autenticación (solo lectura)",
    requireAuth: true,
    handler: async () => ({ text: (await sh("auth_log.sh", ["20"])).slice(0, 3500) }),
  });
}

export default {
  id: "secops",
  name: "SecOps Centinela",
  description: "Auditoría y hardening de la VM por Telegram (nmap + Ollama + UFW con aprobación)",
  register,
};
