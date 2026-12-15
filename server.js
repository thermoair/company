require("dotenv").config();

const express = require("express");
const path = require("path");
const crypto = require("crypto");
const { createClient } = require("@supabase/supabase-js");

const app = express();
const PORT = process.env.PORT || 3000;
const TRES_DIAS = 3 * 24 * 60 * 60 * 1000;
const COLORES = ["#DBEAFE", "#DCFCE7", "#FEF9C3", "#FFEDD5", "#FFE4E6", "#F3E8FF", "#CFFAFE", "#F1F5F9"];
const TABLAS = { e: "escritorio", t: "tablon" };
const DUENO = { e: "usuario_id", t: "creado_por" };

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_KEY = process.env.SUPABASE_SECRET_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY;
const SESSION_SECRET = process.env.SESSION_SECRET || "cambiar_este_secreto_en_render";

if (!SUPABASE_URL || !SUPABASE_KEY) {
  console.error("Faltan SUPABASE_URL o SUPABASE_SECRET_KEY en las variables de entorno.");
}

const supabase = SUPABASE_URL && SUPABASE_KEY
  ? createClient(SUPABASE_URL, SUPABASE_KEY, { auth: { persistSession: false } })
  : null;

app.use(express.json({ limit: "1mb" }));
app.get("/ping", (req, res) => res.status(200).send("OK"));
app.use(express.static(path.join(__dirname, "public")));
app.use("/recursos", express.static(path.join(__dirname, "recursos")));

/* --- SESIÓN --- */
const firmar = (payload) => crypto.createHmac("sha256", SESSION_SECRET).update(payload).digest("base64url");

function crearTokenSesion(u) {
  const payload = Buffer.from(JSON.stringify({
    id: u.id,
    usuario: u.usuario,
    nombre: [u.nombre, u.apellido].filter(Boolean).join(" ").trim() || u.usuario,
    cargo: u.cargo || "",
    exp: Date.now() + TRES_DIAS
  })).toString("base64url");
  return `${payload}.${firmar(payload)}`;
}

function leerCookies(req) {
  return Object.fromEntries(
    (req.headers.cookie || "").split(";").map((p) => p.trim()).filter(Boolean).map((p) => {
      const i = p.indexOf("=");
      return i === -1 ? [p, ""] : [p.slice(0, i), decodeURIComponent(p.slice(i + 1))];
    })
  );
}

function obtenerSesion(req) {
  const token = leerCookies(req).ta_session;
  if (!token || !token.includes(".")) return null;
  const [payload, firma] = token.split(".");
  if (!payload || !firma) return null;
  const esperada = firmar(payload);
  if (firma.length !== esperada.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(firma), Buffer.from(esperada))) return null;
  try {
    const datos = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    return datos.exp && Date.now() <= datos.exp ? datos : null;
  } catch {
    return null;
  }
}

function passwordCoincide(ingresada, guardada) {
  if (!guardada) return false;
  if (ingresada === guardada) return true;
  const hex = crypto.createHash("sha256").update(ingresada).digest("hex");
  return hex === String(guardada).toLowerCase();
}

app.post("/api/login", async (req, res) => {
  try {
    if (!supabase) return res.status(500).json({ error: "El servidor no tiene configurada la conexión a Supabase." });
    const usuario = String(req.body.usuario || "").trim();
    const password = String(req.body.password || "");
    if (!usuario || !password) return res.status(400).json({ error: "Ingresa tu usuario y contraseña." });

    const { data: colaborador, error } = await supabase
      .from("colaboradores")
      .select("id, nombre, apellido, usuario, password_hash, cargo, activo")
      .ilike("usuario", usuario)
      .maybeSingle();

    if (error) {
      console.error("Error consultando colaboradores:", error.message);
      return res.status(500).json({ error: "Error al consultar la base de datos de colaboradores." });
    }
    if (!colaborador || colaborador.activo === false) return res.status(401).json({ error: "Usuario inactivo o no encontrado." });
    if (!passwordCoincide(password, colaborador.password_hash)) return res.status(401).json({ error: "Credenciales incorrectas." });

    res.cookie("ta_session", crearTokenSesion(colaborador), {
      httpOnly: true,
      sameSite: "lax",
      secure: req.secure || req.headers["x-forwarded-proto"] === "https",
      maxAge: TRES_DIAS,
      path: "/"
    });
    return res.json({
      autenticado: true,
      id: colaborador.id,
      usuario: colaborador.usuario,
      nombre: [colaborador.nombre, colaborador.apellido].filter(Boolean).join(" ").trim() || colaborador.usuario,
      cargo: colaborador.cargo || ""
    });
  } catch (err) {
    console.error("Error en /api/login:", err.message);
    return res.status(500).json({ error: "Error interno al iniciar sesión." });
  }
});

app.get("/api/sesion", (req, res) => {
  const s = obtenerSesion(req);
  if (!s) return res.status(401).json({ autenticado: false });
  res.json({ autenticado: true, id: s.id, usuario: s.usuario, nombre: s.nombre, cargo: s.cargo });
});

app.post("/api/logout", (req, res) => {
  res.clearCookie("ta_session", { path: "/" });
  res.json({ correcto: true });
});

// Dice qué tipo de clave está usando el servidor, sin mostrarla
function tipoClave(k = "") {
  if (k.startsWith("sb_")) return k.split("_").slice(0, 2).join("_");
  try { return JSON.parse(Buffer.from(k.split(".")[1], "base64url")).role; }
  catch { return "clave no reconocida"; }
}
console.log("Tipo de clave Supabase:", tipoClave(SUPABASE_KEY));

app.get("/api/estado", (req, res) => res.json({
  tipoClave: tipoClave(SUPABASE_KEY),
  geminiConfigurado: Boolean(process.env.GEMINI_API_KEY),
  supabaseConfigurado: Boolean(supabase)
}));

/* --- GEMINI --- */
const MODELOS = (process.env.GEMINI_MODELS || "gemini-3.8-flash,gemini-3.5-flash-lite,gemini-3.1-pro-preview")
  .split(",").map((m) => m.trim()).filter(Boolean);
const esperar = (ms) => new Promise((r) => setTimeout(r, ms));

async function consultarGemini(prompt) {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) throw new Error("Falta GEMINI_API_KEY en las variables de entorno.");
  let ultimoError = "No se pudo consultar Gemini.";

  for (const modelo of MODELOS) {
    for (let intento = 1; intento <= 2; intento++) {
      try {
        const r = await fetch(
          `https://generativelanguage.googleapis.com/v1beta/models/${modelo}:generateContent?key=${apiKey}`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              contents: [{ role: "user", parts: [{ text: prompt }] }],
              generationConfig: { temperature: 0.2, responseMimeType: "application/json" }
            })
          }
        );
        const datos = await r.json();
        if (r.ok) {
          const texto = datos.candidates?.[0]?.content?.parts?.map((p) => p.text || "").join("");
          if (!texto) throw new Error("Gemini devolvió una respuesta vacía.");
          return texto;
        }
        ultimoError = datos.error?.message || `Error HTTP ${r.status}`;
        if (r.status !== 429 && r.status !== 503) break;
        await esperar(1800);
      } catch (error) {
        ultimoError = error.message;
        await esperar(1000);
      }
    }
  }
  throw new Error(ultimoError);
}

function contextoFecha() {
  const zona = "America/Bogota";
  const ahora = new Date();
  const iso = (d) => new Intl.DateTimeFormat("en-CA", { timeZone: zona }).format(d);
  const dia = (d) => new Intl.DateTimeFormat("es-CO", { timeZone: zona, weekday: "long" }).format(d);
  const hora = new Intl.DateTimeFormat("es-CO", { timeZone: zona, hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).format(ahora);
  const calendario = Array.from({ length: 35 }, (_, i) => {
    const d = new Date(ahora.getTime() + i * 86400000);
    return `${dia(d)} ${iso(d)}`;
  }).join("\n");
  return `Hoy es ${dia(ahora)} ${iso(ahora)}, son las ${hora} en Colombia.\nCALENDARIO:\n${calendario}`;
}

/* --- TAREAS (SUPABASE) --- */
const limpio = (v, max) => String(v || "").trim().slice(0, max);
const ok = ({ data, error }) => { if (error) throw new Error(error.message); return data; };
const fallo = (status, msg) => Object.assign(new Error(msg), { status });

// Exige sesión y captura errores en todas las rutas de tareas
const ruta = (fn) => async (req, res) => {
  req.yo = obtenerSesion(req);
  if (!req.yo) return res.status(401).json({ error: "Inicia sesión." });
  try {
    res.json((await fn(req)) || { correcto: true });
  } catch (e) {
    console.error(e.message);
    res.status(e.status || 500).json({ error: e.message });
  }
};

// Fila de la base de datos -> nota de la pantalla
const aNota = (f, k, yo) => ({
  id: k + f.id,
  titulo: f.titulo,
  descripcion: f.descripcion || "",
  responsable: f.responsable || "",
  categoriaId: f.categoria_id,
  prioridad: f.prioridad,
  estado: f.estado,
  fecha: f.fecha_limite || "",
  hora: f.hora ? f.hora.slice(0, 5) : "",
  eliminada: f.eliminada,
  publica: k === "t",
  mia: String(f[DUENO[k]]) === String(yo.id)
});

const misCategorias = async (yo) =>
  ok(await supabase.from("tarea_categorias").select("*").eq("usuario_id", yo.id));

// Nota de la pantalla -> columnas
function columnas(d, categorias) {
  const titulo = limpio(d.titulo, 140);
  if (!titulo) throw fallo(400, "El pendiente necesita un título.");
  const fecha = /^\d{4}-\d{2}-\d{2}$/.test(d.fecha || "") ? d.fecha : null;
  const cat = categorias.find((c) => c.id === Number(d.categoriaId));
  return {
    titulo,
    descripcion: limpio(d.descripcion, 1000),
    responsable: limpio(d.responsable, 80),
    categoria_id: cat ? cat.id : null,
    prioridad: ["baja", "media", "alta", "urgente"].includes(d.prioridad) ? d.prioridad : "media",
    estado: ["pendiente", "en-proceso", "completada"].includes(d.estado) ? d.estado : "pendiente",
    fecha_limite: fecha,
    hora: fecha && /^([01]\d|2[0-3]):[0-5]\d$/.test(d.hora || "") ? d.hora : null
  };
}

async function purgar() {
  const limite = new Date(Date.now() - TRES_DIAS).toISOString();
  for (const tabla of Object.values(TABLAS)) ok(await supabase.from(tabla).delete().lt("eliminada", limite));
}

app.get("/api/datos", ruta(async ({ yo }) => {
  await purgar();
  const propias = ok(await supabase.from("escritorio").select("*").eq("usuario_id", yo.id).order("creado_en", { ascending: false }));
  const publicas = ok(await supabase.from("tablon").select("*").order("creado_en", { ascending: false }));
  const cats = ok(await supabase.from("tarea_categorias").select("*"));
  return {
    yo: yo.nombre,
    tareas: [
      ...propias.map((f) => aNota(f, "e", yo)),
      ...publicas.map((f) => aNota(f, "t", yo)).filter((t) => !t.eliminada || t.mia)
    ],
    categorias: cats.map((c) => ({ ...c, mia: String(c.usuario_id) === String(yo.id) }))
  };
}));

app.post("/api/chat", ruta(async ({ yo, body }) => {
  const texto = limpio(body.texto, 1200);
  if (!texto) throw fallo(400, "Escribe un mensaje.");
  const cats = await misCategorias(yo);
  const salida = JSON.parse(await consultarGemini(`
Eres el asistente de pendientes de ThermoAir (climatización y transporte).
${contextoFecha()}
Usuario que escribe: ${yo.nombre}
Categorías disponibles: ${JSON.stringify(cats)}
MENSAJE:
${texto}

Devuelve solo JSON:
{"respuesta":"confirmación corta y natural","tareas":[{"titulo":"","descripcion":"","responsable":"","categoriaId":null,"prioridad":"baja|media|alta|urgente","fecha":"YYYY-MM-DD o vacío","hora":"HH:MM o vacío"}]}

Reglas:
- Si no nombra a otra persona, el responsable es ${yo.nombre}.
- Las semanas van de lunes a domingo. "El jueves de la otra semana" o "de la próxima" es el jueves de la semana siguiente a la actual.
- Usa las fechas del CALENDARIO. Sin fecha indicada, déjala vacía.
- Pon hora solo si la menciona.
- Deduce la prioridad por la urgencia y la importancia; si no hay señales, "media".
- categoriaId: una categoría que encaje claramente; si ninguna encaja, null.
- Si el mensaje no pide ninguna tarea, devuelve tareas vacío y contesta en "respuesta".
- No inventes nombres, fechas ni datos.
- En "respuesta" llámalos siempre "pendientes", nunca "tareas".`));
  const filas = (salida.tareas || []).map((t) => ({ ...columnas(t, cats), usuario_id: yo.id }));
  if (filas.length) ok(await supabase.from("escritorio").insert(filas));
  return { respuesta: limpio(salida.respuesta, 600) || `Listo, creé ${filas.length} pendiente(s).` };
}));

app.patch("/api/tareas/:key", ruta(async ({ yo, body, params }) => {
  const k = params.key[0];
  const id = Number(params.key.slice(1));
  if (!TABLAS[k]) throw fallo(404, "No se encontró ese pendiente.");
  const fila = ok(await supabase.from(TABLAS[k]).select("*").eq("id", id).eq(DUENO[k], yo.id).maybeSingle());
  if (!fila) throw fallo(404, "No se encontró ese pendiente o no es tuyo.");

  const destino = "publica" in body ? (body.publica ? "t" : "e") : k;
  const nueva = columnas({ ...aNota(fila, k, yo), ...body }, await misCategorias(yo));
  nueva.eliminada = "papelera" in body ? (body.papelera ? new Date().toISOString() : null) : fila.eliminada;
  if (destino === "t") nueva.actualizado_en = new Date().toISOString();

  if (destino === k) {
    ok(await supabase.from(TABLAS[k]).update(nueva).eq("id", id));
  } else {
    // Primero se copia y luego se borra: si algo falla, no se pierde la tarea
    ok(await supabase.from(TABLAS[destino]).insert({ ...nueva, [DUENO[destino]]: yo.id, creado_en: fila.creado_en }));
    ok(await supabase.from(TABLAS[k]).delete().eq("id", id));
  }
}));

app.delete(["/api/papelera", "/api/papelera/:key"], ruta(async ({ yo, params }) => {
  for (const [k, tabla] of Object.entries(TABLAS)) {
    if (params.key && params.key[0] !== k) continue;
    let consulta = supabase.from(tabla).delete().eq(DUENO[k], yo.id).not("eliminada", "is", null);
    if (params.key) consulta = consulta.eq("id", Number(params.key.slice(1)));
    ok(await consulta);
  }
}));

app.post("/api/categorias", ruta(async ({ yo, body }) => {
  const titulo = limpio(body.titulo, 60);
  if (!titulo) throw fallo(400, "Falta el título.");
  ok(await supabase.from("tarea_categorias").insert({
    usuario_id: yo.id,
    titulo,
    descripcion: limpio(body.descripcion, 300),
    color: COLORES.includes(body.color) ? body.color : COLORES[0]
  }));
}));

app.delete("/api/categorias/:id", ruta(async ({ yo, params }) => {
  ok(await supabase.from("tarea_categorias").delete().eq("id", Number(params.id)).eq("usuario_id", yo.id));
}));

app.listen(PORT, () => console.log(`ThermoAir Tasks: http://localhost:${PORT}`));