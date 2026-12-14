require("dotenv").config();

const express = require("express");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const { createClient } = require("@supabase/supabase-js");

const app = express();
const PORT = process.env.PORT || 3000;
const ARCHIVO = path.join(__dirname, "data.json");
const TRES_DIAS = 3 * 24 * 60 * 60 * 1000;
const COLORES = ["#DBEAFE", "#DCFCE7", "#FEF9C3", "#FFEDD5", "#FFE4E6", "#F3E8FF", "#CFFAFE", "#F1F5F9"];

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
const SESSION_SECRET = process.env.SESSION_SECRET || "cambiar_este_secreto_en_render";

if (!SUPABASE_URL || !SUPABASE_KEY) {
  console.error("Faltan SUPABASE_URL o SUPABASE_SERVICE_ROLE_KEY en las variables de entorno.");
}

const supabase = SUPABASE_URL && SUPABASE_KEY
  ? createClient(SUPABASE_URL, SUPABASE_KEY, { auth: { persistSession: false } })
  : null;

app.use(express.json({ limit: "1mb" }));

// Ruta ligera para mantener el servicio despierto sin gastar tokens ni base de datos.
app.get("/ping", (req, res) => res.status(200).send("OK"));

app.use(express.static(path.join(__dirname, "public")));

/* --- MANEJO DE COOKIE DE SESIÓN --- */
function firmar(payloadBase64) {
  return crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(payloadBase64)
    .digest("base64url");
}

function crearTokenSesion(usuarioObj) {
  const payload = Buffer.from(JSON.stringify({
    id: usuarioObj.id,
    usuario: usuarioObj.usuario,
    nombre: [usuarioObj.nombre, usuarioObj.apellido].filter(Boolean).join(" ").trim() || usuarioObj.usuario,
    cargo: usuarioObj.cargo || "",
    exp: Date.now() + TRES_DIAS
  })).toString("base64url");
  return `${payload}.${firmar(payload)}`;
}

function leerCookies(req) {
  const header = req.headers.cookie || "";
  return Object.fromEntries(
    header.split(";").map((part) => part.trim()).filter(Boolean).map((part) => {
      const idx = part.indexOf("=");
      return idx === -1 ? [part, ""] : [part.slice(0, idx), decodeURIComponent(part.slice(idx + 1))];
    })
  );
}

function obtenerSesion(req) {
  const cookies = leerCookies(req);
  const token = cookies.ta_session;
  if (!token || !token.includes(".")) return null;
  const [payload, firma] = token.split(".");
  if (!payload || !firma) return null;
  const esperada = firmar(payload);
  if (firma.length !== esperada.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(firma), Buffer.from(esperada))) return null;
  try {
    const datos = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (!datos.exp || Date.now() > datos.exp) return null;
    return datos;
  } catch {
    return null;
  }
}

function passwordCoincide(passwordIngresada, hashGuardado) {
  if (!hashGuardado) return false;
  if (passwordIngresada === hashGuardado) return true;
  const sha256Hex = crypto.createHash("sha256").update(passwordIngresada).digest("hex");
  return sha256Hex.toLowerCase() === String(hashGuardado).toLowerCase();
}

/* --- RUTAS DE AUTENTICACIÓN (COLABORADORES EN SUPABASE) --- */
app.post("/api/login", async (req, res) => {
  try {
    if (!supabase) {
      return res.status(500).json({ error: "El servidor no tiene configurada la conexión a Supabase." });
    }

    const usuarioInput = String(req.body.usuario || "").trim();
    const passwordInput = String(req.body.password || "");

    if (!usuarioInput || !passwordInput) {
      return res.status(400).json({ error: "Ingresa tu usuario y contraseña." });
    }

    const { data: colaborador, error } = await supabase
      .from("colaboradores")
      .select("id, nombre, apellido, usuario, password_hash, cargo, activo")
      .ilike("usuario", usuarioInput)
      .maybeSingle();

    if (error) {
      console.error("Error consultando colaboradores:", error.message);
      return res.status(500).json({ error: "Error al consultar la base de datos de colaboradores." });
    }

    if (!colaborador || colaborador.activo === false) {
      return res.status(401).json({ error: "Usuario inactivo o no encontrado." });
    }

    if (!passwordCoincide(passwordInput, colaborador.password_hash)) {
      return res.status(401).json({ error: "Credenciales incorrectas." });
    }

    const token = crearTokenSesion(colaborador);
    const esSeguro = req.secure || req.headers["x-forwarded-proto"] === "https";

    res.cookie("ta_session", token, {
      httpOnly: true,
      sameSite: "lax",
      secure: esSeguro,
      maxAge: TRES_DIAS,
      path: "/"
    });

    const nombreCompleto = [colaborador.nombre, colaborador.apellido].filter(Boolean).join(" ").trim();

    return res.json({
      autenticado: true,
      id: colaborador.id,
      usuario: colaborador.usuario,
      nombre: nombreCompleto || colaborador.usuario,
      cargo: colaborador.cargo || ""
    });
  } catch (err) {
    console.error("Error en /api/login:", err.message);
    return res.status(500).json({ error: "Error interno al iniciar sesión." });
  }
});

app.get("/api/sesion", (req, res) => {
  const sesion = obtenerSesion(req);
  if (!sesion) {
    return res.status(401).json({ autenticado: false });
  }
  return res.json({
    autenticado: true,
    id: sesion.id,
    usuario: sesion.usuario,
    nombre: sesion.nombre,
    cargo: sesion.cargo
  });
});

app.post("/api/logout", (req, res) => {
  res.clearCookie("ta_session", { path: "/" });
  return res.json({ correcto: true });
});

/* --- BASE LOCAL DE RESPALDO Y GEMINI --- */
let db = { tareas: [], categorias: [], siguienteId: 1 };
if (fs.existsSync(ARCHIVO)) db = { ...db, ...JSON.parse(fs.readFileSync(ARCHIVO, "utf8")) };
const guardar = () => fs.writeFileSync(ARCHIVO, JSON.stringify(db, null, 2));

function purgar() {
  const antes = db.tareas.length;
  db.tareas = db.tareas.filter((t) => !t.eliminada || Date.now() - Date.parse(t.eliminada) < TRES_DIAS);
  if (antes !== db.tareas.length) guardar();
}
setInterval(purgar, 60 * 60 * 1000);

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

const limpio = (v, max) => String(v || "").trim().slice(0, max);
const mismo = (a, b) => a.toLowerCase() === b.toLowerCase();

function normalizarTarea(d) {
  const titulo = limpio(d.titulo, 140);
  if (!titulo) throw new Error("La tarea necesita un título.");
  const fecha = /^\d{4}-\d{2}-\d{2}$/.test(d.fecha || "") ? d.fecha : "";
  const responsable = limpio(d.responsable, 80);
  const categoria = db.categorias.find((c) => c.id === Number(d.categoriaId) && mismo(c.dueno, responsable));
  return {
    titulo,
    descripcion: limpio(d.descripcion, 1000),
    responsable,
    categoriaId: categoria ? categoria.id : null,
    prioridad: ["baja", "media", "alta", "urgente"].includes(d.prioridad) ? d.prioridad : "media",
    estado: ["pendiente", "en-proceso", "completada"].includes(d.estado) ? d.estado : "pendiente",
    fecha,
    hora: fecha && /^([01]\d|2[0-3]):[0-5]\d$/.test(d.hora || "") ? d.hora : ""
  };
}

function crearTarea(datos) {
  const tarea = { id: db.siguienteId++, ...normalizarTarea(datos), eliminada: null, creada: new Date().toISOString() };
  db.tareas.unshift(tarea);
  return tarea;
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

app.get("/api/estado", (req, res) => res.json({
  geminiConfigurado: Boolean(process.env.GEMINI_API_KEY),
  supabaseConfigurado: Boolean(supabase)
}));

app.get("/api/datos", (req, res) => {
  purgar();
  res.json({ tareas: db.tareas, categorias: db.categorias });
});

app.post("/api/chat", async (req, res) => {
  const texto = limpio(req.body.texto, 1200);
  const usuario = limpio(req.body.usuario, 80);
  if (!texto || !usuario) return res.status(400).json({ error: "Escribe tu nombre y un mensaje." });

  try {
    const salida = JSON.parse(await consultarGemini(`
Eres el asistente de tareas de ThermoAir (climatización y transporte).
${contextoFecha()}
Usuario que escribe: ${usuario}
Categorías disponibles (cada una pertenece a su "dueno"): ${JSON.stringify(db.categorias)}
MENSAJE:
${texto}

Devuelve solo JSON:
{"respuesta":"confirmación corta y natural","tareas":[{"titulo":"","descripcion":"","responsable":"","categoriaId":null,"prioridad":"baja|media|alta|urgente","fecha":"YYYY-MM-DD o vacío","hora":"HH:MM o vacío"}]}

Reglas:
- Si no nombra a otra persona, el responsable es ${usuario}.
- Las semanas van de lunes a domingo. "El jueves de la otra semana" o "de la próxima" es el jueves de la semana siguiente a la actual.
- Usa las fechas del CALENDARIO. Sin fecha indicada, déjala vacía.
- Pon hora solo si la menciona.
- Deduce la prioridad por la urgencia y la importancia; si no hay señales, "media".
- categoriaId: una categoría del responsable que encaje claramente; si ninguna encaja, null.
- Si el mensaje no pide ninguna tarea, devuelve tareas vacío y contesta en "respuesta".
- No inventes nombres, fechas ni datos.`));

    const creadas = (salida.tareas || []).map(crearTarea);
    guardar();
    res.status(201).json({ creadas, respuesta: limpio(salida.respuesta, 600) || `Listo, creé ${creadas.length} tarea(s).` });
  } catch (error) {
    console.error("Error en el chat:", error.message);
    res.status(503).json({ error: error.message });
  }
});

app.patch("/api/tareas/:id", (req, res) => {
  const t = db.tareas.find((x) => x.id === Number(req.params.id));
  if (!t) return res.status(404).json({ error: "No se encontró esa tarea." });
  try {
    Object.assign(t, normalizarTarea({ ...t, ...req.body }));
    if ("papelera" in req.body) t.eliminada = req.body.papelera ? new Date().toISOString() : null;
    guardar();
    res.json(t);
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

app.delete(["/api/papelera", "/api/papelera/:id"], (req, res) => {
  const id = req.params.id ? Number(req.params.id) : null;
  db.tareas = db.tareas.filter((t) => !t.eliminada || (id !== null && t.id !== id));
  guardar();
  res.json({ correcto: true });
});

app.post("/api/categorias", (req, res) => {
  const dueno = limpio(req.body.dueno, 80);
  const titulo = limpio(req.body.titulo, 60);
  if (!dueno || !titulo) return res.status(400).json({ error: "Falta el nombre o el título." });
  const categoria = {
    id: db.siguienteId++, dueno, titulo,
    descripcion: limpio(req.body.descripcion, 300),
    color: COLORES.includes(req.body.color) ? req.body.color : COLORES[0]
  };
  db.categorias.push(categoria);
  guardar();
  res.status(201).json(categoria);
});

app.delete("/api/categorias/:id", (req, res) => {
  const id = Number(req.params.id);
  db.categorias = db.categorias.filter((c) => c.id !== id);
  db.tareas.forEach((t) => { if (t.categoriaId === id) t.categoriaId = null; });
  guardar();
  res.json({ correcto: true });
});

app.listen(PORT, () => console.log(`ThermoAir Tasks: http://localhost:${PORT}`));