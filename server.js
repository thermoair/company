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

const limpio = (v, max) => String(v || "").trim().slice(0, max);
const sha256 = (v) => crypto.createHash("sha256").update(String(v)).digest("hex");
const num = (v) => parseFloat(String(v ?? "").replace(/\./g, "").replace(",", ".")) || 0;
const esperar = (ms) => new Promise((r) => setTimeout(r, ms));
const ok = ({ data, error }) => {
  if (error) throw new Error(error.message);
  return data;
};
const fallo = (status, msg) => Object.assign(new Error(msg), { status });

const ahoraBogota = () => {
  const d = new Date();
  return {
    fecha: new Intl.DateTimeFormat("en-CA", { timeZone: "America/Bogota" }).format(d),
    hora: d.toLocaleTimeString("en-US", {
      timeZone: "America/Bogota",
      hour: "2-digit",
      minute: "2-digit",
      hour12: true
    })
  };
};

const firmar = (payload) =>
  crypto.createHmac("sha256", SESSION_SECRET).update(payload).digest("base64url");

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
    (req.headers.cookie || "").split(";")
      .map((p) => p.trim())
      .filter(Boolean)
      .map((p) => {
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
  return sha256(ingresada) === String(guardada).toLowerCase();
}

const limpiarNombre = (v) =>
  String(v ?? "").trim().normalize("NFD").replace(/[\u0300-\u036f]/g, "")
    .replace(/[^a-zA-Z\s]/g, " ").replace(/\s+/g, " ").trim();

function generarUsuarioBase(nombreRaw, apellidoRaw, ccLimpia, fechaNac) {
  const pNom = limpiarNombre(nombreRaw).toLowerCase().split(" ").filter(Boolean);
  const pApe = limpiarNombre(apellidoRaw).toLowerCase().split(" ").filter(Boolean);
  const pFec = String(fechaNac || "").split("-");
  if (!pNom.length || !pApe.length || ccLimpia.length < 2 || pFec.length !== 3) return "";

  const n1 = pNom[0][0].toUpperCase();
  const n2 = pNom.length > 1 ? pNom[1][0].toLowerCase() : "";
  const dia = pFec[2].padStart(2, "0");
  return `${n1}${n2}${pApe[0]}${dia}${ccLimpia.slice(-2)}`;
}

async function usuarioUnico(base) {
  let candidato = base;
  for (let i = 1; i <= 50; i++) {
    const { data, error } = await supabase
      .from("colaboradores").select("id").ilike("usuario", candidato).maybeSingle();
    if (error) throw new Error(error.message);
    if (!data) return candidato;
    candidato = `${base}${i + 1}`;
  }
  throw fallo(409, "No se pudo asignar un usuario único.");
}

app.post("/api/usuarios/registro", async (req, res) => {
  try {
    if (!supabase) return res.status(500).json({ error: "Falta conexión a Supabase." });

    const nombre = limpio(req.body.nombre, 80);
    const apellido = limpio(req.body.apellido, 80);
    const cc = String(req.body.cc || "").replace(/\D/g, "");
    const fecha_nacimiento = /^\d{4}-\d{2}-\d{2}$/.test(req.body.fecha_nacimiento || "") ? req.body.fecha_nacimiento : null;
    const telefono = limpio(req.body.telefono, 30) || null;
    const correo = limpio(req.body.correo, 120) || null;

    if (!nombre || !apellido || cc.length < 4 || !fecha_nacimiento) {
      return res.status(400).json({ error: "Completa nombre, apellido, documento y fecha de nacimiento." });
    }

    const base = generarUsuarioBase(nombre, apellido, cc, fecha_nacimiento);
    if (!base) return res.status(400).json({ error: "Datos inválidos para generar usuario." });

    const usuario = await usuarioUnico(base);
    const { data, error } = await supabase
      .from("colaboradores")
      .insert([{
        nombre, apellido, cc, telefono, correo, fecha_nacimiento,
        direccion: null, ciudad: null, cargo: null,
        activo: true,
        usuario,
        password_hash: sha256(cc)
      }])
      .select("id, usuario")
      .single();

    if (error) return res.status(400).json({ error: error.message });
    return res.status(201).json({ ok: true, id: data.id, usuario: data.usuario });
  } catch (err) {
    console.error("Error en /api/usuarios/registro:", err.message);
    return res.status(err.status || 500).json({ error: err.message || "Error al registrar usuario." });
  }
});

app.post("/api/login", async (req, res) => {
  try {
    if (!supabase) {
      return res.status(500).json({ error: "El servidor no tiene configurada la conexión a Supabase." });
    }

    const usuario = String(req.body.usuario || "").trim();
    const password = String(req.body.password || "");

    if (!usuario || !password) {
      return res.status(400).json({ error: "Ingresa tu usuario y contraseña." });
    }

    const { data: colaborador, error } = await supabase
      .from("colaboradores")
      .select("id, nombre, apellido, usuario, password_hash, cargo, activo")
      .ilike("usuario", usuario)
      .maybeSingle();

    if (error) {
      console.error("Error consultando colaboradores:", error.message);
      return res.status(500).json({ error: "Error al consultar la base de datos de colaboradores." });
    }

    if (!colaborador || colaborador.activo === false) {
      return res.status(401).json({ error: "Usuario inactivo o no encontrado." });
    }

    if (!passwordCoincide(password, colaborador.password_hash)) {
      return res.status(401).json({ error: "Credenciales incorrectas." });
    }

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

  res.json({
    autenticado: true,
    id: s.id,
    usuario: s.usuario,
    nombre: s.nombre,
    cargo: s.cargo
  });
});

app.post("/api/logout", (req, res) => {
  res.clearCookie("ta_session", { path: "/" });
  res.json({ correcto: true });
});

function tipoClave(k = "") {
  if (k.startsWith("sb_")) return k.split("_").slice(0, 2).join("_");

  try {
    return JSON.parse(Buffer.from(k.split(".")[1], "base64url")).role;
  } catch {
    return "clave no reconocida";
  }
}

console.log("Tipo de clave Supabase:", tipoClave(SUPABASE_KEY));

app.get("/api/estado", (req, res) => res.json({
  tipoClave: tipoClave(SUPABASE_KEY),
  geminiConfigurado: Boolean(process.env.GEMINI_API_KEY),
  supabaseConfigurado: Boolean(supabase)
}));

const MODELOS = (process.env.GEMINI_MODELS || "gemini-3.8-flash,gemini-3.5-flash-lite,gemini-3.1-pro-preview")
  .split(",")
  .map((m) => m.trim())
  .filter(Boolean);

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

  const hora = new Intl.DateTimeFormat("es-CO", {
    timeZone: zona,
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23"
  }).format(ahora);

  const calendario = Array.from({ length: 35 }, (_, i) => {
    const d = new Date(ahora.getTime() + i * 86400000);
    return `${dia(d)} ${iso(d)}`;
  }).join("\n");

  return `Hoy es ${dia(ahora)} ${iso(ahora)}, son las ${hora} en Colombia.\nCALENDARIO:\n${calendario}`;
}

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
  for (const tabla of Object.values(TABLAS)) {
    ok(await supabase.from(tabla).delete().lt("eliminada", limite));
  }
}

app.get("/api/datos", ruta(async ({ yo }) => {
  await purgar();

  const propias = ok(await supabase
    .from("escritorio")
    .select("*")
    .eq("usuario_id", yo.id)
    .order("creado_en", { ascending: false }));

  const publicas = ok(await supabase
    .from("tablon")
    .select("*")
    .order("creado_en", { ascending: false }));

  const cats = ok(await supabase.from("tarea_categorias").select("*"));

  return {
    yo: yo.nombre,
    tareas: [
      ...propias.map((f) => aNota(f, "e", yo)),
      ...publicas.map((f) => aNota(f, "t", yo)).filter((t) => !t.eliminada || t.mia)
    ],
    categorias: cats.map((c) => ({
      ...c,
      mia: String(c.usuario_id) === String(yo.id)
    }))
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

  const filas = (salida.tareas || []).map((t) => ({
    ...columnas(t, cats),
    usuario_id: yo.id
  }));

  if (filas.length) ok(await supabase.from("escritorio").insert(filas));

  return {
    respuesta: limpio(salida.respuesta, 600) || `Listo, creé ${filas.length} pendiente(s).`
  };
}));

app.patch("/api/tareas/:key", ruta(async ({ yo, body, params }) => {
  const k = params.key[0];
  const id = Number(params.key.slice(1));

  if (!TABLAS[k]) throw fallo(404, "No se encontró ese pendiente.");

  const fila = ok(await supabase
    .from(TABLAS[k])
    .select("*")
    .eq("id", id)
    .eq(DUENO[k], yo.id)
    .maybeSingle());

  if (!fila) throw fallo(404, "No se encontró ese pendiente o no es tuyo.");

  const destino = "publica" in body ? (body.publica ? "t" : "e") : k;

  const nueva = columnas(
    { ...aNota(fila, k, yo), ...body },
    await misCategorias(yo)
  );

  nueva.eliminada = "papelera" in body
    ? (body.papelera ? new Date().toISOString() : null)
    : fila.eliminada;

  if (destino === "t") nueva.actualizado_en = new Date().toISOString();

  if (destino === k) {
    ok(await supabase.from(TABLAS[k]).update(nueva).eq("id", id));
  } else {
    ok(await supabase.from(TABLAS[destino]).insert({
      ...nueva,
      [DUENO[destino]]: yo.id,
      creado_en: fila.creado_en
    }));

    ok(await supabase.from(TABLAS[k]).delete().eq("id", id));
  }
}));

app.delete(["/api/papelera", "/api/papelera/:key"], ruta(async ({ yo, params }) => {
  for (const [k, tabla] of Object.entries(TABLAS)) {
    if (params.key && params.key[0] !== k) continue;

    let consulta = supabase
      .from(tabla)
      .delete()
      .eq(DUENO[k], yo.id)
      .not("eliminada", "is", null);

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
  ok(await supabase
    .from("tarea_categorias")
    .delete()
    .eq("id", Number(params.id))
    .eq("usuario_id", yo.id));
}));

const SIIGO = {
  url: "https://api.siigo.com",
  user: process.env.SIIGO_USERNAME,
  key: process.env.SIIGO_ACCESS_KEY,
  partner: process.env.SIIGO_PARTNER_ID || "ThermoAirApp",
  grupo: Number(process.env.SIIGO_ACCOUNT_GROUP || 119),
  impuesto: Number(process.env.SIIGO_TAX_ID || 1249)
};

let siigoToken = null;
let siigoTokenExp = 0;

async function siigoLogin() {
  if (!SIIGO.user || !SIIGO.key) {
    throw new Error("Faltan SIIGO_USERNAME o SIIGO_ACCESS_KEY en las variables de entorno.");
  }

  const r = await fetch(`${SIIGO.url}/auth/v1/login`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Partner-Id": SIIGO.partner
    },
    body: JSON.stringify({ username: SIIGO.user, access_key: SIIGO.key })
  });

  if (!r.ok) throw new Error(`Autenticación Siigo falló: ${await r.text()}`);

  const d = await r.json();
  siigoToken = d.access_token;
  siigoTokenExp = Date.now() + 12 * 60 * 60 * 1000;
}

async function siigoFetch(ruta, opts = {}, reintento = true) {
  if (!siigoToken || Date.now() > siigoTokenExp) await siigoLogin();

  const r = await fetch(SIIGO.url + ruta, {
    ...opts,
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${siigoToken}`,
      "Partner-Id": SIIGO.partner,
      ...(opts.headers || {})
    }
  });

  if (r.status === 401 && reintento) {
    siigoToken = null;
    return siigoFetch(ruta, opts, false);
  }

  if (r.status === 429 && reintento) {
    await esperar(3000);
    return siigoFetch(ruta, opts, false);
  }

  const texto = await r.text();
  let datos;

  try {
    datos = JSON.parse(texto);
  } catch {
    datos = texto;
  }

  if (!r.ok) {
    throw new Error(`Siigo ${r.status}: ${typeof datos === "string" ? datos : JSON.stringify(datos)}`);
  }

  return datos;
}

async function siigoBuscarPorCodigo(code) {
  const d = await siigoFetch(`/v1/products?code=${encodeURIComponent(code)}`);
  return (d.results || [])[0] || null;
}

function cuerpoActivo(id, code, name, price, grupo) {
  return JSON.stringify({
    id,
    code,
    name: String(name).slice(0, 100),
    account_group: grupo,
    active: true,
    tax_classification: "Taxed",
    tax_included: true,
    prices: [{
      currency_code: "COP",
      price_list: [{ position: 1, value: price }]
    }],
    taxes: [{ id: SIIGO.impuesto }]
  });
}

async function siigoCrear({ code, name, price }) {
  const existente = await siigoBuscarPorCodigo(code);

  if (existente) {
    await siigoFetch(`/v1/products/${existente.id}`, {
      method: "PUT",
      body: cuerpoActivo(existente.id, code, name, price, existente.account_group?.id || SIIGO.grupo)
    });

    return existente.id;
  }

  const d = await siigoFetch("/v1/products?active=false&type=Product&page_size=100");
  const candidato = (d.results || [])[0];

  if (!candidato) {
    throw new Error("No quedan productos inactivos disponibles en Siigo para reciclar.");
  }

  await siigoFetch(`/v1/products/${candidato.id}`, {
    method: "PUT",
    body: cuerpoActivo(candidato.id, code, name, price, candidato.account_group?.id || SIIGO.grupo)
  });

  return candidato.id;
}

async function siigoEditar({ siigo_id, code, name, price }) {
  let id = siigo_id;
  let grupo = SIIGO.grupo;

  const p = await siigoBuscarPorCodigo(code);

  if (p) {
    id = p.id;
    grupo = p.account_group?.id || grupo;
  }

  if (!id) return siigoCrear({ code, name, price });

  await siigoFetch(`/v1/products/${id}`, {
    method: "PUT",
    body: cuerpoActivo(id, code, name, price, grupo)
  });

  return id;
}

async function siigoInactivar({ siigo_id, code }) {
  let p = siigo_id
    ? await siigoFetch(`/v1/products/${siigo_id}`).catch(() => null)
    : null;

  if (!p) p = await siigoBuscarPorCodigo(code);
  if (!p) return null;

  await siigoFetch(`/v1/products/${p.id}`, {
    method: "PUT",
    body: JSON.stringify({
      id: p.id,
      code: `INACT_${p.code || code}`.slice(0, 30),
      name: `[INACTIVO] ${p.name || code}`.slice(0, 100),
      account_group: p.account_group?.id || SIIGO.grupo,
      active: false
    })
  });

  return p.id;
}

const norm = (v) =>
  String(v ?? "")
    .replace(/\u00A0/g, " ")
    .trim()
    .toUpperCase()
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/\s+/g, " ");

const esEspecial = (c) => ["ACOPLE", "FITTING"].includes(norm(c));
const pideMedida = (s) => norm(s).includes("MANULI") || norm(s).includes("TIPO PESADO");

function armarCodigo(d, cats, subs, item) {
  const cat = cats.find((c) => norm(c.categoria) === norm(d.categoria));
  if (!cat) return null;

  const codCat = String(cat.codigo).trim();

  const sub = subs.find((s) =>
    norm(s.categorias) === norm(d.categoria) &&
    norm(s.subcategoria) === norm(d.subcategoria)
  );

  const codSub = sub ? String(sub.codigo).trim() : "";

  if (esEspecial(d.categoria)) {
    const tam = limpio(d.tamano, 2);
    if (!codSub || !tam) return null;

    const con = ["C", "R", "S"].includes(d.conexion) ? d.conexion : "C";

    if (pideMedida(d.subcategoria)) {
      const m = limpio(d.medida, 6);
      if (!m) return null;
      return `${codCat}${tam.padStart(2, "0")}${codSub}-${m}${con}`;
    }

    return `${codCat}${tam.padStart(2, "0")}${codSub}-${con}`;
  }

  const it = String(item).padStart(2, "0");

  if (norm(d.categoria) === norm(d.subcategoria)) return `${codCat}${it}`;
  return codSub ? `${codCat}${it}${codSub}` : null;
}

async function codigoExiste(codigo) {
  const r = ok(await supabase
    .from("productos")
    .select("codigo")
    .eq("codigo", codigo)
    .limit(1));

  return r.length > 0;
}

async function generarCodigo(d) {
  const cats = ok(await supabase.from("categorias").select("categoria, codigo"));
  const subs = ok(await supabase.from("subcategorias").select("categorias, subcategoria, codigo"));

  if (esEspecial(d.categoria)) {
    const c = armarCodigo(d, cats, subs, 0);

    if (!c) throw fallo(400, "Faltan datos para generar el código (tamaño, subcategoría, medida o conexión).");
    if (await codigoExiste(c)) throw fallo(409, `El código ${c} ya existe. Verifica tamaño/medida/conexión.`);

    return c;
  }

  for (let i = 1; i <= 99; i++) {
    const c = armarCodigo(d, cats, subs, i);
    if (!c) throw fallo(400, "Faltan datos para generar el código (revisa categoría/subcategoría).");
    if (!(await codigoExiste(c))) return c;
  }

  throw fallo(409, "No hay números disponibles (01-99) para esta categoría/subcategoría.");
}

async function todosProductos() {
  let desde = 0;
  const todo = [];

  while (true) {
    const lote = ok(await supabase
      .from("productos")
      .select("*")
      .order("categoria")
      .order("subcategoria")
      .order("codigo")
      .range(desde, desde + 999));

    todo.push(...lote);
    if (lote.length < 1000) break;
    desde += 1000;
  }

  return todo;
}

app.get("/api/productos", ruta(async () => ({
  productos: await todosProductos()
})));

app.get("/api/catalogos", ruta(async () => ({
  categorias: ok(await supabase.from("categorias").select("categoria, codigo")),
  subcategorias: ok(await supabase.from("subcategorias").select("categorias, subcategoria, codigo"))
})));

app.post("/api/productos/codigo", ruta(async ({ body }) => {
  try {
    return { codigo: await generarCodigo(body) };
  } catch (e) {
    return { codigo: null, aviso: e.message };
  }
}));

app.post("/api/productos", ruta(async ({ body }) => {
  const d = {
    categoria: limpio(body.categoria, 80),
    subcategoria: limpio(body.subcategoria, 80),
    descripcion: limpio(body.descripcion, 100),
    proveedor: limpio(body.proveedor, 120),
    codigo_prov: limpio(body.codigo_prov, 60),
    tamano: body.tamano,
    medida: body.medida,
    conexion: body.conexion
  };

  const precioVenta = num(body.precio_venta);
  const precioCompra = num(body.precio_compra);
  const stock = num(body.stock);

  if (!d.categoria || !d.subcategoria) throw fallo(400, "Falta categoría o subcategoría.");
  if (!d.descripcion) throw fallo(400, "Falta la descripción.");
  if (precioVenta <= 0) throw fallo(400, "El precio de venta es obligatorio y debe ser mayor a $0 (lo exige Siigo).");

  const codigo = await generarCodigo(d);

  const siigoId = await siigoCrear({
    code: codigo,
    name: d.descripcion,
    price: precioVenta
  });

  const { error } = await supabase.from("productos").insert([{
    codigo,
    categoria: d.categoria,
    subcategoria: d.subcategoria,
    descripcion: d.descripcion,
    proveedor: d.proveedor,
    codigo_prov: d.codigo_prov,
    precio_compra: precioCompra,
    precio_venta: precioVenta,
    stock,
    fecha_precio: precioCompra > 0 ? ahoraBogota().fecha : null,
    siigo_id: siigoId
  }]);

  if (error) {
    throw new Error(`Creado en Siigo (ID ${siigoId}) pero falló en la base de datos: ${error.message}`);
  }

  return { codigo, descripcion: d.descripcion };
}));

app.patch("/api/productos/:codigo", ruta(async ({ body, params }) => {
  const codigo = params.codigo;

  const p = ok(await supabase
    .from("productos")
    .select("*")
    .eq("codigo", codigo)
    .maybeSingle());

  if (!p) throw fallo(404, "Producto no encontrado.");

  const descripcion = limpio(body.descripcion, 100);
  if (!descripcion) throw fallo(400, "Falta la descripción.");

  const precioVenta = num(body.precio_venta);
  const precioCompra = num(body.precio_compra);
  const stockNuevo = num(body.stock);
  const { fecha, hora } = ahoraBogota();

  const upd = {
    descripcion,
    proveedor: limpio(body.proveedor, 120),
    codigo_prov: limpio(body.codigo_prov, 60),
    precio_venta: precioVenta,
    stock: stockNuevo
  };

  if (precioCompra !== Number(p.precio_compra || 0)) {
    upd.precio_compra = precioCompra;
    upd.fecha_precio = fecha;
  }

  if (
    descripcion !== (p.descripcion || "") ||
    precioVenta !== Number(p.precio_venta || 0)
  ) {
    if (precioVenta <= 0) throw fallo(400, "El precio de venta debe ser mayor a $0.");

    upd.siigo_id = await siigoEditar({
      siigo_id: p.siigo_id,
      code: codigo,
      name: descripcion,
      price: precioVenta
    });
  }

  ok(await supabase.from("productos").update(upd).eq("codigo", codigo));

  const dif = stockNuevo - Number(p.stock || 0);

  if (dif < 0) {
    ok(await supabase.from("salidas_bodega").insert([{
      fecha,
      codigo,
      cantidad: Math.abs(dif),
      hora,
      recibe: "",
      tipo: "A",
      bus: ""
    }]));
  } else if (dif > 0) {
    ok(await supabase.from("ingresos_bodega").insert([{
      fecha,
      codigo,
      cantidad: dif,
      hora,
      responsable: "",
      tipo: "A"
    }]));
  }

  if ("precio_compra" in upd) {
    ok(await supabase.from("productos_compras").insert([{
      fecha,
      codigo,
      descripcion,
      precio_compra: precioCompra,
      proveedor: upd.proveedor,
      codigo_proveedor: upd.codigo_prov,
      estado: "MANUAL"
    }]));
  }
}));

app.delete("/api/productos/:codigo", ruta(async ({ params }) => {
  const codigo = params.codigo;

  const p = ok(await supabase
    .from("productos")
    .select("*")
    .eq("codigo", codigo)
    .maybeSingle());

  if (!p) throw fallo(404, "Producto no encontrado.");

  const { fecha, hora } = ahoraBogota();

  await siigoInactivar({
    siigo_id: p.siigo_id,
    code: codigo
  });

  if (Number(p.stock || 0) > 0) {
    ok(await supabase.from("salidas_bodega").insert([{
      fecha,
      codigo,
      cantidad: Number(p.stock),
      hora,
      recibe: "ELIMINACIÓN DE PRODUCTO",
      tipo: "E",
      bus: ""
    }]));
  }

  ok(await supabase.from("productos").delete().eq("codigo", codigo));
}));

app.listen(PORT, () => {
  console.log(`ThermoAir Tasks: http://localhost:${PORT}`);
});