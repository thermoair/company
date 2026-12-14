require("dotenv").config();

const express = require("express");
const path = require("path");
const fs = require("fs");

const app = express();
const PORT = process.env.PORT || 3000;
const ARCHIVO = path.join(__dirname, "data.json");
const TRES_DIAS = 3 * 24 * 60 * 60 * 1000;
const COLORES = ["#DBEAFE", "#DCFCE7", "#FEF9C3", "#FFEDD5", "#FFE4E6", "#F3E8FF", "#CFFAFE", "#F1F5F9"];

app.use(express.json({ limit: "1mb" }));

// Ruta ligera para mantener el servicio despierto sin gastar tokens ni base de datos.
app.get("/ping", (req, res) => res.status(200).send("OK"));

app.use(express.static(path.join(__dirname, "public")));

let db = { tareas: [], categorias: [], siguienteId: 1 };
if (fs.existsSync(ARCHIVO)) db = { ...db, ...JSON.parse(fs.readFileSync(ARCHIVO, "utf8")) };
const guardar = () => fs.writeFileSync(ARCHIVO, JSON.stringify(db, null, 2));

// Borra definitivamente lo que lleve 3 días en la papelera.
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
  if (!apiKey) throw new Error("Falta GEMINI_API_KEY en el archivo .env.");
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

// Fecha y hora de Colombia, más un calendario para que la IA no tenga que calcular.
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

app.get("/api/estado", (req, res) => res.json({ geminiConfigurado: Boolean(process.env.GEMINI_API_KEY) }));

app.get("/api/datos", (req, res) => {
  purgar();
  res.json({ tareas: db.tareas, categorias: db.categorias });
});

// El mensaje se interpreta y las tareas se crean de una vez.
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

// Borrado definitivo: una nota o toda la papelera.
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