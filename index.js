// ══════════════════════════════════════════════════════════
//  VinylVibes — Backend LOCAL (sin base de datos)
//
//  Variables de entorno requeridas en Render:
//    JWT_SECRET        → clave secreta para firmar tokens
//    CORS_ORIGIN       → dominios permitidos (separados por coma)
//    DISCOGS_TOKEN     → token de Discogs API
//    YOUTUBE_API_KEY   → clave de YouTube Data API v3
//    LASTFM_API_KEY    → clave de Last.fm API
//
//  Sin Neon, sin Redis, sin Prisma.
//  El almacenamiento de usuarios, compras e historial
//  vive en el localStorage del navegador del usuario.
//  El backend solo sirve las APIs externas y calcula precios.
// ══════════════════════════════════════════════════════════

require('dotenv').config();

const cors      = require('cors');
const express   = require('express');
const bcrypt    = require('bcrypt');
const jwt       = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');

const JWT_SECRET      = process.env.JWT_SECRET;
if (!JWT_SECRET) throw new Error('JWT_SECRET no está definido en las variables de entorno.');
const JWT_EXPIRY      = '7d';
const DISCOGS_TOKEN   = process.env.DISCOGS_TOKEN;
const YOUTUBE_API_KEY = process.env.YOUTUBE_API_KEY;
const LASTFM_API_KEY  = process.env.LASTFM_API_KEY;

const DISCOGS_HEADERS = {
  'Authorization': `Discogs token=${DISCOGS_TOKEN}`,
  'User-Agent':    'VinylVibes/1.0 +https://vinylvibes.github.io',
};

const app = express();

// ── MIDDLEWARES ───────────────────────────────────────────

const ALLOWED_ORIGINS = (process.env.CORS_ORIGIN || '')
  .split(',')
  .map(o => o.trim())
  .filter(Boolean);

app.use(cors({
  origin: (origin, cb) => {
    if (!origin || ALLOWED_ORIGINS.length === 0 || ALLOWED_ORIGINS.includes(origin)) {
      cb(null, true);
    } else {
      cb(new Error(`Origen no permitido por CORS: ${origin}`));
    }
  },
  credentials: true,
}));

app.use(express.json());

app.use(rateLimit({
  windowMs: 1 * 60 * 1000,
  max:      100,
  standardHeaders: true,
  legacyHeaders:   false,
  message: { error: 'Demasiadas peticiones. Intenta de nuevo en un minuto.' },
}));

const limitarAuth = rateLimit({
  windowMs: 15 * 60 * 1000,
  max:      10,
  standardHeaders: true,
  legacyHeaders:   false,
  message: { error: 'Demasiados intentos. Intenta de nuevo en 15 minutos.' },
});


// ── MIDDLEWARES DE AUTH ───────────────────────────────────

function verificarToken(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth?.startsWith('Bearer '))
    return res.status(401).json({ error: 'Token de autenticación requerido.' });
  try {
    req.usuario = jwt.verify(auth.slice(7), JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Token inválido o expirado. Vuelve a iniciar sesión.' });
  }
}


// ── HELPERS ───────────────────────────────────────────────

/** Calcula el precio del disco según popularidad y año. */
function calcularPrecio(anio, have = 0, want = 0) {
  let base;
  if (!anio)             base = 24.99;
  else if (anio >= 2000) base = 19.99;
  else if (anio >= 1980) base = 29.99;
  else if (anio >= 1960) base = 34.99;
  else                   base = 39.99;

  const ratio = have > 0 ? want / have : 0;
  if (ratio >= 1.5)      base = Math.min(base * 1.4, base + 15);
  else if (ratio >= 0.8) base = Math.min(base * 1.2, base + 8);
  else if (ratio <= 0.1) base = Math.max(base * 0.85, base - 5);

  return Math.round(base * 100) / 100;
}

/** Obtiene estadísticas de popularidad de Discogs. */
async function obtenerStats(discogsId) {
  try {
    const resp = await fetch(
      `https://api.discogs.com/releases/${discogsId}/stats`,
      { headers: DISCOGS_HEADERS }
    );
    if (!resp.ok) return { have: 0, want: 0 };
    const data = await resp.json();
    return { have: data.num_have || 0, want: data.num_want || 0 };
  } catch {
    return { have: 0, want: 0 };
  }
}

/** Limpia el nombre del artista quitando sufijos (2), (3) de Discogs. */
function limpiarArtista(nombre) {
  return nombre.replace(/\s*\(\d+\)$/, '').trim();
}

/** Formatea un resultado de búsqueda de Discogs al shape del frontend. */
function formatearResultadoDiscogs(item) {
  let titulo  = item.title || '';
  let artista = '';

  if (titulo.includes(' - ')) {
    artista = titulo.split(' - ')[0].trim();
    titulo  = titulo.split(' - ').slice(1).join(' - ').trim();
  }

  const anio = item.year || null;
  const have = item.community?.have || 0;
  const want = item.community?.want || 0;

  return {
    discogs_id: String(item.id),
    titulo,
    artista:    artista || null,
    anio,
    genero:     item.genre?.[0]  || null,
    estilo:     item.style?.[0]  || null,
    imagen_url: item.cover_image || null,
    precio:     calcularPrecio(anio, have, want),
    have,
    want,
  };
}


// ══════════════════════════════════════════════════════════
//  AUTH — /registro  /login
//
//  Sin base de datos: el backend solo firma un JWT con los
//  datos que el frontend envía. La contraseña se hashea
//  antes de guardarla en localStorage (el hash lo genera
//  el backend para no exponer bcrypt en el cliente).
// ══════════════════════════════════════════════════════════

// POST /registro — genera un hash de la contraseña y devuelve
// los datos listos para que el frontend los guarde en localStorage.
app.post('/registro', limitarAuth, async (req, res) => {
  const { nombre_usuario, password } = req.body;

  if (!nombre_usuario?.trim() || !password)
    return res.status(400).json({ error: 'Nombre de usuario y contraseña son requeridos.' });
  if (password.length < 6)
    return res.status(400).json({ error: 'La contraseña debe tener al menos 6 caracteres.' });

  try {
    const hash = await bcrypt.hash(password, 10);
    res.status(201).json({
      mensaje:         'Hash generado. Guarda estos datos en localStorage.',
      nombre_usuario:  nombre_usuario.trim(),
      password_hash:   hash,
      rol:             'cliente',
    });
  } catch (err) {
    console.error('REGISTRO:', err.message);
    res.status(500).json({ error: 'Error al procesar el registro.' });
  }
});


// POST /login — verifica el hash (enviado desde localStorage) y
// devuelve un JWT firmado con los datos del usuario.
app.post('/login', limitarAuth, async (req, res) => {
  const { nombre_usuario, password, password_hash, rol } = req.body;

  if (!nombre_usuario?.trim() || !password || !password_hash)
    return res.status(400).json({ error: 'Datos de autenticación incompletos.' });

  try {
    const esCorrecta = await bcrypt.compare(password, password_hash);
    if (!esCorrecta)
      return res.status(401).json({ error: 'Credenciales inválidas.' });

    const rolFinal = rol || 'cliente';

    const token = jwt.sign(
      { nombre: nombre_usuario.trim(), rol: rolFinal },
      JWT_SECRET,
      { expiresIn: JWT_EXPIRY }
    );

    res.json({
      token,
      nombre:   nombre_usuario.trim(),
      es_admin: rolFinal === 'admin',
      es_demo:  rolFinal === 'demo',
    });
  } catch (err) {
    console.error('LOGIN:', err.message);
    res.status(500).json({ error: 'Error en el servidor.' });
  }
});


// POST /calcular-precio — calcula el precio real de uno o varios discos
// consultando Discogs. Reemplaza el checkout con BD.
app.post('/calcular-precio', async (req, res) => {
  const { items } = req.body;

  if (!Array.isArray(items) || items.length === 0)
    return res.status(400).json({ error: 'Se requiere un array de items.' });

  try {
    const itemsConPrecio = await Promise.all(items.map(async (item) => {
      if (!item.discogs_id)
        return { ...item, precio: 24.99 };

      const stats = await obtenerStats(String(item.discogs_id));

      // Intentar obtener el año desde Discogs si no viene en el item
      let anio = item.anio || null;
      if (!anio) {
        try {
          const r = await fetch(
            `https://api.discogs.com/releases/${item.discogs_id}`,
            { headers: DISCOGS_HEADERS }
          );
          if (r.ok) {
            const d = await r.json();
            anio = d.year || null;
          }
        } catch {}
      }

      return {
        ...item,
        precio: calcularPrecio(anio, stats.have, stats.want),
      };
    }));

    const total = itemsConPrecio.reduce(
      (sum, item) => sum + item.precio * (item.cantidad || 1), 0
    );

    res.json({
      items: itemsConPrecio,
      total: Math.round(total * 100) / 100,
    });
  } catch (err) {
    console.error('POST /calcular-precio:', err.message);
    res.status(500).json({ error: 'Error al calcular precios.' });
  }
});


// ══════════════════════════════════════════════════════════
//  DISCOGS — Búsqueda y catálogo
// ══════════════════════════════════════════════════════════

// GET /buscar?q=query&pagina=1
app.get('/buscar', async (req, res) => {
  const { q, pagina = 1 } = req.query;
  if (!q?.trim())
    return res.status(400).json({ error: 'El parámetro q es requerido.' });

  try {
    const url  = `https://api.discogs.com/database/search?q=${encodeURIComponent(q)}&type=release&per_page=20&page=${pagina}`;
    const resp = await fetch(url, { headers: DISCOGS_HEADERS });
    const data = await resp.json();

    res.json({
      resultados: (data.results || []).map(formatearResultadoDiscogs),
      total:      data.pagination?.items || 0,
      paginas:    data.pagination?.pages || 1,
    });
  } catch (err) {
    console.error('GET /buscar:', err.message);
    res.status(500).json({ error: 'Error al buscar en Discogs.' });
  }
});


// GET /recientes
app.get('/recientes', async (req, res) => {
  try {
    const anioActual = new Date().getFullYear();
    const url  = `https://api.discogs.com/database/search?year=${anioActual}&type=release&sort=date_added&sort_order=desc&per_page=20&page=1`;
    const resp = await fetch(url, { headers: DISCOGS_HEADERS });
    const data = await resp.json();
    res.json((data.results || []).map(formatearResultadoDiscogs));
  } catch (err) {
    console.error('GET /recientes:', err.message);
    res.status(500).json({ error: 'Error al obtener discos recientes.' });
  }
});


// GET /genero/:genero?pagina=1
app.get('/genero/:genero', async (req, res) => {
  const { genero } = req.params;
  const pagina     = parseInt(req.query.pagina) || 1;

  try {
    const url  = `https://api.discogs.com/database/search?genre=${encodeURIComponent(genero)}&type=release&sort=have&sort_order=desc&per_page=20&page=${pagina}`;
    const resp = await fetch(url, { headers: DISCOGS_HEADERS });
    const data = await resp.json();
    res.json({
      resultados: (data.results || []).map(formatearResultadoDiscogs),
      total:      data.pagination?.items || 0,
      paginas:    data.pagination?.pages || 1,
      pagina,
    });
  } catch (err) {
    console.error(`GET /genero/${req.params.genero}:`, err.message);
    res.status(500).json({ error: 'Error al obtener discos por género.' });
  }
});


// ══════════════════════════════════════════════════════════
//  DISCO — detalle, historia, video, recomendaciones
// ══════════════════════════════════════════════════════════

// GET /disco/:id
app.get('/disco/:id', async (req, res) => {
  const { id } = req.params;

  try {
    const resp = await fetch(
      `https://api.discogs.com/releases/${id}`,
      { headers: DISCOGS_HEADERS }
    );
    if (!resp.ok) return res.status(404).json({ error: 'Disco no encontrado en Discogs.' });

    const data    = await resp.json();
    const artistas = (data.artists || []).map(a => limpiarArtista(a.name));
    const anio     = data.year || null;
    const stats    = await obtenerStats(String(data.id));

    res.json({
      discogs_id: String(data.id),
      titulo:     data.title,
      artista:    artistas.join(', ') || null,
      anio,
      genero:     data.genres?.[0]  || null,
      estilo:     data.styles?.[0]  || null,
      imagen_url: data.images?.[0]?.uri || null,
      tracklist:  (data.tracklist || []).map(t => ({
        posicion: t.position,
        titulo:   t.title,
        duracion: t.duration,
      })),
      precio: calcularPrecio(anio, stats.have, stats.want),
      have:   stats.have,
      want:   stats.want,
      sello:  data.labels?.[0]?.name || null,
      pais:   data.country || null,
    });
  } catch (err) {
    console.error(`GET /disco/${req.params.id}:`, err.message);
    res.status(500).json({ error: 'Error al obtener el disco.' });
  }
});


// GET /disco/:id/historia
app.get('/disco/:id/historia', async (req, res) => {
  const { id } = req.params;

  try {
    // Obtener título y artista desde Discogs
    const discoResp = await fetch(
      `https://api.discogs.com/releases/${id}`,
      { headers: DISCOGS_HEADERS }
    );
    if (!discoResp.ok) return res.status(404).json({ error: 'Disco no encontrado.' });
    const discoData = await discoResp.json();
    const titulo  = discoData.title;
    const artista = (discoData.artists || []).map(a => limpiarArtista(a.name))[0] || 'Desconocido';

    const buscarHistoria = async (lang) => {
      const lfResp = await fetch(
        `https://ws.audioscrobbler.com/2.0/?method=album.getinfo&api_key=${LASTFM_API_KEY}&artist=${encodeURIComponent(artista)}&album=${encodeURIComponent(titulo)}&format=json&lang=${lang}`
      );
      const lfData = await lfResp.json();
      let cuerpo = lfData.album?.wiki?.content || null;
      if (cuerpo) {
        cuerpo = cuerpo
          .replace(/<a[^>]*>.*?<\/a>/gs, '')
          .replace(/<[^>]+>/g, '')
          .trim();
        if (cuerpo.length < 50) cuerpo = null;
      }
      return cuerpo;
    };

    let cuerpo = await buscarHistoria('es');
    if (!cuerpo) cuerpo = await buscarHistoria('en');

    if (!cuerpo)
      return res.status(404).json({ error: 'No hay historia disponible para este disco.' });

    res.json({ cuerpo });
  } catch (err) {
    console.error(`GET /disco/${req.params.id}/historia:`, err.message);
    res.status(500).json({ error: 'Error al obtener la historia.' });
  }
});


// GET /disco/:id/video
app.get('/disco/:id/video', async (req, res) => {
  const { id } = req.params;

  try {
    const discoResp = await fetch(
      `https://api.discogs.com/releases/${id}`,
      { headers: DISCOGS_HEADERS }
    );
    if (!discoResp.ok) return res.status(404).json({ error: 'Disco no encontrado.' });
    const discoData = await discoResp.json();
    const titulo  = discoData.title;
    const artista = (discoData.artists || []).map(a => limpiarArtista(a.name))[0] || '';

    const ytResp = await fetch(
      `https://www.googleapis.com/youtube/v3/search?part=snippet&q=${encodeURIComponent(artista + ' ' + titulo + ' full album')}&type=video&maxResults=1&key=${YOUTUBE_API_KEY}`
    );
    const ytData = await ytResp.json();
    const videoId = ytData.items?.[0]?.id?.videoId || null;

    if (!videoId)
      return res.status(404).json({ error: 'No se encontró video para este disco.' });

    res.json({ youtube_id: videoId });
  } catch (err) {
    console.error(`GET /disco/${req.params.id}/video:`, err.message);
    res.status(500).json({ error: 'Error al obtener el video.' });
  }
});


// GET /disco/:id/recomendaciones
app.get('/disco/:id/recomendaciones', async (req, res) => {
  const { id } = req.params;

  try {
    const discoResp = await fetch(
      `https://api.discogs.com/releases/${id}`,
      { headers: DISCOGS_HEADERS }
    );
    if (!discoResp.ok) return res.json([]);
    const discoData = await discoResp.json();

    const discoActual = {
      titulo:  discoData.title,
      artista: (discoData.artists || []).map(a => limpiarArtista(a.name))[0] || '',
      genero:  discoData.genres?.[0] || null,
      estilo:  discoData.styles?.[0] || null,
    };

    const puntajes = {};

    // Last.fm — artistas similares
    try {
      const lfResp = await fetch(
        `https://ws.audioscrobbler.com/2.0/?method=artist.getSimilar&api_key=${LASTFM_API_KEY}&artist=${encodeURIComponent(discoActual.artista)}&limit=5&format=json`
      );
      const lfData    = await lfResp.json();
      const similares = (lfData.similarartists?.artist || []).map(a => a.name);

      for (const artista of similares) {
        const dsResp = await fetch(
          `https://api.discogs.com/database/search?artist=${encodeURIComponent(artista)}&type=release&per_page=3&page=1`,
          { headers: DISCOGS_HEADERS }
        );
        const dsData = await dsResp.json();
        for (const item of (dsData.results || [])) {
          const key = String(item.id);
          if (key === id) continue;
          if (!puntajes[key]) puntajes[key] = { datos: formatearResultadoDiscogs(item), peso: 0 };
          puntajes[key].peso += 1;
        }
      }
    } catch (e) {
      console.warn('Last.fm similar artists error:', e.message);
    }

    // Discogs — mismo género y estilo
    try {
      if (discoActual.genero) {
        const dsResp = await fetch(
          `https://api.discogs.com/database/search?genre=${encodeURIComponent(discoActual.genero)}&style=${encodeURIComponent(discoActual.estilo || '')}&type=release&per_page=5&page=1&sort=have&sort_order=desc`,
          { headers: DISCOGS_HEADERS }
        );
        const dsData = await dsResp.json();
        for (const item of (dsData.results || [])) {
          const key = String(item.id);
          if (key === id) continue;
          if (!puntajes[key]) puntajes[key] = { datos: formatearResultadoDiscogs(item), peso: 0 };
          puntajes[key].peso += 1;
        }
      }
    } catch (e) {
      console.warn('Discogs genre search error:', e.message);
    }

    const resultado = Object.values(puntajes)
      .sort((a, b) => b.peso - a.peso)
      .slice(0, 5)
      .map(r => r.datos);

    res.json(resultado);
  } catch (err) {
    console.error(`GET /disco/${req.params.id}/recomendaciones:`, err.message);
    res.status(500).json({ error: 'Error al obtener recomendaciones.' });
  }
});


// ══════════════════════════════════════════════════════════
//  INICIO DEL SERVIDOR
// ══════════════════════════════════════════════════════════

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Servidor VinylVibes (localStorage) corriendo en el puerto ${PORT}`);
  console.log('Modo: sin base de datos — almacenamiento en cliente (localStorage)');
});
