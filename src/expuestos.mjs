// === BLOQUE 1: Revisión pasiva de rutas públicas ===
import { solicitar } from './http.mjs';

const RUTAS_SENSIBLES = ['/.env', '/.git/HEAD', '/backup.sql', '/package.json'];
const PAUSA_MS = 100;

function esperarPausa() {
  return new Promise((resolve) => setTimeout(resolve, PAUSA_MS));
}

function esPublico(status) {
  return status >= 200 && status < 300;
}

async function consultarRuta(base, ruta) {
  const objetivo = new URL(ruta, base).toString();
  return solicitar(objetivo, { method: 'GET', timeout: 5000, maxBytes: 100_000 });
}

async function rutasSourceMap(base, cuerpo) {
  const rutas = new Set();
  const scripts = [...cuerpo.matchAll(/<script\b[^>]*\bsrc=["']([^"']+)["']/giu)]
    .map((coincidencia) => coincidencia[1]);
  for (const script of scripts.slice(0, 10)) {
    const urlScript = new URL(script, base);
    if (urlScript.origin !== base.origin) continue;
    try {
      const js = await consultarRuta(base, urlScript.pathname);
      const referencia = js.body.match(/[#@]\s*sourceMappingURL=([^\s*]+)/u)?.[1];
      if (referencia?.endsWith('.map')) {
        const urlMapa = new URL(referencia, urlScript);
        if (urlMapa.origin === base.origin) rutas.add(urlMapa.pathname);
      }
    } catch (error) {
      if (!['ECONNRESET', 'ETIMEDOUT'].includes(error.code)) throw error;
    }
    await esperarPausa();
  }
  return [...rutas];
}

async function comprobarRutas(base, rutas) {
  const hallazgos = [];
  for (const ruta of rutas) {
    const respuesta = await consultarRuta(base, ruta);
    if (esPublico(respuesta.status)) {
      hallazgos.push({
        id: `archivo-expuesto-${ruta}`, severidad: 'critico',
        titulo: `Archivo sensible público: ${ruta}`,
        detalle: `La ruta respondió HTTP ${respuesta.status}.`,
      });
    }
    await esperarPausa();
  }
  return hallazgos;
}

async function probarRateLimit(base) {
  let respuestas429 = 0;
  let cabecerasRateLimit = false;
  for (let intento = 0; intento < 5; intento += 1) {
    const respuesta = await solicitar(base, { method: 'HEAD', timeout: 5000, maxBytes: 1000 });
    if (respuesta.status === 429) respuestas429 += 1;
    cabecerasRateLimit ||= Object.keys(respuesta.headers).some((nombre) => nombre.startsWith('ratelimit-'));
    if (intento < 4) await esperarPausa();
  }
  return { intentos: 5, respuestas429, cabecerasRateLimit };
}

// Entrada: URL objetivo. Acción: consulta rutas y rate limit secuencialmente. Salida: exposiciones y prueba.
export async function revisarExpuestos(urlEntrada) {
  const base = new URL(urlEntrada);
  if (!['http:', 'https:'].includes(base.protocol)) throw new Error('El objetivo debe usar HTTP o HTTPS.');
  const inicio = await consultarRuta(base, '/');
  const mapas = await rutasSourceMap(base, inicio.body);
  const hallazgos = await comprobarRutas(base, [...RUTAS_SENSIBLES, ...mapas]);
  const rateLimit = await probarRateLimit(base);
  if (!rateLimit.respuestas429 && !rateLimit.cabecerasRateLimit) {
    hallazgos.push({
      id: 'rate-limit-ausente', severidad: 'bajo', titulo: 'Rate limit no observado',
      detalle: 'No se detectaron respuestas 429 ni cabeceras ratelimit-* en cinco peticiones ligeras.',
    });
  }
  return { url: urlEntrada, archivosExpuestos: hallazgos.filter((item) => item.id.startsWith('archivo-')),
    pruebaRateLimit: rateLimit, hallazgos };
}
