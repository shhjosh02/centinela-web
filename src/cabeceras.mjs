// === BLOQUE 1: Inspección de seguridad HTTP ===
import { solicitar } from './http.mjs';

const CABECERAS = [
  ['strict-transport-security', 'alto', 'HSTS ausente'],
  ['content-security-policy', 'medio', 'CSP ausente'],
  ['x-frame-options', 'medio', 'X-Frame-Options ausente'],
  ['x-content-type-options', 'medio', 'X-Content-Type-Options ausente'],
  ['referrer-policy', 'bajo', 'Referrer-Policy ausente'],
  ['permissions-policy', 'bajo', 'Permissions-Policy ausente'],
];

function hallazgo(id, severidad, titulo, detalle) {
  return { id, severidad, titulo, detalle };
}

function revisarCookies(cookies) {
  const resultados = [];
  const lista = Array.isArray(cookies) ? cookies : [cookies];
  lista.filter(Boolean).forEach((cookie, indice) => {
    const nombre = cookie.split('=', 1)[0] || `cookie-${indice + 1}`;
    const atributos = new Set(cookie.split(';').slice(1)
      .map((atributo) => atributo.trim().split('=', 1)[0].toLowerCase()));
    for (const [flag, severidad] of [['httponly', 'medio'], ['secure', 'medio'], ['samesite', 'bajo']]) {
      if (!atributos.has(flag)) {
        resultados.push(hallazgo(`cookie-${flag}-${indice + 1}`, severidad,
          `Cookie ${nombre} sin ${flag}`, 'Añade el atributo de seguridad correspondiente.'));
      }
    }
  });
  return resultados;
}

function analizarCabeceras(headers, protocolo) {
  const hallazgos = [];
  for (const [nombre, severidad, titulo] of CABECERAS) {
    if (nombre === 'strict-transport-security' && protocolo !== 'https:') continue;
    if (!headers[nombre]) hallazgos.push(hallazgo(nombre, severidad, titulo, `Falta ${nombre}.`));
  }
  const server = headers.server || '';
  if (/\d/u.test(server)) {
    hallazgos.push(hallazgo('server-version', 'bajo', 'Versión del servidor visible',
      `La cabecera Server revela: ${server}.`));
  }
  const origen = headers['access-control-allow-origin'];
  const credenciales = headers['access-control-allow-credentials'];
  if (origen === '*' && String(credenciales).toLowerCase() === 'true') {
    hallazgos.push(hallazgo('cors-wildcard-credentials', 'alto',
      'CORS permite origen universal con credenciales', 'Restringe los orígenes autorizados.'));
  }
  return hallazgos.concat(revisarCookies(headers['set-cookie'] || []));
}

// Entrada: URL del sitio. Acción: consulta cabeceras y cookies. Salida: estado y hallazgos.
export async function revisarCabeceras(urlEntrada) {
  const respuesta = await solicitar(urlEntrada, { method: 'GET', maxBytes: 100_000 });
  return {
    url: urlEntrada,
    status: respuesta.status,
    headers: respuesta.headers,
    hallazgos: analizarCabeceras(respuesta.headers, new URL(urlEntrada).protocol),
  };
}
