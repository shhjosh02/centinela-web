// === BLOQUE 1: Solicitudes HTTP controladas ===
import http from 'node:http';
import https from 'node:https';

const MAX_BYTES = 1_000_000;

function crearError(mensaje) {
  return new Error(mensaje);
}

export function solicitar(urlEntrada, opciones = {}) {
  const url = new URL(urlEntrada);
  if (!['http:', 'https:'].includes(url.protocol)) {
    throw new Error('Solo se admiten objetivos HTTP o HTTPS.');
  }
  const cliente = url.protocol === 'https:' ? https : http;
  const {
    method = 'GET', timeout = 5000, headers = {}, body,
    maxBytes = MAX_BYTES,
  } = opciones;

  return new Promise((resolve, reject) => {
    let finalizada = false;
    const terminar = (error, resultado) => {
      if (finalizada) return;
      finalizada = true;
      clearTimeout(reloj);
      if (error) reject(error);
      else resolve(resultado);
    };
    const req = cliente.request(url, { method, headers }, (res) => {
      const partes = [];
      let bytes = 0;
      res.on('data', (parte) => {
        bytes += parte.length;
        if (bytes > maxBytes) {
          req.destroy(crearError('La respuesta supera el límite permitido.'));
          return;
        }
        partes.push(parte);
      });
      res.once('aborted', () => terminar(crearError('Respuesta HTTP interrumpida.')));
      res.once('error', (error) => terminar(error));
      res.once('end', () => terminar(null, {
        status: res.statusCode ?? 0,
        headers: res.headers,
        body: Buffer.concat(partes).toString('utf8'),
      }));
    });
    const reloj = setTimeout(() => req.destroy(crearError('Tiempo de espera HTTP agotado.')), timeout);
    req.once('error', (error) => terminar(error));
    if (body !== undefined) req.write(body);
    req.end();
  });
}
