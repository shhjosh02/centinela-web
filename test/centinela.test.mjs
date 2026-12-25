// === BLOQUE 1: Servidor local de prueba ===
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { revisarCabeceras } from '../src/cabeceras.mjs';
import { revisarExpuestos } from '../src/expuestos.mjs';
import { calcularPuntaje } from '../src/score.mjs';
import { analizarLogs } from '../src/logs.mjs';
import { enviarARadar } from '../src/puenteRadar.mjs';

async function conServidor(handler, prueba) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${server.address().port}`;
  try {
    await prueba(url);
  } finally {
    await new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
  }
}

// === BLOQUE 2: Pruebas de seguridad web y puntaje ===
test('identifica cabeceras ausentes y CORS universal con credenciales', async () => {
  await conServidor((req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Set-Cookie', 'session=demo; Secure; SameSite=Lax');
    res.end('ok');
  }, async (url) => {
    const resultado = await revisarCabeceras(url);
    assert.ok(resultado.hallazgos.some((item) => item.id === 'cors-wildcard-credentials'));
    assert.ok(resultado.hallazgos.some((item) => item.id === 'content-security-policy'));
    assert.ok(resultado.hallazgos.some((item) => item.id === 'cookie-httponly-1'));
    assert.ok(!resultado.hallazgos.some((item) => /cookie-(secure|samesite)-1/u.test(item.id)));
  });
});

test('detecta archivos sensibles accesibles sin hacer ráfagas', async () => {
  await conServidor((req, res) => {
    if (req.url === '/.env') return res.end('SECRET=demo');
    if (req.method === 'HEAD') res.setHeader('ratelimit-limit', '10');
    res.statusCode = 404;
    res.end();
  }, async (url) => {
    const resultado = await revisarExpuestos(url);
    assert.equal(resultado.archivosExpuestos.length, 1);
    assert.equal(resultado.archivosExpuestos[0].id, 'archivo-expuesto-/.env');
    assert.equal(resultado.pruebaRateLimit.intentos, 5);
    assert.equal(resultado.pruebaRateLimit.cabecerasRateLimit, true);
  });
});

test('calcula cada grado de A+ a F y aplica penalizaciones', () => {
  assert.deepEqual(calcularPuntaje([]), { puntaje: 100, grado: 'A+' });
  assert.equal(calcularPuntaje([{ severidad: 'bajo' }]).grado, 'A');
  assert.equal(calcularPuntaje([{ severidad: 'alto' }]).grado, 'B');
  assert.equal(calcularPuntaje(Array(3).fill({ severidad: 'medio' })).grado, 'C');
  assert.equal(calcularPuntaje(Array(4).fill({ severidad: 'medio' })).grado, 'D');
  assert.equal(calcularPuntaje(Array(3).fill({ severidad: 'critico' })).grado, 'F');
  assert.deepEqual(calcularPuntaje([{ severidad: 'critico' }, { severidad: 'alto' },
    { severidad: 'medio' }, { severidad: 'bajo' }]), { puntaje: 31, grado: 'F' });
});

// === BLOQUE 3: Pruebas de logs y RADAR simulado ===
test('agrupa rutas de escaneo y códigos sospechosos por IP', () => {
  const log = '203.0.113.4 - - [25/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 12 "-" "scanner"';
  const resultado = analizarLogs(log);
  assert.equal(resultado.ipsSospechosas, 1);
  assert.equal(resultado.topIPs[0].ip, '203.0.113.4');
  assert.equal(resultado.topIPs[0].escaneos, 1);
});

test('envía reporte JSON al endpoint RADAR con token', async () => {
  await conServidor((req, res) => {
    const partes = [];
    req.on('data', (parte) => partes.push(parte));
    req.on('end', () => {
      assert.equal(req.url, '/api/reporte/centinela');
      assert.equal(req.headers['x-radar-token'], 'secreto-local');
      assert.equal(JSON.parse(Buffer.concat(partes).toString()).grado, 'A+');
      res.writeHead(202, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, guardado: true }));
    });
  }, async (url) => {
    const resultado = await enviarARadar({ objetivo: 'demo', grado: 'A+' },
      { url, token: 'secreto-local' });
    assert.deepEqual(resultado, { ok: true, guardado: true });
  });
});
