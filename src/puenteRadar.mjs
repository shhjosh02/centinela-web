// === BLOQUE 1: Envío autenticado a RADAR JC ===
import { solicitar } from './http.mjs';

// Entrada: reporte y token de entorno. Acción: POST al contrato del puente. Salida: acuse de RADAR.
export async function enviarARadar(reporte, opciones = {}) {
  const token = opciones.token ?? process.env.RADAR_INTERNAL_TOKEN;
  if (!token) throw new Error('Falta RADAR_INTERNAL_TOKEN; no se envió el reporte.');
  const base = opciones.url ?? process.env.RADAR_BRIDGE_URL ?? 'http://127.0.0.1:3099';
  const destino = new URL('/api/reporte/centinela', base);
  const respuesta = await solicitar(destino, {
    method: 'POST',
    timeout: 5000,
    headers: {
      'content-type': 'application/json',
      'x-radar-token': token,
    },
    body: JSON.stringify(reporte),
  });
  if (respuesta.status !== 202) {
    throw new Error(`RADAR rechazó el reporte (HTTP ${respuesta.status}): ${respuesta.body}`);
  }
  return JSON.parse(respuesta.body);
}
