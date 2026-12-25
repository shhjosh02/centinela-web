// === BLOQUE 1: Lectura y análisis de access logs ===
import { readFile } from 'node:fs/promises';

const RUTAS_ESCANEO = /\/(?:\.env|\.git(?:\/|$)|wp-(?:login|admin)|phpmyadmin|backup|config\.php)/iu;
const AGENTES_SOSPECHOSOS = /(?:sqlmap|nikto|masscan|zgrab|gobuster|dirbuster|wpscan)/iu;

function parsearLinea(linea) {
  const partes = linea.match(/^(\S+) \S+ \S+ \[[^\]]+\] "[A-Z]+ ([^ "]+)[^"]*" (\d{3}) \S+ "[^"]*" "([^"]*)"/u);
  if (!partes) return null;
  return { ip: partes[1], ruta: partes[2], codigo: Number(partes[3]), agente: partes[4] };
}

function registrar(ips, solicitud) {
  const dato = ips.get(solicitud.ip) || { ip: solicitud.ip, solicitudes: 0, escaneos: 0, errores: 0 };
  dato.solicitudes += 1;
  if (RUTAS_ESCANEO.test(solicitud.ruta) && [403, 404, 444].includes(solicitud.codigo)) dato.escaneos += 1;
  if ([403, 404, 444].includes(solicitud.codigo)) dato.errores += 1;
  if (AGENTES_SOSPECHOSOS.test(solicitud.agente)) dato.escaneos += 1;
  ips.set(solicitud.ip, dato);
}

function resumir(lineas) {
  const ips = new Map();
  let lineasValidas = 0;
  for (const linea of lineas) {
    const solicitud = parsearLinea(linea);
    if (!solicitud) continue;
    lineasValidas += 1;
    registrar(ips, solicitud);
  }
  const sospechosas = [...ips.values()].filter((item) => item.escaneos > 0 || item.solicitudes >= 20)
    .sort((a, b) => b.escaneos - a.escaneos || b.solicitudes - a.solicitudes);
  return { lineasAnalizadas: lineasValidas, ipsSospechosas: sospechosas.length, topIPs: sospechosas.slice(0, 20) };
}

// Entrada: contenido de log y máximo de líneas. Acción: agrupa señales de escaneo. Salida: top IPs.
export function analizarLogs(contenido, ultimas = 500) {
  if (!Number.isInteger(ultimas) || ultimas < 1 || ultimas > 100_000) {
    throw new Error('El número de líneas debe estar entre 1 y 100000.');
  }
  return resumir(contenido.split(/\r?\n/u).filter(Boolean).slice(-ultimas));
}

// Entrada: ruta de log. Acción: lectura de solo lectura. Salida: resumen de las últimas líneas.
export async function analizarArchivoLogs(ruta, ultimas = 500) {
  if (!ruta) throw new Error('Indica la ruta del log Nginx.');
  return analizarLogs(await readFile(ruta, 'utf8'), ultimas);
}
