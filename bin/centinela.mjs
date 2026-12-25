#!/usr/bin/env node
// === BLOQUE 1: Ayuda de uso ===
import { revisarCabeceras } from '../src/cabeceras.mjs';
import { revisarCertificado } from '../src/ssl.mjs';
import { revisarExpuestos } from '../src/expuestos.mjs';
import { revisarPuertos } from '../src/puertos.mjs';
import { analizarArchivoLogs } from '../src/logs.mjs';
import { calcularPuntaje, generarRecetaNginx } from '../src/score.mjs';
import { enviarARadar } from '../src/puenteRadar.mjs';

function mostrarAyuda() {
  console.log(`Centinela-Web v1.0 — JC Labs
Uso:
  centinela audit <url> [--json] [--enviar-radar]
  centinela puertos [--host 127.0.0.1] [--puertos 22,80,443,3010,3099,5434]
  centinela logs [ruta-log-nginx] [--ultimas 500] [--json]
  centinela help

Audita únicamente infraestructura propia o con permiso escrito. Las comprobaciones
son limitadas y no realizan fuerza bruta ni pruebas destructivas.`);
}

function opcion(args, nombre, defecto) {
  const indice = args.indexOf(nombre);
  if (indice < 0) return defecto;
  const valor = args[indice + 1];
  if (!valor || valor.startsWith('--')) throw new Error(`Falta el valor de ${nombre}.`);
  return valor;
}

function formatear(resultado, json) {
  if (json) {
    console.log(JSON.stringify(resultado, null, 2));
    return;
  }
  if (resultado.herramienta) {
    console.log(`${resultado.herramienta} — ${resultado.objetivo}`);
    console.log(`Puntaje: ${resultado.puntaje}/100 (${resultado.grado})`);
    for (const item of resultado.hallazgos) console.log(`- [${item.severidad}] ${item.titulo}`);
    console.log(`\nReceta Nginx:\n${resultado.recetaNginx}`);
    return;
  }
  if (resultado.resultados) {
    console.log(`Puertos TCP en ${resultado.host}:`);
    for (const item of resultado.resultados) console.log(`- ${item.puerto}: ${item.estado}`);
    return;
  }
  console.log(`Líneas analizadas: ${resultado.lineasAnalizadas}; IPs sospechosas: ${resultado.ipsSospechosas}`);
  for (const item of resultado.topIPs) {
    console.log(`- ${item.ip}: ${item.escaneos} señales, ${item.solicitudes} solicitudes`);
  }
}

async function auditar(args) {
  const objetivo = args.find((arg) => !arg.startsWith('--'));
  if (!objetivo) throw new Error('Uso: centinela audit <url> [--json] [--enviar-radar]');
  const destino = new URL(objetivo);
  const [cabeceras, expuestos] = await Promise.all([
    revisarCabeceras(destino.toString()), revisarExpuestos(destino.toString()),
  ]);
  const hallazgos = [...cabeceras.hallazgos, ...expuestos.hallazgos];
  let ssl = null;
  if (destino.protocol === 'https:') {
    ssl = await revisarCertificado(destino.toString());
    if (!ssl.autorizado) {
      hallazgos.push({
        id: 'certificado-no-confiable', severidad: 'alto',
        titulo: 'Certificado TLS no confiable',
        detalle: `No se pudo validar la cadena TLS: ${ssl.errorAutorizacion}.`,
      });
    }
    if (ssl.diasRestantes <= 30) {
      hallazgos.push({
        id: 'certificado-proximo-a-vencer',
        severidad: ssl.diasRestantes <= 15 ? 'critico' : 'alto',
        titulo: `Certificado TLS vence en ${ssl.diasRestantes} días`,
        detalle: `Fecha de expiración: ${ssl.expira}.`,
      });
    }
  }
  const puntuacion = calcularPuntaje(hallazgos);
  const resultado = {
    herramienta: 'Centinela-Web', version: '1.0.0', objetivo: destino.origin,
    status: cabeceras.status, ssl, archivosExpuestos: expuestos.archivosExpuestos,
    pruebaRateLimit: expuestos.pruebaRateLimit, hallazgos, ...puntuacion,
    recetaNginx: generarRecetaNginx(hallazgos),
  };
  if (args.includes('--enviar-radar')) resultado.radar = await enviarARadar(resultado);
  formatear(resultado, args.includes('--json'));
}

async function inspeccionarPuertos(args) {
  const host = opcion(args, '--host', '127.0.0.1');
  const puertos = opcion(args, '--puertos', '22,80,443,3010,3099,5434');
  formatear(await revisarPuertos(host, puertos), args.includes('--json'));
}

async function inspeccionarLogs(args) {
  const ruta = args.find((arg) => !arg.startsWith('--'));
  const ultimas = Number(opcion(args, '--ultimas', '500'));
  formatear(await analizarArchivoLogs(ruta, ultimas), args.includes('--json'));
}

// === BLOQUE 2: Despacho de subcomandos ===
async function ejecutar() {
  const [comando = 'help', ...args] = process.argv.slice(2);
  if (comando === 'help' || comando === '--help' || comando === '-h') return mostrarAyuda();
  if (comando === 'audit') return auditar(args);
  if (comando === 'puertos') return inspeccionarPuertos(args);
  if (comando === 'logs') return inspeccionarLogs(args);
  throw new Error(`Subcomando desconocido: ${comando}. Ejecuta "centinela help".`);
}

ejecutar().catch((error) => {
  console.error(`Error: ${error.message}`);
  process.exitCode = 1;
});
