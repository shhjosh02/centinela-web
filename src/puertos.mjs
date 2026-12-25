// === BLOQUE 1: Conexiones TCP limitadas ===
import net from 'node:net';

export function validarPuertos(puertos) {
  const lista = Array.isArray(puertos) ? puertos : String(puertos).split(',');
  const valores = lista.map((puerto) => Number(String(puerto).trim()));
  if (valores.length > 32 || valores.some((puerto) => !Number.isInteger(puerto) || puerto < 1 || puerto > 65535)) {
    throw new Error('Indica entre 1 y 32 puertos TCP válidos (1–65535).');
  }
  return [...new Set(valores)];
}

function probarPuerto(host, puerto, timeout) {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port: puerto });
    let terminado = false;
    const finalizar = (estado) => {
      if (terminado) return;
      terminado = true;
      socket.destroy();
      resolve({ host, puerto, estado });
    };
    socket.setTimeout(timeout, () => finalizar('timeout'));
    socket.once('connect', () => finalizar('abierto'));
    socket.once('error', () => finalizar('cerrado'));
  });
}

// Entrada: host y puertos elegidos. Acción: prueba TCP en serie. Salida: resultado por puerto.
export async function revisarPuertos(host = '127.0.0.1', puertos = [22, 80, 443, 3010, 3099, 5434]) {
  if (!host || /[\s/]/u.test(host)) throw new Error('Host no válido.');
  const lista = validarPuertos(puertos);
  const resultados = [];
  for (const puerto of lista) resultados.push(await probarPuerto(host, puerto, 1500));
  return { host, resultados };
}
