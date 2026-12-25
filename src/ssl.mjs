// === BLOQUE 1: Lectura del certificado ===
import tls from 'node:tls';

function resumenCertificado(certificado) {
  if (!certificado || !certificado.valid_to) {
    throw new Error('El servidor no entregó un certificado TLS válido para inspección.');
  }
  const vence = new Date(certificado.valid_to);
  const diasRestantes = Math.ceil((vence.getTime() - Date.now()) / 86_400_000);
  return {
    emisor: certificado.issuer,
    sujeto: certificado.subject,
    expira: vence.toISOString(),
    diasRestantes,
  };
}

// Entrada: URL HTTPS. Acción: abre TLS con límite de tiempo. Salida: datos del certificado.
export function revisarCertificado(urlEntrada, timeout = 5000) {
  const url = new URL(urlEntrada);
  if (url.protocol !== 'https:') throw new Error('La revisión TLS requiere una URL HTTPS.');
  const puerto = Number(url.port || 443);

  return new Promise((resolve, reject) => {
    let finalizada = false;
    const terminar = (error, resultado) => {
      if (finalizada) return;
      finalizada = true;
      clearTimeout(reloj);
      socket.destroy();
      if (error) reject(error);
      else resolve(resultado);
    };
    const socket = tls.connect({
      host: url.hostname, port: puerto, servername: url.hostname, rejectUnauthorized: false,
    });
    const reloj = setTimeout(() => terminar(new Error('Tiempo de espera TLS agotado.')), timeout);
    socket.once('secureConnect', () => {
      try {
        terminar(null, {
          ...resumenCertificado(socket.getPeerCertificate()),
          autorizado: socket.authorized,
          errorAutorizacion: socket.authorizationError || null,
        });
      } catch (error) {
        terminar(error);
      }
    });
    socket.once('error', (error) => terminar(new Error(`No se pudo validar TLS: ${error.message}`)));
  });
}
