// === BLOQUE 1: Puntuación y grado ===
const DESCUENTOS = { critico: 35, alto: 20, medio: 10, bajo: 4 };

export function calcularPuntaje(hallazgos = []) {
  const penalizacion = hallazgos.reduce((suma, item) => suma + (DESCUENTOS[item.severidad] || 0), 0);
  const puntaje = Math.max(0, Math.min(100, 100 - penalizacion));
  return { puntaje, grado: obtenerGrado(puntaje) };
}

export function obtenerGrado(puntaje) {
  if (puntaje >= 98) return 'A+';
  if (puntaje >= 90) return 'A';
  if (puntaje >= 80) return 'B';
  if (puntaje >= 70) return 'C';
  if (puntaje >= 60) return 'D';
  return 'F';
}

// === BLOQUE 2: Receta de configuración Nginx ===
const DIRECTIVAS = {
  'strict-transport-security': 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
  'content-security-policy': 'add_header Content-Security-Policy "default-src \'self\'; frame-ancestors \'self\'" always;',
  'x-frame-options': 'add_header X-Frame-Options "SAMEORIGIN" always;',
  'x-content-type-options': 'add_header X-Content-Type-Options "nosniff" always;',
  'referrer-policy': 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
  'permissions-policy': 'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;',
};

// Entrada: hallazgos. Acción: selecciona directivas faltantes. Salida: fragmento listo para Nginx.
export function generarRecetaNginx(hallazgos = []) {
  const faltantes = new Set(hallazgos.map((item) => item.id));
  const directivas = Object.entries(DIRECTIVAS).filter(([nombre]) => faltantes.has(nombre))
    .map(([, directiva]) => `    ${directiva}`);
  if (!directivas.length) return '# No faltan cabeceras HTTP de seguridad.';
  return ['# Añade dentro del bloque server {} y valida con nginx -t:', ...directivas].join('\n');
}
