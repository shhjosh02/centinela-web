# Centinela-Web v1.0

Escáner CLI defensivo y ultraliviano en Node.js (cero dependencias externas, solo módulos nativos) creado en **JC Labs (Estudio Independiente de Software)** para auditar dominios propios, cabeceras HTTP, certificados SSL/TLS y logs de Nginx.

> **Uso ético obligatorio:** diseñado exclusivamente para auditar infraestructura propia o de clientes con autorización escrita. No realiza fuerza bruta ni pruebas destructivas.

## Qué audita

- **Cabeceras de seguridad y cookies:** HSTS, CSP, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, flags de cookies (`HttpOnly`, `Secure`, `SameSite`) y política CORS.
- **Certificados SSL/TLS:** verifica validez, emisor y días restantes antes del vencimiento usando `node:tls`.
- **Superficie expuesta (pasiva):** comprueba con pausas controladas la ausencia de archivos sensibles (`/.env`, `/.git/HEAD`, `/backup.sql`, `/package.json`, `.js.map`) y señales de `rate-limit`.
- **Puertos y logs Nginx:** inspección TCP acotada y análisis de solo lectura de intentos de escaneo en logs de acceso.
- **Calificación y remediación:** calcula nota `A+` a `F`, genera receta Nginx lista para aplicar y opcionalmente envía el reporte JSON al puente interno de **RADAR JC**.

## Instalación y uso

    git clone https://github.com/shhjosh02/centinela-web.git
    cd centinela-web
    npm link

    centinela audit https://tu-dominio.com
    centinela audit https://tu-dominio.com --json --enviar-radar
    centinela puertos --host 127.0.0.1 --puertos 22,80,443,3010,3099,5434
    centinela logs /var/log/nginx/access.log --ultimas 500

## Pruebas

    node --test

Verificado con 5/5 pruebas unitarias locales y 96/100 en Escarabajo v3.2.0 (0 hallazgos de seguridad).
