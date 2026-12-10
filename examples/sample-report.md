# Reporte ShadowProbe

> Generado automáticamente. Verificá cada hallazgo a mano antes de reportarlo y revisá el brief del programa (alcance y exclusiones).

## http://app.ejemplo.com/

- URL final: `https://app.ejemplo.com/`
- Estado HTTP: 200
- Fecha: 2026-12-10T16:44:23.721869+00:00
- Requests enviados: 2
- Puntaje de riesgo orientativo: 24/100
- TLS: TLSv1.3, vence en 74 días

### Tecnologías

| Tecnología | Versión | Fuente |
|---|---|---|
| Apache | 2.4.49 | header server |
| jQuery | - | html |
| PHP | 7.4.3 | header x-powered-by, cookie PHPSESSID |
| WordPress | 6.4.2 | html |

### Hallazgos

#### [LOW] CSP permite scripts inline (script-src 'unsafe-inline')

**VRT sugerida:** Server Security Misconfiguration > Content Security Policy  
**¿Reportable solo?:** no, usalo como pista o para encadenar

Con 'unsafe-inline' y sin nonces/hashes, la CSP no frena un XSS reflejado o almacenado: cualquier <script> o handler inyectado se ejecuta.

```
Content-Security-Policy: script-src 'self' 'unsafe-inline' https:
```

**Recomendación:** Reemplazar 'unsafe-inline' por nonces o hashes.

_Nota:_ Clave para justificar severidad si encontrás un XSS: la CSP no lo mitiga.

#### [LOW] CSP con fuentes demasiado amplias en script-src

**VRT sugerida:** Server Security Misconfiguration > Content Security Policy  
**¿Reportable solo?:** no, usalo como pista o para encadenar

Fuentes como * , https: o data: permiten cargar scripts desde cualquier origen y anulan la protección contra XSS.

```
Content-Security-Policy: script-src 'self' 'unsafe-inline' https:
fuentes amplias: https:
```

**Recomendación:** Restringir a orígenes concretos o usar nonces con 'strict-dynamic'.

_Nota:_ Por sí sola, la falta de esta cabecera suele cerrarse como informativa o N/A. Usala como pista para encadenar con otro bug (por ejemplo, XSS o clickjacking con impacto).

#### [LOW] Cookie 'PHPSESSID' sin Secure, HttpOnly, SameSite

**VRT sugerida:** Server Security Misconfiguration > Missing Secure or HTTPOnly Cookie Flag  
**¿Reportable solo?:** no, usalo como pista o para encadenar

Parece una cookie de sesión: sin HttpOnly, un XSS puede robarla directamente.

```
Set-Cookie: PHPSESSID=abc123; path=/
```

**Recomendación:** Setear Secure; HttpOnly; SameSite=Lax (o Strict) en cookies sensibles.

_Nota:_ Útil para subir el impacto de un XSS (robo de sesión). Solo, suele ser N/A.

#### [INFO] Falta Strict-Transport-Security

**VRT sugerida:** Server Security Misconfiguration > Lack of Security Headers > Strict-Transport-Security  
**¿Reportable solo?:** no, usalo como pista o para encadenar

Sin HSTS un atacante en la red puede forzar el primer acceso por HTTP (SSL stripping).

**Recomendación:** Strict-Transport-Security: max-age=31536000; includeSubDomains

_Nota:_ Por sí sola, la falta de esta cabecera suele cerrarse como informativa o N/A. Usala como pista para encadenar con otro bug (por ejemplo, XSS o clickjacking con impacto).

#### [INFO] CSP sin object-src

**VRT sugerida:** Server Security Misconfiguration > Content Security Policy  
**¿Reportable solo?:** no, usalo como pista o para encadenar

Sin object-src ni default-src se pueden cargar plugins (<object>/<embed>).

```
Content-Security-Policy: script-src 'self' 'unsafe-inline' https:
```

**Recomendación:** Agregar object-src 'none'.

_Nota:_ Por sí sola, la falta de esta cabecera suele cerrarse como informativa o N/A. Usala como pista para encadenar con otro bug (por ejemplo, XSS o clickjacking con impacto).

#### [INFO] CSP sin base-uri

**VRT sugerida:** Server Security Misconfiguration > Content Security Policy  
**¿Reportable solo?:** no, usalo como pista o para encadenar

Sin base-uri, una inyección de HTML puede meter <base href> y redirigir scripts relativos a un dominio del atacante (incluso con nonces).

```
Content-Security-Policy: script-src 'self' 'unsafe-inline' https:
```

**Recomendación:** Agregar base-uri 'none' o 'self'.

_Nota:_ Por sí sola, la falta de esta cabecera suele cerrarse como informativa o N/A. Usala como pista para encadenar con otro bug (por ejemplo, XSS o clickjacking con impacto).

#### [INFO] Sin protección contra framing (X-Frame-Options / frame-ancestors)

**VRT sugerida:** Server Security Misconfiguration > Clickjacking > Non-Sensitive Action  
**¿Reportable solo?:** no, usalo como pista o para encadenar

La página puede embeberse en un iframe ajeno. Solo es reportable si hay una acción sensible de un clic (cambiar email, borrar cuenta, aprobar OAuth).

**Recomendación:** Agregar frame-ancestors 'self' en la CSP o X-Frame-Options: DENY.

_Nota:_ Armá un PoC con una acción sensible concreta; sin eso es N/A.

#### [INFO] Falta X-Content-Type-Options: nosniff

**VRT sugerida:** Server Security Misconfiguration > Lack of Security Headers > X-Content-Type-Options  
**¿Reportable solo?:** no, usalo como pista o para encadenar

El navegador puede interpretar respuestas con otro tipo MIME (MIME sniffing).

**Recomendación:** X-Content-Type-Options: nosniff

_Nota:_ Por sí sola, la falta de esta cabecera suele cerrarse como informativa o N/A. Usala como pista para encadenar con otro bug (por ejemplo, XSS o clickjacking con impacto).

#### [INFO] Falta Referrer-Policy

**VRT sugerida:** Server Security Misconfiguration > Lack of Security Headers > Referrer-Policy  
**¿Reportable solo?:** no, usalo como pista o para encadenar

Sin política explícita, el navegador usa strict-origin-when-cross-origin. Revisá si hay tokens en la URL que puedan filtrarse por Referer.

**Recomendación:** Referrer-Policy: strict-origin-when-cross-origin (o no-referrer).

_Nota:_ Por sí sola, la falta de esta cabecera suele cerrarse como informativa o N/A. Usala como pista para encadenar con otro bug (por ejemplo, XSS o clickjacking con impacto).

#### [INFO] Divulgación de tecnología/versión en server

**VRT sugerida:** Server Security Misconfiguration > Fingerprinting/Banner Disclosure  
**¿Reportable solo?:** no, usalo como pista o para encadenar

La cabecera expone software y versión. Sirve para buscar CVEs de esa versión; por sí sola casi nunca se acepta.

```
server: Apache/2.4.49 (Unix)
```

**Recomendación:** Ocultar banners y versiones en las cabeceras.

_Nota:_ Por sí sola, la falta de esta cabecera suele cerrarse como informativa o N/A. Usala como pista para encadenar con otro bug (por ejemplo, XSS o clickjacking con impacto).

#### [INFO] Divulgación de tecnología/versión en x-powered-by

**VRT sugerida:** Server Security Misconfiguration > Fingerprinting/Banner Disclosure  
**¿Reportable solo?:** no, usalo como pista o para encadenar

La cabecera expone software y versión. Sirve para buscar CVEs de esa versión; por sí sola casi nunca se acepta.

```
x-powered-by: PHP/7.4.3
```

**Recomendación:** Ocultar banners y versiones en las cabeceras.

_Nota:_ Por sí sola, la falta de esta cabecera suele cerrarse como informativa o N/A. Usala como pista para encadenar con otro bug (por ejemplo, XSS o clickjacking con impacto).

#### [INFO] Cookie 'lang' sin HttpOnly

**VRT sugerida:** Server Security Misconfiguration > Missing Secure or HTTPOnly Cookie Flag  
**¿Reportable solo?:** no, usalo como pista o para encadenar

Faltan flags recomendados en la cookie.

```
Set-Cookie: lang=es; Path=/; Secure; SameSite=Lax
```

**Recomendación:** Setear Secure; HttpOnly; SameSite=Lax (o Strict) en cookies sensibles.

_Nota:_ Útil para subir el impacto de un XSS (robo de sesión). Solo, suele ser N/A.

## https://www.ejemplo.com/

- URL final: `https://www.ejemplo.com/`
- Estado HTTP: 200
- Fecha: 2026-12-10T16:44:23.724989+00:00
- Requests enviados: 1
- Puntaje de riesgo orientativo: 0/100
- TLS: TLSv1.3, vence en 74 días

### Tecnologías

| Tecnología | Versión | Fuente |
|---|---|---|
| Cloudflare | - | header server, header cf-ray |
| Next.js | - | html |

### Hallazgos

Sin observaciones.
