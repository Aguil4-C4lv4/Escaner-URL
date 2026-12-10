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
- Requests enviados: 10
- Puntaje de riesgo orientativo: 4/100
- TLS: TLSv1.3, vence en 74 días

### Tecnologías

| Tecnología | Versión | Fuente |
|---|---|---|
| Cloudflare | - | header server, header cf-ray |
| Next.js | - | html |

### Descubrimiento

- Páginas crawleadas: 5 · endpoints: 13 · parámetros: 8 · requests: 9
- robots.txt: 2 rutas Disallow
- security.txt: `https://www.ejemplo.com/.well-known/security.txt` (https://www.ejemplo.com/vdp)
- JS analizados: 1
- Hosts vistos fuera de alcance (no se tocaron): `fuera.net`

#### Parámetros interesantes

| Parámetro | Candidato a | Dónde |
|---|---|---|
| `q` | reflejado (XSS) | `https://www.ejemplo.com/buscar?q=zapatillas` |
| `callback_url` | open redirect, SSRF | `https://www.ejemplo.com/contacto` |
| `next` | open redirect, SSRF | `https://www.ejemplo.com/login?next=/cuenta` |
| `target` | open redirect | `https://www.ejemplo.com/api/v1/proxy?target=x` |
| `url` | SSRF, open redirect | `https://www.ejemplo.com/go?url=https://www.ejemplo.com/promo` |
| `file` | SSRF | `https://www.ejemplo.com/api/v1/export?file=report.csv` |

Otros parámetros: `email`, `user`

<details><summary>Endpoints (13)</summary>

```
GET https://www.ejemplo.com/  [start]
GET https://www.ejemplo.com/api/v1/export?file=report.csv  [js:/static/app.js]
GET https://www.ejemplo.com/api/v1/proxy?target=x  [js:/static/app.js]
GET https://www.ejemplo.com/backup/  [robots]
GET https://www.ejemplo.com/buscar?q=zapatillas  [crawl]
POST https://www.ejemplo.com/contacto  [form]
GET https://www.ejemplo.com/desde-sitemap  [sitemap, crawl]
GET https://www.ejemplo.com/go?url=https://www.ejemplo.com/promo  [crawl]
GET https://www.ejemplo.com/login?next=/cuenta  [crawl, form]
GET https://www.ejemplo.com/privado/  [robots]
GET https://www.ejemplo.com/privado/x  [crawl]
GET https://www.ejemplo.com/salir/logout  [crawl]
GET https://www.ejemplo.com/static/app.js  [script]
```

</details>

### Hallazgos

#### [INFO] robots.txt menciona rutas que parecen sensibles

**VRT sugerida:** Sensitive Data Exposure > Disclosure of Secrets > Publicly accessible Robots.txt  
**¿Reportable solo?:** no, usalo como pista o para encadenar

robots.txt no protege nada: solo le pide a los buscadores que no indexen. Estas rutas pueden valer una revisión manual (sin fuerza bruta).

```
/backup/
```

**Recomendación:** Proteger con autenticación lo que no deba ser público.

_Nota:_ No es reportable por sí solo. Solo sirve si alguna ruta expone algo real.

#### [INFO] security.txt incompleto o vencido

**¿Reportable solo?:** no, usalo como pista o para encadenar

security.txt existe pero venció (Expires: 2020-01-01T00:00:00Z).

```
https://www.ejemplo.com/.well-known/security.txt
```

**Recomendación:** Actualizar security.txt según RFC 9116.

_Nota:_ Informativo; no suele pagar.

#### [INFO] 5 parámetros candidatos a open redirect / SSRF

**VRT sugerida:** Unvalidated Redirects and Forwards > Open Redirect > GET-Based / Server Security Misconfiguration > Server-Side Request Forgery (SSRF)  
**¿Reportable solo?:** no, usalo como pista o para encadenar

Por el nombre o el valor, estos parámetros probablemente reciben una URL. Son los primeros lugares donde probar open redirect y SSRF, a mano y dentro de las reglas del programa. ShadowProbe no envió ningún payload.

```
callback_url [open-redirect,ssrf] https://www.ejemplo.com/contacto
next [open-redirect,ssrf] https://www.ejemplo.com/login?next=/cuenta
target [open-redirect] https://www.ejemplo.com/api/v1/proxy?target=x
url [ssrf,open-redirect] https://www.ejemplo.com/go?url=https://www.ejemplo.com/promo
file [ssrf] https://www.ejemplo.com/api/v1/export?file=report.csv
```

**Recomendación:** Validar destinos contra una lista de permitidos del lado del servidor.

_Nota:_ Es una pista, no un hallazgo. Para SSRF usá solo un endpoint OOB propio.

#### [INFO] 1 parámetros que se reflejan en la respuesta

**VRT sugerida:** Cross-Site Scripting (XSS) > Reflected > Non-Self  
**¿Reportable solo?:** no, usalo como pista o para encadenar

El valor que ya traía la URL aparece tal cual en el HTML o en Location. Puede ser inofensivo (está codificado en otro lado, es texto plano) o el inicio de un XSS reflejado. Revisá el contexto a mano.

```
q (html) https://www.ejemplo.com/buscar?q=zapatillas
```

**Recomendación:** Codificar la salida según el contexto (HTML, atributo, JS).

_Nota:_ Pista para la Fase 3. No es XSS hasta que se demuestre ejecución.
