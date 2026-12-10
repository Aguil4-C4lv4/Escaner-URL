# ShadowProbe

Escáner **no destructivo** para bug bounty. Analiza la superficie pasiva de una URL
(cabeceras de seguridad, CSP, cookies, TLS y tecnologías) y genera un reporte JSON/Markdown
pensado para revisar antes de escribir un informe en Bugcrowd o HackerOne.

> Usalo solo contra activos que estén dentro del alcance de un programa que te autorice.
> Leé el brief: muchos programas piden un User-Agent o cabecera con tu usuario y un límite de requests.

## Instalación

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Uso

1. Armá el archivo de alcance a partir del brief (ver `examples/scope.example.txt`):

   ```
   www.ejemplo.com
   *.ejemplo.com
   !legacy.ejemplo.com
   ```

2. Corré el escaneo:

   ```bash
   python -m shadowprobe scan https://www.ejemplo.com \
     --scope scope.txt --handle tu_usuario --rate 2 \
     --json reporte.json --md reporte.md
   ```

   También podés pasar una lista con `-i urls.txt` y cabeceras extra con
   `-H "X-Bugcrowd-Research: tu_usuario"`.

   Para sumar el descubrimiento (Fase 2), agregá `--discover`:

   ```bash
   python -m shadowprobe scan https://www.ejemplo.com --scope scope.txt --handle tu_usuario \
     --discover --max-pages 25 --max-depth 2 --max-js 10 --json reporte.json
   ```

3. (Opcional) Recon automatizado con [Baqueano](https://github.com/Aguil4-C4lv4/baqueano).
   Baqueano enumera subdominios y ShadowProbe se queda solo con los que están en el alcance y responden.
   Se usa el **mismo archivo de alcance** en todo el pipeline y Baqueano no necesita cambios:

   ```bash
   # 1. Subdominios por DNS (fuerza bruta + wildcard + AXFR si el NS lo permite)
   baqueano subs -d ejemplo.com --axfr -o subs.json

   # 2. Filtro de alcance + sonda de vida (https, y http si no contesta)
   python -m shadowprobe live subs.json --scope scope.txt --handle tu_usuario -o urls.txt

   # 3. Escaneo de lo que quedó vivo
   python -m shadowprobe scan -i urls.txt --scope scope.txt --handle tu_usuario \
     --discover --json reporte.json --md reporte.md
   ```

   `live` descarta por alcance **antes** de mandar cualquier request (las exclusiones ganan), pasa por el
   mismo cliente con rate limit y User-Agent identificable, y deja en `urls.txt` una URL por línea.
   `scan -i` también acepta directamente el JSON de `baqueano subs` o `baqueano dirs`.
   Ojo: Baqueano consulta DNS sin mirar el alcance (los resolvers no son el objetivo), pero el AXFR sí
   habla con los NS del dominio: usalo solo si el programa lo permite.

4. Abrí el visor: `python -m http.server` en la carpeta del repo, entrá a
   `http://localhost:8000` y arrastrá `reporte.json`. El botón "Ver reporte de ejemplo"
   carga `examples/sample-report.json`.

## Barandas de seguridad

- **Alcance obligatorio**: sin `--scope` no corre. Todo host que no esté permitido se descarta,
  y las exclusiones siempre ganan. Las redirecciones que salen del alcance no se siguen.
- **Solo métodos seguros**: GET, HEAD y OPTIONS. Cualquier otro método se bloquea en el cliente.
- **Rate limit**: 2 requests por segundo por defecto (`--rate`).
- **User-Agent identificable**: `ShadowProbe/x.y (...) bugcrowd:<handle>`.
- **Descubrimiento acotado** (`--discover`): presupuesto fijo de páginas, profundidad y JS; respeta
  robots.txt al crawlear (las rutas prohibidas se listan, no se piden); no sigue enlaces que suenan a
  acciones (logout, delete, unsubscribe...); nunca envía formularios; los endpoints sacados de JS se
  listan pero no se piden; no manda payloads ni marcadores: la detección de reflejo usa solo los
  valores que ya traían las URLs del sitio.

## Qué revisa hoy (v0.4)

| Área | Detalle |
|---|---|
| Transporte | Redirección HTTP→HTTPS, cadena de redirecciones |
| Cabeceras | HSTS (y max-age), CSP, X-Frame-Options / frame-ancestors, nosniff, Referrer-Policy |
| CSP | `unsafe-inline` sin nonce/hash, `unsafe-eval`, fuentes amplias (`*`, `https:`, `data:`), falta de `object-src` y `base-uri`, modo report-only |
| Cookies | Secure, HttpOnly, SameSite (marca más fuerte las que parecen de sesión) |
| TLS | Versión negociada, validez y vencimiento del certificado, SAN, aceptación de TLS 1.0/1.1 |
| Fingerprint | Servidor, CDN, lenguaje y framework/CMS con versión cuando se ve |

Con `--discover` además:

| Área | Detalle |
|---|---|
| robots.txt | Reglas Allow/Disallow y sitemaps declarados; marca rutas que suenan sensibles |
| security.txt | `/.well-known/security.txt` (RFC 9116): Contact, Expires, Policy. Avisa si venció |
| Sitemaps | `sitemap.xml` o los de robots.txt, con índices (hasta 3 archivos) |
| Crawl | BFS liviano por enlaces, iframes, meta refresh y formularios, solo dentro del alcance |
| JavaScript | Rutas y URLs dentro de los JS del sitio y de los scripts inline (al estilo LinkFinder) |
| Parámetros | Junta parámetros de URLs, formularios y JS, y los clasifica |

Clasificación de parámetros (son **pistas**, no hallazgos):

- **open redirect**: nombres como `redirect`, `next`, `returnUrl`, `goto`, `dest`, `callback`, o un valor
  que parece URL/ruta. Si el valor aparece en la cabecera `Location` de una redirección, se marca también.
- **SSRF**: nombres como `url`, `uri`, `src`, `webhook`, `feed`, `proxy`, `image`, `file`, `callback`.
- **reflejado (XSS)**: el valor que ya traía la URL aparece tal cual en la respuesta; se indica si está
  en HTML, en un atributo o dentro de un `<script>`.

El visor web muestra todo esto en el panel *Discovery*, con filtros por tipo.

Cada hallazgo trae categoría **VRT sugerida** de Bugcrowd y un indicador de si suele ser
**reportable por sí solo**. La mayoría de los hallazgos pasivos no lo son: sirven como pista o
para subir el impacto de otro bug (por ejemplo, una CSP con `unsafe-inline` + un XSS).

## Próximas fases

- Chequeos activos de bajo impacto: reflejo con marcador inofensivo, open redirect, CORS,
  archivos expuestos y SSRF solo contra un endpoint OOB propio.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```
