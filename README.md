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

3. Abrí el visor: `python -m http.server` en la carpeta del repo, entrá a
   `http://localhost:8000` y arrastrá `reporte.json`. El botón "Ver reporte de ejemplo"
   carga `examples/sample-report.json`.

## Barandas de seguridad

- **Alcance obligatorio**: sin `--scope` no corre. Todo host que no esté permitido se descarta,
  y las exclusiones siempre ganan. Las redirecciones que salen del alcance no se siguen.
- **Solo métodos seguros**: GET, HEAD y OPTIONS. Cualquier otro método se bloquea en el cliente.
- **Rate limit**: 2 requests por segundo por defecto (`--rate`).
- **User-Agent identificable**: `ShadowProbe/x.y (...) bugcrowd:<handle>`.

## Qué revisa hoy (v0.2)

| Área | Detalle |
|---|---|
| Transporte | Redirección HTTP→HTTPS, cadena de redirecciones |
| Cabeceras | HSTS (y max-age), CSP, X-Frame-Options / frame-ancestors, nosniff, Referrer-Policy |
| CSP | `unsafe-inline` sin nonce/hash, `unsafe-eval`, fuentes amplias (`*`, `https:`, `data:`), falta de `object-src` y `base-uri`, modo report-only |
| Cookies | Secure, HttpOnly, SameSite (marca más fuerte las que parecen de sesión) |
| TLS | Versión negociada, validez y vencimiento del certificado, SAN, aceptación de TLS 1.0/1.1 |
| Fingerprint | Servidor, CDN, lenguaje y framework/CMS con versión cuando se ve |

Cada hallazgo trae categoría **VRT sugerida** de Bugcrowd y un indicador de si suele ser
**reportable por sí solo**. La mayoría de los hallazgos pasivos no lo son: sirven como pista o
para subir el impacto de otro bug (por ejemplo, una CSP con `unsafe-inline` + un XSS).

## Próximas fases

- Descubrimiento: crawl liviano dentro del alcance, robots/sitemap/security.txt, endpoints en JS
  y clasificación de parámetros candidatos a SSRF, open redirect y XSS.
- Chequeos activos de bajo impacto: reflejo con marcador inofensivo, open redirect, CORS,
  archivos expuestos y SSRF solo contra un endpoint OOB propio.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```
