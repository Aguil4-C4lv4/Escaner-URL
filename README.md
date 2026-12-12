# ShadowProbe

Escáner **no destructivo** para bug bounty, pasivo por defecto. Le pasás una URL y te devuelve un
expediente con todo lo que se puede saber del sitio mirando sus respuestas normales:
redirecciones, cabeceras de seguridad, política CSP, cookies, TLS y tecnologías con versión.
Con `--discover` además mapea la superficie: robots.txt, sitemap, security.txt, un crawl liviano
dentro del alcance, rutas escondidas en el JavaScript y los parámetros que conviene probar
(candidatos a open redirect, SSRF y XSS reflejado).
Con `--verify` (Fase 3, **testing activo, solo con autorización**) confirma esos candidatos con
pruebas inofensivas y deja la evidencia lista para el reporte.
Cada observación viene explicada, con su categoría VRT de Bugcrowd y un aviso de si se puede
reportar sola o sirve como pista para encadenar con otro bug.

> **Usalo solo contra activos que estén dentro del alcance de un programa que te autorice**
> (o con autorización por escrito del dueño). Leé el brief: muchos programas piden un
> User-Agent o cabecera con tu usuario y un límite de requests por segundo.

---

## Paso a paso

### 1. Requisitos

- Python 3.10 o más nuevo (`python3 --version`)
- git

### 2. Descargar e instalar

```bash
git clone https://github.com/Aguil4-C4lv4/Escaner-URL
cd Escaner-URL
python3 -m venv .venv
source .venv/bin/activate          # en Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### 2b. Actualizar a la última versión

Cada vez que se suma algo nuevo (por ejemplo `--discover`), tu copia local no se entera sola.
Dentro de la carpeta del repo:

```bash
git checkout main
git pull
source .venv/bin/activate          # en Windows: .venv\Scripts\activate
pip install -r requirements.txt    # por si cambiaron las dependencias
```

Para confirmar que tenés la versión nueva:

```bash
python -m shadowprobe --version
python -m shadowprobe scan --help | grep verify
```

Si el segundo comando no muestra nada, seguís con una versión vieja: revisá que estés en la
carpeta correcta y en la rama `main` (`git branch`).

### 2c. Antes de escanear: autorización

Solo escaneá activos que estén **dentro del alcance de un programa** (Bugcrowd, HackerOne, un
VDP como el de NASA) o para los que tengas **autorización por escrito del dueño**. Un sitio
público no es un permiso. Aunque ShadowProbe no manda payloads, con `--discover` recorre unas
40 páginas y todo queda en los logs del sitio con tu usuario en el User-Agent. Leé el brief y
copiá el alcance y las exclusiones tal cual al `scope.txt`.

### 3. Armar el archivo de alcance (`scope.txt`)

El escáner **no toca nada que no esté en este archivo**. Copiá lo que dice el brief del
programa, una regla por línea:

```
# Hosts permitidos
www.ejemplo.com
*.ejemplo.com              # cualquier subdominio (no incluye ejemplo.com a secas)
https://api.ejemplo.com/v1 # también vale una URL: se toma solo el host

# Exclusiones: empiezan con ! y siempre ganan
!legacy.ejemplo.com
!*.dev.ejemplo.com
```

Hay un modelo en `examples/scope.example.txt`.

### 4. Correr el escaneo

```bash
python -m shadowprobe scan https://www.ejemplo.com \
  --scope scope.txt \
  --handle tu_usuario \
  --html reporte.html --json reporte.json --md reporte.md
```

Para sumar el descubrimiento de superficie (recomendado), agregá `--discover`:

```bash
python -m shadowprobe scan https://www.ejemplo.com \
  --scope scope.txt --handle tu_usuario \
  --discover --html reporte.html --json reporte.json
```

| Opción | Para qué sirve |
|---|---|
| `--scope` | Archivo de alcance. **Obligatorio**. |
| `--handle` | Tu usuario de Bugcrowd/H1. Se agrega al User-Agent para que el programa te identifique. |
| `--rate` | Requests por segundo (por defecto 2). Bajalo si el brief lo pide. |
| `-H "Nombre: valor"` | Cabecera extra, por ejemplo `-H "X-Bugcrowd-Research: tu_usuario"`. |
| `-i urls.txt` | Escanear varias URLs (una por línea). Las que estén fuera de alcance se saltean. |
| `--no-tls` | No inspeccionar TLS. |
| `--html` / `--json` / `--md` | Formatos de salida. |
| `--timeout` | Segundos de espera por request (por defecto 15). |
| `--discover` | Activa el descubrimiento: robots.txt, sitemap, security.txt, crawl, JS y parámetros. |
| `--max-pages` | Páginas HTML que puede pedir el crawl (por defecto 25). |
| `--max-depth` | Cuántos clics de distancia desde la URL inicial (por defecto 2). |
| `--max-js` | Archivos JavaScript a analizar (por defecto 10). |
| `--ignore-robots` | Crawlear también lo que robots.txt prohíbe. Usalo solo si el programa lo permite. |
| `--verify` | Fase 3: confirma los candidatos con pruebas inofensivas. Activa `--discover` solo. Ver paso 4b. |
| `--oob-url` | Tu endpoint OOB para probar SSRF (interactsh o Burp Collaborator). Sin esto, SSRF no se prueba. |
| `--verify-max` | Tope de requests de verificación (por defecto 40). |
| `--verify-params` | Parámetros a probar por clase (por defecto 10). |
| `--verify-only` | Probar solo una clase: `open-redirect`, `xss-reflected` o `ssrf`. Se puede repetir. |
| `--verify-js` | Probar también rutas sacadas del JavaScript (por defecto no se tocan). |
| `--yes` | Saltear la pregunta de autorización (para scripts). |

Con `--discover` y los valores por defecto, un escaneo hace como mucho unas 40 requests. A
2 por segundo, tarda alrededor de 20 segundos por URL.

En la terminal vas a ver la bitácora y un resumen por URL con la cantidad de hallazgos por
severidad.

### 4b. Verificar los candidatos (`--verify`, Fase 3)

`--discover` te dice "este parámetro **parece** un open redirect". `--verify` lo prueba y te dice
"**se confirma**" o "no se confirma", con la request y la respuesta como evidencia.

> **Esto es testing activo.** Usalo solo si el programa lo permite o tenés autorización por
> escrito del dueño. Antes de mandar nada, el escáner te pregunta si tenés autorización y tenés
> que escribir `SI`. Si respondés otra cosa, no se envía ninguna request.

> **Guía detallada por vulnerabilidad** (XSS, SSRF y open redirect, con la confirmación a mano
> y qué poner en el reporte): [docs/guia-verify.md](docs/guia-verify.md).

**Paso 1: preparar un endpoint OOB (solo si querés probar SSRF).** Usá uno tuyo:

- interactsh: instalá el cliente (`go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest`),
  corré `interactsh-client` y copiá el dominio que te da, algo como `c0ffee1234.oast.fun`.
  Dejalo abierto: ahí van a aparecer las interacciones.
- Burp Suite Pro: en la pestaña Collaborator, "Copy to clipboard".

**Paso 2: correr el escaneo con `--verify`.**

```bash
python -m shadowprobe scan https://www.ejemplo.com \
  --scope scope.txt --handle tu_usuario \
  --verify --oob-url c0ffee1234.oast.fun \
  --html reporte.html --json reporte.json --md reporte.md
```

Sin `--oob-url` prueba solo open redirect y XSS. Para una sola clase:
`--verify --verify-only open-redirect`.

**Paso 3: leer el resultado.** En la terminal y en la sección **IX. Verificación** del expediente,
cada prueba sale con uno de estos resultados:

| Resultado | Qué significa |
|---|---|
| **Confirmado** | La prueba salió positiva. Tenés la request, la respuesta y por qué cuenta. |
| **Probable** | Hay señales fuertes pero falta algo (por ejemplo, la respuesta no es HTML). Revisalo a mano. |
| **Pendiente OOB** | Se mandó el callback de SSRF. Buscá el token en tu cliente OOB (paso 4). |
| **No confirmado** | El sitio se defendió bien en esa prueba (escapó los caracteres, no redirigió afuera). |

**Paso 4: cruzar los tokens de SSRF.** La tabla "Tokens OOB para cruzar" lista cada token
(`shpb...`) con su parámetro. Si en `interactsh-client` aparece una consulta DNS o HTTP con ese
token **desde una IP del objetivo**, ese parámetro tiene SSRF. Si solo hay DNS, es un SSRF ciego
(menor impacto). **No sigas con metadata de la nube ni servicios internos** sin permiso explícito
del programa.

**Qué manda cada prueba (y por qué es inofensiva):**

| Clase | Qué envía | Cuándo se confirma |
|---|---|---|
| Open redirect | `https://example.com/shpb<token>` y, si no funciona, `//example.com/shpb<token>`. | Si la respuesta es una redirección con `Location` apuntando a `example.com`. La redirección **no se sigue**. |
| XSS reflejado | `shpb<token>"'<>shpb<token>`: un marcador con cuatro caracteres especiales en el medio. Sin etiquetas, sin `<script>`, sin JavaScript. | Si el marcador vuelve y los caracteres que hacen falta para romper ese contexto llegan sin escapar (`<` y `>` en HTML, la comilla en un atributo, comilla o `</script>` dentro de un script). Después demostrá ejecución a mano con un payload mínimo, como `print()`. |
| SSRF | `https://<token>.tu-oob/<token>`. | Cuando ves la interacción con ese token en tu cliente OOB. |

**Cuántas requests manda:** como mucho `--verify-max` (40 por defecto), a la velocidad de `--rate`.
Prueba hasta 10 parámetros por clase. Para XSS prueba primero los que ya se reflejaban en
`--discover` y después el resto de los parámetros GET.

**Qué NO hace:** no envía formularios, no usa POST/PUT/DELETE, no toca URLs que suenan a acciones
(logout, delete, unsubscribe...), no prueba rutas sacadas del JavaScript salvo con `--verify-js`
y nunca sale del alcance (la URL OOB la pide el servidor del objetivo, no el escáner).

**Cómo pasarlo al reporte:** en `reporte.md` está la sección "Verificación" con cada caso
confirmado: el "por qué cuenta", la request y la respuesta en bloques de código. Copiá eso como
prueba de concepto, sumá el impacto y la VRT que figura en el hallazgo.

### 5. Leer el expediente

Abrí `reporte.html` con doble clic (o `firefox reporte.html`). Es un archivo autocontenido:
no necesita servidor ni otros archivos. Tiene estas secciones:

1. **Resumen**: URL final, código HTTP, puntaje de riesgo orientativo y conteo por severidad.
2. **Respuesta HTTP**: la cadena de redirecciones paso a paso.
3. **Cabeceras de seguridad**: cuáles están y cuáles faltan, más todas las cabeceras crudas.
4. **Cookies**: flags Secure, HttpOnly y SameSite de cada una.
5. **TLS**: versión, cifrado, certificado, vencimiento y protocolos viejos.
6. **Tecnologías**: qué software se detectó y con qué versión.
7. **Hallazgos**: cada observación con evidencia, recomendación, VRT y si es reportable sola.
   Se pueden filtrar por severidad.
8. **Descubrimiento** (si usaste `--discover`): resumen de robots.txt, security.txt y sitemaps,
   la tabla de parámetros con filtros (Interesantes, Open redirect, SSRF, Reflejados, Todos),
   el motivo de cada marca y la lista completa de endpoints con su fuente.
9. **Verificación** (si usaste `--verify`): resultado de cada prueba, tokens OOB para cruzar y
   la evidencia (request, respuesta, fragmento y por qué cuenta) de lo confirmado.
10. **Bitácora**: lo que hizo el escáner.

El botón **Imprimir / PDF** sirve para guardarlo. `reporte.md` tiene lo mismo en Markdown,
cómodo para copiar partes a un reporte, y `reporte.json` sirve para procesarlo con otras
herramientas o abrirlo en `index.html` (arrastrándolo).

> El navegador no puede escanear otros dominios por su cuenta (CORS no deja leer cabeceras
> ajenas), por eso el análisis lo hace siempre el CLI y la página solo lo muestra.

---

## Qué escanea y qué se busca con cada cosa

El escáner hace una o pocas requests GET normales (como un navegador) y analiza la respuesta.
Sin `--verify` no envía payloads ni intenta explotar nada. La idea es mapear la superficie y encontrar
**debilidades de configuración** que te digan dónde vale la pena buscar a mano.

### Transporte y redirecciones

- **Qué mira:** si el sitio responde por HTTP sin redirigir a HTTPS y por dónde pasa cada
  redirección. Las redirecciones que salen del alcance se anotan pero no se siguen.
- **Qué se busca:** login o datos sensibles viajando en texto plano, y redirecciones raras
  (otros dominios, parámetros en la URL) que después conviene revisar a mano por si hay un
  open redirect.

### Cabeceras de seguridad

| Cabecera | Qué protege | Qué significa que falte |
|---|---|---|
| `Strict-Transport-Security` (HSTS) | Obliga al navegador a usar siempre HTTPS. | Un atacante en la misma red puede forzar el primer acceso por HTTP (SSL stripping). También se avisa si `max-age` es corto. |
| `Content-Security-Policy` (CSP) | Limita de dónde se pueden cargar y ejecutar scripts. | Si aparece un XSS, nada en el navegador lo frena. |
| `X-Frame-Options` / `frame-ancestors` | Impide que la página se meta en un iframe ajeno. | Posible clickjacking. Solo paga si hay una acción sensible de un clic (cambiar email, borrar cuenta, aprobar OAuth). |
| `X-Content-Type-Options: nosniff` | Evita que el navegador "adivine" el tipo de archivo. | Un archivo subido podría interpretarse como HTML o JS. |
| `Referrer-Policy` | Controla qué URL se filtra al navegar a otros sitios. | Si hay tokens en la URL (reset de contraseña, sesiones), podrían filtrarse por la cabecera Referer. |
| `Permissions-Policy`, `Cross-Origin-Opener-Policy` | Restringen APIs del navegador y el aislamiento entre ventanas. | Se muestran en el expediente como información de contexto. |

**Ojo:** la falta de cabeceras **casi nunca se acepta sola** en Bugcrowd (suele ser P5 o N/A).
El escáner lo marca como "pista / encadenar": te sirve para justificar más impacto cuando
encontrás otro bug.

### Análisis de la CSP

Cuando hay CSP, el escáner la desarma directiva por directiva y busca:

- `'unsafe-inline'` sin nonces ni hashes: cualquier `<script>` inyectado se ejecuta, así que la
  CSP no mitiga un XSS.
- `'unsafe-eval'`: habilita `eval()`, útil para gadgets de XSS en frameworks.
- Fuentes demasiado amplias (`*`, `https:`, `data:`, `blob:`): permiten cargar scripts de
  cualquier lado.
- Falta de `object-src` (se pueden cargar plugins) y de `base-uri` (una inyección de HTML puede
  meter `<base href>` y redirigir los scripts relativos a un dominio del atacante).
- Política solo en modo `report-only`: existe pero no bloquea nada.

**Qué se busca:** saber de antemano si un XSS que encuentres va a poder ejecutarse, y tener el
argumento para subir la severidad en el reporte.

### Cookies

- **Qué mira:** cada `Set-Cookie` y sus flags `Secure`, `HttpOnly` y `SameSite`. Marca más
  fuerte las que parecen de sesión (nombres con `sess`, `sid`, `auth`, `token`, `jwt`...).
- **Qué se busca:** una cookie de sesión sin `HttpOnly` significa que un XSS puede robar la
  sesión y tomar la cuenta (eso convierte un XSS medio en uno alto). Sin `SameSite`, revisá si
  hay acciones vulnerables a CSRF. Sin `Secure`, la cookie puede viajar por HTTP.

### TLS

- **Qué mira:** versión negociada, cifrado, si el certificado valida, emisor, vencimiento, SAN
  (los otros dominios que cubre el certificado) y si acepta TLS 1.0 / 1.1.
- **Qué se busca:** certificados inválidos o vencidos y protocolos obsoletos. Muchos programas
  excluyen TLS del alcance, pero los **SAN son oro para reconocimiento**: te muestran otros
  subdominios del mismo dueño (verificá que estén en scope antes de tocarlos).

### Tecnologías (fingerprint)

- **Qué mira:** cabeceras como `Server` y `X-Powered-By`, nombres de cookies (`PHPSESSID`,
  `JSESSIONID`, `laravel_session`...), el meta `generator` y marcas en el HTML (WordPress,
  Drupal, Next.js, Angular, React, jQuery...). Saca la versión cuando está visible.
- **Qué se busca:** con la versión exacta podés buscar CVEs conocidos de ese software y
  enfocarte en las vulnerabilidades típicas del framework (por ejemplo, plugins en WordPress o
  endpoints de debug en Laravel). La divulgación de versiones sola no paga; el CVE explotable sí.

### Descubrimiento de superficie (`--discover`)

El objetivo es responder "¿dónde pruebo primero?" sin mandar nada raro al sitio. Todo pasa
por las mismas barandas (alcance, solo GET, rate limit) y tiene un presupuesto fijo.

**robots.txt**
- **Qué mira:** las reglas `Allow`/`Disallow` y los sitemaps que declara.
- **Qué se busca:** robots.txt no protege nada, solo le pide a Google que no indexe. Las rutas
  que lista suelen ser las que el dueño no quiere que se vean (`/admin`, `/backup`, `/internal`).
  El escáner marca las que suenan sensibles para que las revises a mano. Por defecto el crawl
  **respeta** robots.txt: esas rutas se listan pero no se piden.

**security.txt** (`/.well-known/security.txt`, RFC 9116)
- **Qué mira:** `Contact`, `Expires` y `Policy`. Avisa si falta o si venció.
- **Qué se busca:** el link a la política de divulgación. **Leela antes de probar**: ahí suelen
  estar las reglas y las exclusiones. Que falte o esté vencido no paga, es solo informativo.

**Sitemaps**
- **Qué mira:** `sitemap.xml` (o los que declara robots.txt), incluidos los índices de sitemaps.
- **Qué se busca:** páginas que no están enlazadas desde el inicio. Esas URLs se suman al crawl.

**Crawl liviano**
- **Qué mira:** sigue enlaces, iframes, meta refresh y formularios desde la URL inicial, hasta
  `--max-pages` páginas y `--max-depth` clics, solo en hosts del alcance. Las URLs que solo
  cambian el valor de un parámetro (`?id=1`, `?id=2`) cuentan como una sola página.
- **Qué evita:** no sigue enlaces que suenan a acciones (`logout`, `delete`, `unsubscribe`,
  `reset`...) y **nunca envía formularios**. Solo los registra con sus campos.
- **Qué se busca:** el mapa de páginas, formularios y parámetros reales del sitio.

**Endpoints en JavaScript**
- **Qué mira:** los JS del sitio (hasta `--max-js`) y los scripts inline. Extrae strings que
  parecen rutas o URLs (`/api/v1/users`, `https://api.ejemplo.com/...`).
- **Qué se busca:** APIs y rutas que no aparecen en ningún enlace, muchas veces con parámetros.
  Los endpoints encontrados **se listan pero no se piden**. Los hosts fuera del alcance se
  anotan aparte y no se tocan.

**Clasificación de parámetros**

Junta todos los parámetros que aparecieron (URLs, formularios y JS) y marca los que conviene
probar primero:

| Marca | Cuándo se pone | Por qué importa |
|---|---|---|
| **Open redirect** | Nombres como `redirect`, `redirect_uri`, `next`, `returnUrl`, `goto`, `dest`, `callback`, o un valor que ya es una URL o ruta. También si el valor aparece en la cabecera `Location` de una redirección. | Si el sitio redirige a donde diga el parámetro, sirve para phishing y, sobre todo, para robar tokens de OAuth (eso sube mucho el impacto). |
| **SSRF** | Nombres como `url`, `uri`, `src`, `webhook`, `feed`, `proxy`, `image`, `file`, `callback`, o un valor que es una URL. | Si el servidor va a buscar esa URL, puede terminar pidiendo recursos internos (metadata de la nube, servicios internos). Para probarlo usá solo un endpoint OOB propio. |
| **Reflejado (XSS)** | El valor que ya traía la URL aparece tal cual en la respuesta. Se indica si cae en el HTML, en un atributo o dentro de un `<script>`. | Es el primer lugar donde buscar XSS reflejado. El contexto te dice qué tipo de prueba hace falta. |

Son **pistas, no hallazgos**: el escáner no manda payloads ni marcadores. Para detectar el
reflejo usa solo los valores que ya traían las URLs del propio sitio. Para probarlos de verdad
usá `--verify` (paso 4b), solo con autorización.

### Severidad y puntaje

- Cada hallazgo tiene severidad (`info`, `low`, `medium`, `high`, `critical`) y una categoría
  **VRT sugerida** de Bugcrowd para que sepas cómo clasificarlo.
- El **puntaje de riesgo** suma pesos por severidad. Es orientativo: lo que define si algo se
  paga es el impacto que puedas demostrar con una prueba de concepto.
- **"Reportable solo" vs "pista / encadenar":** te avisa cuáles se suelen cerrar como N/A para
  que no quemes reportes.

---

## Barandas de seguridad

- **Alcance obligatorio:** sin `--scope` no corre. Todo host que no esté permitido se descarta y
  las exclusiones siempre ganan. Las redirecciones que salen del alcance no se siguen.
- **Solo métodos seguros:** GET, HEAD y OPTIONS. Cualquier otro método se bloquea en el código.
- **Rate limit:** 2 requests por segundo por defecto.
- **Identificable:** User-Agent `ShadowProbe/x.y (...) bugcrowd:<handle>`.
- **Descubrimiento acotado:** presupuesto fijo de páginas, profundidad y JS. Respeta robots.txt,
  no sigue enlaces de acciones (logout, delete...), nunca envía formularios y no pide los
  endpoints que encuentra en el JavaScript.
- **Verificación solo a pedido:** `--verify` no corre si no lo pedís y además te pide confirmar
  la autorización. Payloads sin código ni nada destructivo, solo GET, presupuesto fijo de
  requests y las mismas reglas de alcance.

## Problemas comunes

| Mensaje | Qué hacer |
|---|---|
| `error: unrecognized arguments: --discover` (u otra opción nueva) | Tenés una versión vieja. Seguí el paso 2b: `git checkout main && git pull`. |
| `ModuleNotFoundError: No module named 'httpx'` | No activaste el entorno virtual o faltan dependencias: `source .venv/bin/activate` y `pip install -r requirements.txt`. |
| `[scope] salteado, fuera de alcance` | El host de la URL no coincide con ninguna regla de `scope.txt`. Ojo que `*.ejemplo.com` no incluye `ejemplo.com`. |
| `[error] no se pudo conectar` | El sitio no responde, el DNS no resuelve o hay un firewall. Probá con `curl -I <url>`. |
| `[error] sin terminal interactiva: agregá --yes` | Corriste `--verify` desde un script o con la entrada redirigida. Si tenés autorización, agregá `--yes`. |
| `[verify] SSRF salteado: falta --oob-url` | Para probar SSRF hace falta tu dominio de interactsh o Collaborator en `--oob-url`. |
| `[scope] redirección fuera de alcance no seguida` | El sitio redirige a otro dominio que no está en tu alcance. Es intencional. |
| TLS con error | Puede ser un certificado inválido (eso mismo es un hallazgo) o que el puerto 443 esté cerrado. |

## Próximas fases

- Más chequeos activos de bajo impacto: CORS y archivos expuestos.
- Leer automáticamente las interacciones de interactsh para confirmar SSRF sin cruzar a mano.

## Para desarrollo

```bash
pip install -r requirements-dev.txt
python -m pytest                 # tests
python tools/build_index.py      # regenera index.html si cambiás shadowprobe/viewer.html
```
