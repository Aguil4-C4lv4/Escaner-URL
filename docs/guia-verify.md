# Guía paso a paso de `--verify` por vulnerabilidad

Esta guía sigue a la sección 4b del [README](../README.md). Para cada vulnerabilidad te dice qué
correr, cómo leer el resultado, cómo confirmarlo a mano y qué poner en el reporte.

> **Antes de empezar:** tené el `scope.txt` armado y autorización del programa o del dueño.
> `--verify` es testing activo: te va a pedir que escribas `SI` antes de mandar nada.

---

## XSS reflejado

### 1. Correr solo la prueba de XSS

```bash
python -m shadowprobe scan https://objetivo.com --scope scope.txt --handle tu_usuario \
  --verify --verify-only xss-reflected --html reporte.html --md reporte.md
```

Cuando te pregunte por la autorización, escribí `SI`.

### 2. Mirar el resultado en la terminal

Vas a ver líneas como `[verify] xss-reflected q: confirmed`. Te importan las que dicen
`confirmed` o `likely`.

### 3. Abrir `reporte.html` en la sección IX. Verificación

En cada XSS confirmado vas a ver:

- El **contexto**, que es dónde cae tu texto: `html`, `attribute"`, `attribute'`, `attribute`
  (sin comillas), `script` o `comment`.
- El **fragmento** de la respuesta, donde se ve tu marcador `shpb...` con los caracteres
  `"'<>` sin escapar.
- La **request** exacta que se mandó.

### 4. Confirmar a mano en el navegador (obligatorio para reportar)

Agarrá la URL de la request y reemplazá el valor del parámetro por el payload mínimo que encaje
con el contexto. Acordate de codificarlo en la URL (el navegador lo hace solo si lo pegás en la
barra de direcciones).

| Contexto | Payload mínimo |
|---|---|
| `html` | `<img src=x onerror=print()>` |
| `attribute"` | `" autofocus onfocus=print() x="` |
| `attribute'` | `' autofocus onfocus=print() x='` |
| `attribute` (sin comillas) | `x autofocus onfocus=print()` |
| `script` (dentro de un string con `'`) | `';print();//` |
| `script` (cualquier caso) | `</script><img src=x onerror=print()>` |
| `comment` | `--><img src=x onerror=print()>` |

Si se abre el diálogo de imprimir, el XSS está confirmado. Usá `print()` y no `alert()`: varios
programas lo prefieren y Chrome bloquea `alert()` en iframes de otro origen.

Si no se ejecuta:

- Revisá la CSP del expediente (sección III). Una CSP sin `'unsafe-inline'` puede frenar el
  payload aunque el reflejo exista. Eso no es XSS reportable todavía.
- Mirá el código fuente de la respuesta (Ctrl+U) para ver cómo quedó tu payload exactamente.

### 5. Revisar el impacto antes de reportar

En el mismo expediente:

- **Cookies (sección IV):** si la cookie de sesión no tiene `HttpOnly`, un XSS puede robarla.
  Eso sube el impacto a toma de cuenta.
- **CSP (sección III):** si tiene `'unsafe-inline'` o no hay CSP, nada frena el script.

### 6. Armar el reporte

- Del `reporte.md` copiá la sección "Evidencia": el por qué, la request y la respuesta.
- Sumá la URL final con tu payload y una captura del diálogo de imprimir.
- VRT: *Cross-Site Scripting (XSS) > Reflected > Non-Self*.

---

## SSRF

### 1. Abrir tu receptor OOB

Instalalo una sola vez (necesitás Go):

```bash
go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest
```

Correlo y **dejá esa terminal abierta**:

```bash
interactsh-client
```

Copiá el dominio que te muestra, algo como `c0ffee1234.oast.fun`. Con Burp Suite Pro podés usar
Collaborator en su lugar ("Copy to clipboard").

### 2. En otra terminal, correr la prueba de SSRF

```bash
python -m shadowprobe scan https://objetivo.com --scope scope.txt --handle tu_usuario \
  --verify --verify-only ssrf --oob-url c0ffee1234.oast.fun --html reporte.html --md reporte.md
```

Cuando pregunte, escribí `SI`.

### 3. Anotar los tokens

En la terminal vas a ver `[verify] ssrf url: pending-oob`. En el expediente, la tabla
**"Tokens OOB para cruzar"** te dice qué token (`shpb...`) se mandó en cada parámetro. Cada
callback tiene la forma `https://shpb<token>.c0ffee1234.oast.fun/shpb<token>`.

### 4. Esperar y mirar `interactsh-client`

Dale unos minutos: algunos servidores piden la URL más tarde (colas, previews, workers).
Buscá líneas que contengan tus tokens `shpb...`:

| Lo que ves | Qué significa |
|---|---|
| Interacción **HTTP** con tu token | El servidor fue a buscar la URL. **SSRF confirmado.** |
| Solo **DNS** | Resolvió el dominio pero no confirmaste que lo pidió. SSRF ciego, de menor impacto; muchos programas lo pagan poco o nada. |
| Nada | Ese parámetro no lo usa el servidor, o filtra la URL. |

### 5. Verificar de dónde vino

`interactsh-client` muestra la IP de origen. Tiene que ser del objetivo o de su proveedor de
nube, no tu propia IP. Si es la tuya, lo pidió tu navegador u otra herramienta, no el servidor.

### 6. Hasta acá llegás

No pruebes metadata de la nube (`169.254.169.254`) ni servicios internos sin permiso explícito
del programa. Para reportar alcanza con la interacción HTTP desde una IP del objetivo.

### 7. Armar el reporte

- Usá la request del `reporte.md`.
- Sumá una captura de `interactsh-client` donde se vean el token, la IP de origen y la hora.
- VRT: *Server-Side Request Forgery (SSRF)*. External si solo llega a tu OOB; Internal solo si,
  con permiso, demostrás acceso a algo interno.

---

## Open redirect

### 1. Correr la prueba

```bash
python -m shadowprobe scan https://objetivo.com --scope scope.txt --handle tu_usuario \
  --verify --verify-only open-redirect --html reporte.html --md reporte.md
```

### 2. Leer el resultado

`confirmed` significa que el servidor respondió con una redirección y `Location` apuntando a
`example.com`. `likely` significa que no hubo `Location` pero la página tiene un meta refresh
con tu destino.

### 3. Confirmar a mano

Abrí la URL de la request en el navegador: tenés que terminar en `example.com`.

### 4. Subir el impacto

Solo, muchos programas lo pagan poco. Vale mucho más si lo encadenás: por ejemplo, si el mismo
sitio usa OAuth y el `redirect_uri` acepta rutas de ese dominio, el open redirect puede servir
para robar el token.

### 5. Reporte

Request y respuesta del `reporte.md` más la captura del navegador en `example.com`.
VRT: *Unvalidated Redirects and Forwards > Open Redirect > GET-Based*.

---

## Atajo: todo junto

```bash
python -m shadowprobe scan https://objetivo.com --scope scope.txt --handle tu_usuario \
  --verify --oob-url c0ffee1234.oast.fun --html reporte.html --md reporte.md
```
