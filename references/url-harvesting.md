# Protocolo — URL & Endpoint Harvesting

## Orden de análisis

1. Chunks de mayor prioridad primero (AdminPanel, Payment, Auth)
2. Luego chunks genéricos
3. Vendor/polyfills al final (terceros — menor valor, más ruido)

## Patrones de extracción

### Strings absolutas
```regex
https?://[a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,}(/[^\s"'`\)]*)?
//[a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,}(/[^\s"'`\)]*)?
wss?://[a-zA-Z0-9\-\.]+(/[^\s"'`\)]*)?
```

### Rutas relativas (endpoints)
```regex
["'`](/api/[^\s"'`\)]+)["'`]
["'`](/v[0-9]+/[^\s"'`\)]+)["'`]
["'`](/graphql[^\s"'`\)]*?)["'`]
["'`](/auth/[^\s"'`\)]+)["'`]
["'`](/admin/[^\s"'`\)]+)["'`]
["'`](/internal/[^\s"'`\)]+)["'`]
["'`](/webhook[^\s"'`\)]*?)["'`]
```

### Template literals — resolver variables
Cuando aparece `${BASE_URL}` o similar:
1. Buscar la declaración de esa variable en el mismo archivo
2. Buscar en archivos de config (config.js, env.js, constants.js)
3. Si no se puede resolver → reportar como `<BASE_URL>/path/conocido`

### Objetos de rutas — extraer todos los valores
```js
// Detectar patrones como:
const routes = { login: '/auth/login', dashboard: '/dashboard' }
const API = { users: '/api/v1/users', admin: '/api/v2/admin' }
const ENDPOINTS = { ... }
const PATHS = { ... }
const URLs = { ... }
```

### Base64 en URLs
```js
// Detectar: atob("...") donde el resultado es una URL
// Decodificar y agregar al inventario con nota de ofuscación
const url = atob("aHR0cHM6Ly9hcGkuY29ycC5jb20=");
// → https://api.corp.com
```

### Call sites de la librería HTTP — el patrón que atrapa lo que los demás pierden

Los patrones de arriba dependen de que el path sea un string reconocible (`/api/…`). Pero muchos
endpoints reales se llaman por un wrapper o con argumentos que no parecen URLs:

```js
apiCall('orders', orderId)            // no contiene "/api/" ni "/v1/"
buildEndpoint('checkout', 'confirm')  // constructor custom
client.request({ url: dynamicPath })  // path en variable
this.$http.get(RESOURCES.invoices)    // path en constante
```

Por eso SIEMPRE inventaría cada llamada de la librería HTTP detectada, matchee o no un patrón de texto:

```regex
fetch\(
axios\.(get|post|put|delete|patch|request)\(
[instancia_custom]\.(get|post|put|delete|patch|request)\(   ← nombre real detectado en recon
\.ajax\(|\$\.(get|post|getJSON)\(
\.open\(   (cerca de XMLHttpRequest)
[wrapper_custom]\(   ← ej: apiCall, buildEndpoint, request, http — el que detectaste
```

Cada call site es un endpoint aunque su argumento sea una variable o una función.
Si el path es una variable → rastréala (los 7 casos de url-reconstruction.md).
Si es un helper (`buildEndpoint(a, b)`) → encuentra la definición del helper y resuelve cómo arma la URL.

## Clasificación de hallazgos

### Nivel [!] CRÍTICO/ALTO — siempre anotar riesgo
- `/admin/*` `/internal/*` `/debug/*` `/health/*` `/metrics/*` `/backstage/*`
- Hosts internos: `.internal` `.local` `.corp` `.intranet` `192.168.` `10.` `172.16.`
- Staging/dev: `staging-` `dev-` `test-` `-staging` `-dev` `-test`
- GraphQL: siempre anotar que puede tener introspección activa

### Nivel [~] NORMAL — anotar si hay algo interesante
- `/api/v*/users/{id}` → posible IDOR si no valida ownership
- `/api/v*/payments/*` → superficie de pagos, buscar IDOR en refund/charge
- `/api/v*/files/*` `/api/v*/upload/*` → upload endpoints

### Nivel [info] — registrar pero menor prioridad
- CDNs conocidos: cloudfront, cloudflare, akamai, fastly
- Analytics: google-analytics, mixpanel, segment, amplitude
- Terceros conocidos sin riesgo directo: fonts.googleapis.com, etc.

## Deduplicación
- Normalizar URLs antes de deduplicar: quitar trailing slash, lowercase del host
- Si la misma ruta aparece con y sin variable → mantener la versión con variable
- Si aparece en múltiples archivos → reportar una vez, anotar "visto en N archivos"

## Qué NO reportar
- URLs de CDN de assets estáticos: `.png`, `.jpg`, `.svg`, `.css`, `.woff`
- URLs de documentación: `docs.`, `help.`, `support.`
- Placeholders obvios: `example.com`, `localhost`, `127.0.0.1` (sí reportar si es staging)
