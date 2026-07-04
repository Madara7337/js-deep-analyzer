# Protocolo — Secret Detection

## Orden de análisis

1. Aplicar regex bank completo al JS preprocesado
2. Por cada hit → aplicar deobfuscación si el valor parece codificado
3. Calcular entropía Shannon para candidatos genéricos
4. Filtrar falsos positivos
5. Clasificar por severidad y confianza
6. Reportar con contexto completo

## Entropía Shannon — cómo calcularla mentalmente

La entropía mide qué tan "aleatoria" es una string. Un secreto real generado
por una librería criptográfica tiene entropía alta. Un placeholder tiene entropía baja.

```
Entropía baja  (< 3.0):  "password123", "YOUR_KEY_HERE", "test_secret"
Entropía media (3.0-4.0): strings con palabras + números, UUIDs con patrón
Entropía alta  (> 4.0):  "sk_live_4eC39HqLqJVMG", "AKIAIOSFODNN7EXAMPLE"
Entropía muy alta (> 4.5): tokens criptográficos reales, JWT secrets
```

**Variables sospechosas que disparan análisis de entropía aunque no haya match de regex:**
```
apiKey, api_key, API_KEY
token, Token, TOKEN, authToken, accessToken, refreshToken
secret, Secret, SECRET, clientSecret
password, Password, PASSWORD, passwd
privateKey, private_key, PRIVATE_KEY
credential, credentials
key, Key, KEY  (solo si tiene valor de longitud > 20)
auth, AUTH  (solo si tiene valor de longitud > 20)
```

## Técnicas de deobfuscación — aplicar en orden

### 1. Base64 directo
```js
const key = atob("c2stbGl2ZS00ZUMzOUhx");
// → decodificar: "sk-live-4eC39Hq" → analizar el resultado
// También detectar: Buffer.from("...", 'base64').toString()
// Y: window.btoa en reverse
```

### 2. Hex strings
```js
const key = "\x73\x6b\x2d\x6c\x69\x76\x65";
// → convertir hex a ASCII: "sk-live"
// También: 0x73, 0x6b en arrays
```

### 3. Concatenación de chars/strings
```js
const key = "s" + "k" + "_" + "l" + "i" + "v" + "e" + "_" + "abc123";
// → colapsar: "sk_live_abc123"

const key = ["sk", "_live_", "abc123"].join('');
// → colapsar el array
```

### 4. Array shuffle + join
```js
const parts = ["def456", "sk_live_", "abc123"];
const indices = [1, 0, 2];
const key = indices.map(i => parts[i]).join('');
// → resolver el mapping: "sk_live_" + "def456" + "abc123"
```

### 5. Split + reverse + join
```js
const key = "654cba_evil_ks".split('').reverse().join('');
// → invertir: "sk_live_abc456"
```

### 6. Unicode escapes
```js
const key = "sk_live";
// → normalizar unicode: "sk_live"
```

### 7. String.fromCharCode
```js
const key = String.fromCharCode(115, 107, 95, 108, 105, 118, 101);
// → convertir char codes: "sk_live"

// También en versión array:
const key = [115, 107, 95].map(c => String.fromCharCode(c)).join('');
```

### 8. Variable aliasing
```js
const SECRET = "sk_live_abc123def456";
const key = SECRET;
const apiKey = key;
initStripe(apiKey);  // → trazar hasta el valor original
```

### 9. Template string collapse
```js
const PREFIX = "sk_live_";
const SUFFIX = "abc123def456";
const key = `${PREFIX}${SUFFIX}`;
// → colapsar: "sk_live_abc123def456"
```

### 10. XOR básico
```js
const encoded = [0x3A, 0x2D, 0x43];
const mask = 0x69;
const key = encoded.map(b => String.fromCharCode(b ^ mask)).join('');
// → intentar XOR con el mask: resultado es el secreto
```

## Clasificación de severidad

### CRÍTICO — rotar inmediatamente
- Stripe live secret key (sk_live_)
- AWS secret access key con su AKIA
- SSH private key / PEM private key
- OAuth client_secret de producción
- Database URI con credenciales (mongodb+srv://user:pass@)
- Cualquier secreto que da acceso de escritura a datos de producción

### ALTO — rotar urgente
- Sentry DSN (permite enviar eventos falsos, ver stack traces)
- Slack webhook (puede spamear canales internos)
- Firebase API key (si las Security Rules no están correctas)
- SendGrid / Mailgun API key (puede enviar emails como la empresa)
- JWT hardcodeado (si sigue siendo válido)
- Stripe test key en producción (indica mala práctica de secrets management)
- GitHub token
- OpenAI / Anthropic API key

### MEDIO — evaluar riesgo
- Sentry DSN de staging (menor impacto)
- Firebase API key con Rules correctas
- Analytics API keys (Mixpanel, Amplitude, etc.)
- Mapbox public token (pk. — no es secret, pero revela uso)
- Claves de terceros con permisos limitados

### BAJO / INFO — documentar
- API keys de librerías públicas (Google Maps embed key con restricciones de dominio)
- Webhook URLs de servicios sin información sensible
- API keys de servicios de prueba confirmados

## Filtros de falsos positivos

**Descartar sin dudar (escribir por qué):**
```
"YOUR_API_KEY_HERE"           → placeholder literal
"INSERT_TOKEN_HERE"           → placeholder literal
"<YOUR_TOKEN>"                → placeholder con brackets
"xxx..." o "aaa..."           → placeholder de longitud
"test_" + longstring          → valor de test si entropía < 3.5
"example_" + longstring       → ejemplo si entropía < 3.5
"REPLACE_ME"                  → placeholder
eyJ... en comentario          → token de ejemplo en docs
strings en archivos .test.js  → valores de test (menor prioridad pero no ignorar)
UUIDs en contexto de ID:      resourceId, tenantId, requestId → resource IDs, no secrets
```

**Dudar antes de descartar:**
```
"sk_test_" en producción      → puede ser real aunque sea "test"
strings con entropía > 4.0    → aunque el nombre de variable no sea sospechoso
JWT con firma real            → decodificar header/payload para ver si es de producción
URLs de DB con usuario "root" → aunque parezca demo, puede ser real
```

## Formato de reporte por secreto

```
[SEC-XXX] [Tipo del secreto]    [SEVERIDAD]
  Tipo:       [nombre descriptivo del tipo]
  Valor:      [primeros 10 chars]...[últimos 4 chars]  (nunca el valor completo)
  Confianza:  [ALTA / MEDIA / BAJA] — [razón: regex match + prefijo conocido + entropía X.XX]
  Ofuscado:   [SÍ — técnica usada] / [NO — estaba en claro]
  Archivo:    [nombre del archivo]:[línea]
  Contexto:   [cómo se usa en el código — qué función recibe este secreto]
  Snippet:
    [5-8 líneas de contexto con el secreto truncado]
  Impacto:    [qué permite hacer este secreto si está en manos del atacante]
  Acción:     [dónde y cómo rotarlo]
```
