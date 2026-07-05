# Referencia — Business Logic & Vulnerabilidades Avanzadas

## IDOR — Insecure Direct Object Reference

### Patrones a detectar en JS

```
IDs en path de URL:
  /api/v1/users/{userId}/profile
  /api/v1/orders/{orderId}/download
  /api/v1/invoices/{invoiceId}/pdf
  /api/v1/payments/{paymentId}/refund

IDs en body:
  { "userId": store.user.id }
  { "accountId": selectedAccount }
  { "targetId": params.id }

IDs en query params:
  ?user_id=123
  ?account=456
  ?document_id=789
```

### Señales de IDOR potencial en el código

```js
// Señal 1: ID viene de URL params directamente
const { id } = useParams();
fetch(`/api/resources/${id}`);   // ← ¿valida ownership en backend?

// Señal 2: ID de otro usuario en el state
const targetUserId = selectedUser.id;   // ← ¿puede ser cualquier usuario?
fetch(`/api/users/${targetUserId}/data`);

// Señal 3: ID en el body sin validación visible
const payload = {
  documentId: router.query.doc,   // ← viene de la URL
  action: "download"
};
```

### Cómo reportar IDOR desde el JS

```
[IDOR-001] Posible IDOR en descarga de documentos
  Endpoint:     GET /api/v1/documents/{documentId}/download
  ID origin:    router.query.doc — controlado por el usuario desde la URL
  Verificación: cambiar el documentId por el ID de un documento de otro usuario
  Archivo:      DocumentViewer.js:234
  Snippet:      [código que construye la request]
  Hipótesis:    si el backend no verifica que el documento pertenece al usuario
                autenticado → cualquier usuario puede descargar documentos ajenos
```

---

## Mass Assignment / Parameter Pollution

### Detectar campos inesperados en el body

```js
// ALERTA: campos sensibles en el body que el frontend no debería enviar
const payload = {
  email: formData.email,
  username: formData.username,
  role: user.role,               // ← campo de rol en body
  isAdmin: user.isAdmin,         // ← flag de admin en body
  permissions: user.permissions, // ← permisos en body
  plan: user.plan,               // ← plan de suscripción en body
  credits: user.credits,         // ← créditos en body
  verified: user.verified        // ← estado de verificación en body
};

// ALERTA: spread de objeto completo sin filtrar
const payload = { ...userData, updatedAt: Date.now() };
// userData puede contener role, isAdmin, etc.
```

### Señales de mass assignment

```
Buscar en requests:
  Campo "role" en PATCH/PUT de perfil
  Campo "isAdmin" en cualquier request
  Campo "permissions" o "scopes" en body
  Spread operator (...obj) en body de request
  Object.assign({}, formData, extraFields) en body

Si el backend acepta estos campos sin validación:
  → Privilege escalation
  → Account takeover si incluye email/password
  → Feature unlock si incluye plan/credits
```

---

## Privilege Escalation — Patrones en el código

```js
// Señal 1: cambio de rol visible en frontend
axios.post('/api/v1/admin/users/role', {
  userId: targetId,
  role: selectedRole   // ← ¿cualquier usuario puede cambiar roles?
});

// Señal 2: lógica de permisos solo en frontend
if (user.role === 'admin') {
  showAdminPanel();   // ← si el backend no valida, solo ocultar botón no protege
}

// Señal 3: endpoints admin sin validación de rol visible en la request
apiClient.get('/api/v2/admin/metrics');
// ← no hay X-Role header ni campo de rol — ¿valida el backend?
```

---

## Race Conditions — Señales en el JS

```js
// Señal 1: operaciones de cantidad/créditos sin locks
async function applyDiscount(code) {
  const discount = await validateCode(code);    // paso 1
  await applyToCart(discount);                  // paso 2 — ventana de race condition
}
// → Enviar múltiples requests simultáneas puede aplicar el descuento N veces

// Señal 2: check-then-act sin atomicidad
async function processRefund(orderId) {
  const order = await getOrder(orderId);
  if (order.status === 'completed') {           // check
    await issueRefund(order.amount);            // act — race condition aquí
  }
}

// Señal 3: operaciones de wallet/balance
async function withdraw(amount) {
  const balance = await getBalance();           // check
  if (balance >= amount) {
    await deduct(amount);                       // act
    await transfer(amount);
  }
}
```

### Reportar race condition desde el JS

```
[RACE-001] Race condition en aplicación de cupones
  Función:   applyDiscount() — discount.js:89
  Ventana:   entre validateCode() y applyToCart()
  Payload:   enviar N requests simultáneas con el mismo código
  Tool:      Burp Suite → Intruder → mode: Pitchfork simultáneo
             o: curl con & para paralelismo
  Hipótesis: si el backend no usa transacciones atómicas o locks
             → el cupón se aplica múltiples veces
```

---

## Open Redirect — Patrones completos

```js
// Patrón 1: redirect post-login
const redirect = new URLSearchParams(location.search).get('next');
navigate(redirect || '/dashboard');
// → probar: /login?next=https://evil.com
// → probar: /login?next=//evil.com
// → probar: /login?next=javascript:alert(1)

// Patrón 2: redirect en logout
const returnUrl = sessionStorage.getItem('returnUrl');
window.location.href = returnUrl;
// → si returnUrl se guardó desde un param de URL → open redirect

// Patrón 3: redirect con validación bypasseable
if (redirect.startsWith('/')) {
  window.location.href = redirect;
}
// → probar: //evil.com (empieza con /)
// → probar: /\evil.com
// → probar: /%09/evil.com

// Patrón 4: window.open con URL controlable
window.open(userProvidedUrl, '_blank');
```

---

## CSRF — Detección de protección y ausencia

```js
// Señal de CSRF bien implementado:
headers: {
  'X-CSRF-Token': document.querySelector('meta[name="csrf-token"]').content
  // o: cookies['csrftoken']
  // o: localStorage.getItem('csrf')
}

// Señal de CSRF ausente en request mutante (POST/PUT/DELETE):
fetch('/api/v1/users/me', {
  method: 'DELETE',
  headers: { 'Authorization': `Bearer ${token}` }
  // ← sin X-CSRF-Token → si el backend no valida CSRF → vulnerable
});

// Señal de SameSite cookie check:
// Si el auth se hace por cookie y NO hay CSRF token → preguntar si cookie es SameSite=None
// Si SameSite=None → CSRF posible desde cross-origin

// Buscar en el código:
'X-CSRF-Token'          → protección presente
'X-Requested-With'      → protección básica (bypasseable en algunos casos)
'csrf'                  → cualquier mención de CSRF
document.cookie         → si se lee para CSRF token
```

---

## CORS — Misconfiguraciones detectables desde el JS

```js
// Señal 1: credenciales con CORS
fetch('https://api.corp.com/data', {
  credentials: 'include'   // ← cookies van en la request
});
// → Si el servidor responde con Access-Control-Allow-Origin: * + Allow-Credentials: true
//   → CORS crítico

// Señal 2: origen hardcodeado que acepta subdominios
// No es visible en el JS cliente, pero si veo:
axios.defaults.withCredentials = true;
// → la app envía cookies en CORS → testear si el backend refleja el origin

// Señal 3: orígenes de confianza en el código
const TRUSTED_ORIGINS = ['https://partner.corp.com', 'https://dev.corp.com'];
// → si hay subdominios de corp.com en la lista → buscar XSS en esos subdominios
//   XSS en subdominio + CORS con credenciales = account takeover

// Señal 4: CORS whitelist dinámica
if (allowedOrigins.includes(origin)) {
  // → ¿la lista es bypasseable? ¿acepta null? ¿acepta *.corp.com?
}
```

---

## JWT Analysis — Ataques desde el cliente

```js
// Señal 1: JWT decodificado en el cliente
import jwtDecode from 'jwt-decode';
const payload = jwtDecode(token);
// → decodificar el JWT: header + payload
// → verificar alg: si es "none" o "HS256" con secret débil → vulnerabilidad
// → verificar campos: role, isAdmin, exp, iss, aud

// Señal 2: JWT con algoritmo en el header
// Si el header del JWT dice { "alg": "HS256" } → probar:
//   1. alg: "none" + firma vacía
//   2. alg: "RS256" → cambiar a HS256 y firmar con la clave pública

// Señal 3: JWT stored en localStorage
localStorage.setItem('token', jwt);
// → cualquier XSS puede robarlo

// Señal 4: JWT con claims controlables
const token = jwt.sign({ role: userRole, userId: userId }, secret);
// → si userId viene del usuario → puede forjar tokens de otros usuarios

// Cómo reportar JWT desde el JS:
// 1. Decodificar el JWT encontrado (si está hardcodeado)
// 2. Analizar el header (algoritmo)
// 3. Analizar el payload (campos que podrían manipularse)
// 4. Verificar si la expiración (exp) es razonable
```

---

## GraphQL — Análisis específico

```js
// Señal 1: introspection habilitada
const INTROSPECTION = gql`{ __schema { types { name } } }`;
// → probar: POST /graphql con { "query": "{ __schema { types { name } } }" }

// Señal 2: queries con ID directo → IDOR
const GET_USER = gql`
  query GetUser($id: ID!) {
    user(id: $id) { email role permissions }
  }
`;
// → cambiar $id por el ID de otro usuario

// Señal 3: mutations con campos sensibles
const UPDATE_ROLE = gql`
  mutation UpdateRole($userId: ID!, $role: String!) {
    updateUserRole(userId: $userId, role: $role) { id role }
  }
`;
// → ¿cualquier usuario puede llamar esta mutation?

// Señal 4: queries que exponen datos de otros usuarios
const GET_ALL_USERS = gql`
  query { users { id email phone role } }
`;
// → ¿esta query está protegida por rol?

// Batching attack:
// Si el endpoint acepta arrays de queries → brute force en un solo request
[
  { "query": "mutation { login(email: 'user@corp.com', password: 'pass1') { token } }" },
  { "query": "mutation { login(email: 'user@corp.com', password: 'pass2') { token } }" }
]
```

---

## WebSocket — Análisis de seguridad

```js
// Señal 1: WebSocket sin autenticación en el handshake
const ws = new WebSocket('wss://realtime.corp.com/ws');
ws.onopen = () => ws.send(JSON.stringify({ type: 'subscribe', channel: 'all' }));
// → ¿hay token en el handshake? Si no → conexión anónima posible

// Señal 2: WebSocket con ID de recurso controlable
const ws = new WebSocket(`wss://api.corp.com/ws/room/${roomId}`);
// → IDOR en WebSocket: cambiar roomId

// Señal 3: WebSocket que recibe datos sin sanitizar → XSS
ws.onmessage = (event) => {
  const data = JSON.parse(event.data);
  document.getElementById('chat').innerHTML += data.message;  // ← XSS
};

// Señal 4: autenticación solo en el primer mensaje
ws.onopen = () => {
  ws.send(JSON.stringify({ token: localStorage.getItem('token') }));
  // → si el servidor no re-valida en cada mensaje → session fixation posible
};
```

---

## Subdomain Enumeration desde JS

```js
// Buscar hosts internos y subdominios en el bundle:
"https://api.corp.com"
"https://auth.corp.com"
"https://admin.corp.com"
"https://staging-api.corp.com"
"https://dev.corp.com"
"https://internal.corp.com"

// También buscar en strings de error:
"Failed to connect to payments.internal.corp.com"
"Cannot reach cdn-private.corp.com"

// Y en la configuración de servicios:
S3_BUCKET: "corp-private-uploads"
CDN_URL: "https://assets-internal.corp.com"
ANALYTICS_ENDPOINT: "https://telemetry.corp.com"
```

### Reportar subdominios encontrados

```
[ENUM-001] Subdominios internos expuestos en bundle público
  Encontrados:
    - admin.corp.com      → panel administrativo
    - staging-api.corp.com → staging con posiblemente menos restricciones
    - internal.corp.com   → infra interna
    - payments.internal.corp.com → mencionado en error string
  Riesgo:
    - Subdominios de staging pueden tener credenciales de prueba
    - Subdominios internos pueden no tener auth pública
    - Subdomain takeover si alguno apunta a recurso no reclamado
  Siguiente paso: dig/nslookup en cada subdominio
```

---

## Dependency Confusion / Supply Chain

```js
// Buscar en package.json:
// Paquetes con nombres genéricos que podrían tener versiones públicas maliciosas:
"@corp/internal-utils": "1.0.0"      // ← paquete interno
"corp-auth-helper": "2.1.0"          // ← paquete interno
"@company/shared-components": "^3"   // ← paquete interno

// Si estos paquetes están en un registry privado Y también existen en npm público
// con versión mayor → dependency confusion attack potencial

// Buscar referencias a registries privados:
".npmrc" con registry=https://registry.corp.com
"publishConfig": { "registry": "https://registry.corp.com" }
```
