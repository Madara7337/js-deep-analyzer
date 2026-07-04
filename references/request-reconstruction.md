# Protocolo — Request Reconstruction

## Objetivo
Por cada URL/endpoint descubierto en Fase 2, encontrar el código que lo invoca
y reconstruir la request completa: método, headers, body, origen de cada campo.

## Orden de búsqueda

1. Buscar la URL literal en el código → encontrar la llamada HTTP
2. Si la URL está en una variable → rastrear la variable hasta la llamada
3. Si la llamada pasa por un wrapper → entrar al wrapper y reconstruir desde ahí
4. Registrar el archivo y línea exacta donde se arma la request

## Por librería — qué buscar

### axios con instancia custom (el caso más común)

```js
// Paso 1: encontrar la creación de la instancia
const apiClient = axios.create({
  baseURL: 'https://api.corp.com',    // → prefijo de todas las requests
  timeout: 10000,
  headers: { 'X-App-Version': '2.4.1' }  // → headers en TODAS las requests
});

// Paso 2: encontrar interceptors — headers añadidos automáticamente
apiClient.interceptors.request.use(config => {
  config.headers.Authorization = `Bearer ${localStorage.getItem('authToken')}`;
  // ALERTA: ¿valida el dominio destino? Si no → token se envía a cualquier URL
  return config;
});

// Paso 3: encontrar cada llamada
apiClient.get('/api/v2/admin/users', { params: { page, limit } })
apiClient.post('/api/v1/payments/charge', { amount, currency, customerId })
apiClient.patch(`/api/v1/users/${userId}`, body)
```

**Lo que se registra:** baseURL + path + método + headers del interceptor + params/body

### fetch nativo

```js
// Detectar patrón fetch con options
fetch('/api/v1/users/me', {
  method: 'PATCH',
  headers: {
    'Content-Type': 'application/json',
    'Authorization': `Bearer ${token}`,
    'X-CSRF-Token': document.querySelector('meta[name="csrf-token"]').content
  },
  body: JSON.stringify({ email, username, role })  // ← campo role en body
})

// Detectar wrappers custom (función que internamente llama fetch)
async function apiRequest(path, options = {}) {
  const token = localStorage.getItem('token');
  return fetch(`${config.apiUrl}${path}`, {
    ...options,
    headers: { Authorization: `Bearer ${token}`, ...options.headers }
  });
}
// → tratar apiRequest como la librería HTTP de la app
```

### XMLHttpRequest

```js
// Rastrear la secuencia completa: open → setRequestHeader → send
const xhr = new XMLHttpRequest();
xhr.open('POST', '/api/v1/auth/login');           // método + URL
xhr.setRequestHeader('Content-Type', 'application/json');  // header
xhr.setRequestHeader('X-Custom', customValue);
xhr.send(JSON.stringify({ email, password }));     // body
```

### jQuery AJAX

```js
$.ajax({
  url: '/api/v1/users',
  method: 'GET',
  headers: { Authorization: `Bearer ${token}` },
  data: { page: currentPage, limit: 20 },
  success: (data) => { ... }
});

$.post('/api/v1/comments', { content: userInput, postId })  // ← userInput sin sanitizar?
```

### SWR / React Query (las keys son las URLs)

```js
// SWR
const { data } = useSWR('/api/v1/users/me', fetcher);
// → registrar /api/v1/users/me como endpoint GET

// React Query
const { data } = useQuery({
  queryKey: ['user', userId],
  queryFn: () => fetch(`/api/v1/users/${userId}`).then(r => r.json())
});
```

### Apollo / GraphQL

```js
// En lugar de URLs, registrar queries y mutations
const GET_USERS = gql`
  query GetUsers($page: Int, $limit: Int) {
    users(page: $page, limit: $limit) { id email role }
  }
`;

const UPDATE_ROLE = gql`
  mutation UpdateUserRole($userId: ID!, $role: String!) {
    updateUserRole(userId: $userId, role: $role) { id role }
  }
`;
// → registrar como request GraphQL con operación, variables, endpoint
```

## Rastreo del origen de campos sensibles

Para cada campo en el body, clasificar su origen:

```
"user input"       → viene de un input del usuario (event.target.value, formData)
"localStorage"     → localStorage.getItem('key')
"sessionStorage"   → sessionStorage.getItem('key')
"cookie"           → document.cookie
"URL param"        → URLSearchParams / location.search
"state/store"      → Redux store / React state / Vuex
"hardcoded"        → valor literal en el código
"computed"         → calculado a partir de otros valores
"response field"   → viene de una response API previa
```

**Campos que siempre merecen nota especial:**
- `role` / `isAdmin` / `permissions` → privilege escalation si el backend lo acepta
- `userId` / `id` en path o body → IDOR potencial
- `redirect` / `url` / `next` → open redirect / SSRF potencial
- `template` / `html` / `content` → SSTI / XSS potencial
- `file` / `path` / `filename` → path traversal potencial
- `query` / `search` → SQLi / NoSQLi si llega a DB
- `email` / campos de identidad → account takeover si no valida ownership

## Formato JSON — campo por campo

```json
{
  "id": "REQ-XXX",
  "description": "descripción humana de qué hace esta request",
  "method": "GET|POST|PATCH|PUT|DELETE",
  "url": "URL completa con variables como <nombreVariable>",
  "headers": {
    "NombreHeader": "valor o <fuente del valor>"
  },
  "params": {
    "nombreParam": "<fuente>" 
  },
  "body": {
    "campo": "<fuente del campo>"
  },
  "data_sources": {
    "campo": "descripción del origen: localStorage key X / input usuario / hardcodeado / etc."
  },
  "source_file": "nombre del archivo JS",
  "source_line": 0,
  "notes": "observaciones de seguridad — qué probar, qué riesgo existe"
}
```

## Requests que siempre merecen nota de seguridad

1. Cualquier request a endpoint `/admin/*` o `/internal/*`
2. Requests donde un campo del body viene de `userData.role` o similar
3. Requests donde el ID en la URL viene del usuario (IDOR)
4. Requests donde `Authorization` header se agrega sin filtrar el dominio destino
5. Requests con campo `redirect` o `next` controlable
6. Requests de upload/file con contentType no validado visiblemente
7. Requests de delete/refund donde el ID es un parámetro de URL controlable
