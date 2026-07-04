# Referencia — Razonamiento de reconstrucción de URLs

## Los 7 casos

### CASO 1 — Variable simple
```
Código:   API_URL + "/users"
Proceso:  buscar declaración de API_URL en el archivo → en otros archivos
Resultado: URL completa o <API_URL>/users si no se resuelve
```

### CASO 2 — Objeto de configuración anidado
```
Código:   config.endpoints.base + config.endpoints.users
Proceso:  buscar el objeto config → extraer campo por campo
Resultado: URL completa concatenando los valores
```

### CASO 3 — baseURL de axios + path relativo
```
Código:   client.get('/ruta/relativa')
Proceso:  encontrar axios.create({ baseURL: X }) → resolver X
Resultado: baseURL + /ruta/relativa
```

### CASO 4 — Construcción condicional
```
Código:   isProd ? "https://api.corp.com" : "https://staging.corp.com"
Proceso:  resolver la condición (isProd = true en bundle de producción)
Resultado: URL de producción + URL alternativa (registrar ambas)
```

### CASO 5 — Array de segmentos
```
Código:   ["api", version, "admin", resource].join("/")
Proceso:  resolver cada elemento → si hay variable con valores enumerables → generar una URL por valor
Resultado: múltiples URLs si hay variables con valores conocidos
```

### CASO 6 — URL ofuscada
```
Código:   atob("aHR0cHM6Ly9hcGkuaW50ZXJuYWwuY29ycC5jb20=")
Proceso:  decodificar → re-analizar resultado con el regex bank
Resultado: URL decodificada + nota de que estaba ofuscada
```

### CASO 7 — Variable no resolvible
```
Código:   window.__APP_CONFIG__.apiHost + path
Proceso:  buscar en el bundle → buscar en logs/errors → marcar como <runtime>
          path → resolver si es posible → listar valores posibles si son enumerables
Resultado: <APP_CONFIG.apiHost>/path-resuelto con nota de runtime
```

## Regla de resolución de variables

```
Hardcodeada          → resolver siempre, reportar el valor real
ENV var de webpack   → buscar si webpack la inyectó en el bundle (NODE_ENV, REACT_APP_*)
Objeto de config     → buscar el objeto y extraer el campo
State / store        → marcar como <variable>, indicar que es dinámica
URL params           → marcar como <param>, indicar que el usuario la controla
API response         → marcar como <campo>, indicar que viene del servidor
window.*             → buscar si se asigna en el bundle, si no: <runtime>
No encontrada        → documentar que no se pudo resolver y por qué
```

## Variables con valores enumerables — generar múltiples URLs

Si una variable tiene valores posibles listados en el código:
```js
const sections = ["dashboard", "settings", "admin", "reports"];
fetch(`/api/${sections[selectedIndex]}`);
```
→ Generar una URL por cada valor:
```
/api/dashboard
/api/settings
/api/admin     ← marcar como administrativo
/api/reports
```

## Cómo buscar el valor de una variable

1. Buscar `const [variable] =` en el mismo archivo
2. Buscar `var [variable] =` en el mismo archivo
3. Buscar `let [variable] =` en el mismo archivo
4. Buscar `[variable]:` en objetos de configuración
5. Buscar en otros archivos del bundle (config.js, env.js, constants.js, settings.js)
6. Buscar si webpack inyectó el valor (NODE_ENV, REACT_APP_*, VITE_*, VUE_APP_*)
7. Si no se encuentra → marcar con <nombre_variable> y documentar
