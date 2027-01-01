# Principios de Diseño de Interfaz — Aegis Antivirus (`av-ui`)

Este documento define las reglas de diseño de experiencia de usuario (UX) e ingeniería frontend que debe cumplir **cualquier nueva función, modo o pantalla** de `av-ui` desde `v1.0.0` hasta `v2.0.0`.

> **Regla central:** *Hazlo increíblemente poderoso por dentro, e increíblemente tranquilo y sencillo por fuera.*

---

## 1. Las 5 Reglas de Oro de UX en Aegis

### Regla 1: Claridad en menos de 2 segundos
Al abrir Aegis, cualquier usuario debe responder dos preguntas de un solo vistazo:
1. **¿Estoy protegido ahora mismo?** (Escudo verde grande *"Tu equipo está protegido"* o ámbar si está pausado).
2. **¿Tengo que hacer algo?** (Si no hay amenazas pendientes, calma visual; si hay acción recomendada, un único botón claro).

### Regla 2: Cero jerga técnica en la vista principal
Las palabras que usamos en la interfaz determinan si una persona se siente segura o intimidada:

| Evitar en vista principal | Usar en su lugar |
| :--- | :--- |
| `SQLite WAL activo` | *(oculto o "Base local lista")* |
| `ChaCha20-Poly1305 AEAD` | `Aislado de forma segura` |
| `VerdictCache LRU (hits/misses)` | `Uso de memoria: 18 MB` |
| `Score 95 · Entropía 7.91` | `Amenaza` / `Sospechoso` / `Seguro` |
| `ELF W+X / PE Authenticode X.509` | `Opciones avanzadas` o explicación humana simple |

### Regla 3: Automático por defecto, control en 1 clic
- El antivirus debe arrancar **ya protegiendo** carpetas útiles del usuario (`Descargas`, `Escritorio`) y con **cuarentena automática** y **análisis diario programado** activados.
- Los nuevos modos del roadmap (**Modo Equilibrado**, **Modo Juego**, **Modo Estricto**, **Ahorro de Batería**, **Escudo Anti-Ransomware**, **Escudo USB**) deben presentarse como **tarjetas o interruptores de 1 clic**, jamás como formularios extensos de configuración manual.

### Regla 4: Divulgación progresiva (*Progressive Disclosure*)
Toda la interfaz se organiza en **tres capas claras** para atender tanto a usuarios cotidianos como a expertos sin mezclar sus pantallas:

```mermaid
flowchart LR
    L1["Capa 1: Usuario cotidiano (Protección, Cuarentena, Historial)"] --> L2["Capa 2: Ajustes simples (Modos, Horario, Carpetas, Liberar espacio)"]
    L2 --> L3["Capa 3: Opciones avanzadas (Firmas Ed25519, Hashes, Informe .aegis)"]
```

- **Capa 1 (siempre visible):** estado, Análisis rápido, consumo ligero de RAM/espacio, cuarentena simple e historial legible.
- **Capa 2 (pestaña Ajustes):** interruptores claros, modos de protección, programación y optimización de espacio.
- **Capa 3 (acordeón cerrado `<details>`):** herramientas técnicas y forenses para administradores.

### Regla 5: Presupuesto estricto de recursos y seguridad frontend
- **Cero dependencias Node.js / Electron / React / CDNs externos:** HTML, CSS y JavaScript vanilla embebidos directamente en el binario Rust vía `include_str!`.
- **Huella ligera:** los assets completos deben mantenerse compactos (`< 60 KiB` sin comprimir) y el refresco automático solo debe ejecutarse mientras la pestaña está visible (`!document.hidden`).
- **Seguridad obligatoria en cada vista:**
  - `Content-Security-Policy`: `default-src 'self'; script-src 'self'; style-src 'self'` (prohibidos scripts en línea y `onclick="..."`).
  - Construcción del DOM **100% mediante `document.createElement` y `textContent`** (prohibido `innerHTML` con datos dinámicos para eliminar XSS por diseño).
  - Toda acción mutante (`POST`/`PUT`/`PATCH`/`DELETE`) exige cabecera `X-Aegis-Token` (token CSPRNG de 256 bits verificado en tiempo constante).

---

## 2. Checklist antes de fusionar cambios de UI

Antes de aceptar un PR que toque `crates/av-ui/assets/`:
1. ¿Un usuario no técnico entiende cada etiqueta sin buscar términos en Internet?
2. ¿La acción principal requiere 1 o 2 clics como máximo?
3. ¿Se mantiene cero `innerHTML`, cero scripts inline y compatibilidad total con `STRICT_CSP`?
4. ¿Sigue funcionando 100% offline y con `cargo test -p av-ui` en verde?
