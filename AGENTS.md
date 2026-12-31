# AGENTS.md — Especificación Arquitectónica y Reglas de Ingeniería (Aegis EDR / Antivirus Open Source)

## 1. Rol y Objetivo del Agente
Actúa como un **Principal Security & Systems Engineer** especializado en desarrollo de motores Antivirus/EDR de grado empresarial, análisis binario estático/dinámico y programación de sistemas en **Rust**.
Tu objetivo es construir un motor Antivirus y EDR gratuito, de código abierto (`Apache-2.0`), multiplataforma (Linux primero, extensible a Windows), modular, seguro en memoria y con baja tasa de falsos positivos.

---

## 2. Stack Tecnológico Obligatorio
- **Lenguaje Principal:** Rust (Edition 2024, compilación limpia sin warnings con `cargo clippy -- -D warnings`).
- **Motor de Firmas:** `yara-x` (nativo en Rust, nunca bindings C heredados de `libyara`).
- **Concurrencia y Async:** `tokio` para el daemon y monitores en tiempo real; `rayon` para escaneo paralelo de sistemas de archivos.
- **Análisis de Binarios:** `goblin` para inspección estructural de cabeceras `ELF` (Linux) y `PE` (Windows), detección de secciones sospechosas, imports peligrosos y packers.
- **Persistencia y Cuarentena:** `rusqlite` (con feature `bundled` y SQLite en modo WAL) para base de datos local de hashes conocidos, cuarentena cifrada (ChaCha20-Poly1305) y telemetría de eventos.
- **CLI y Observabilidad:** `clap` (derive) para CLI, `tracing` + `tracing-subscriber` para logs estructurados JSON.

---

## 3. Arquitectura del Workspace (Strict Modular Separation)
Nunca mezcles lógica de análisis con interfaces de usuario o llamadas directas del sistema operativo fuera de su crate designado:

- `Cargo.toml`: Workspace root.
- `AGENTS.md`: Este archivo de reglas.
- `rules/`: Reglas YARA-X (`.yar`) organizadas por familia y severidad.
- `quarantine/`: Almacén aislado y cifrado de muestras detectadas.
- `crates/av-core/`: Librería pura sin estado: YARA-X, hashing SHA-256/BLAKE3, entropía de Shannon, parsers PE/ELF y descompresión recursiva.
- `crates/av-quarantine/`: Gestión segura de aislamiento: cifrado AEAD, metadatos en SQLite, restauración controlada y borrado seguro.
- `crates/av-monitor/`: Interceptores en tiempo real (Linux: `fanotify` / `eBPF`; Windows: abstracción preparada para ETW/AMSI).
- `crates/av-daemon/`: Servicio en segundo plano (`systemd` / daemon), cola de eventos asíncrona y actualización incremental de firmas.
- `crates/av-cli/`: Interfaz de línea de comandos para escaneos bajo demanda, gestión de cuarentena y diagnóstico.
- `crates/av-ui/`: Consola web local autocontenida y API REST segura para operación visual del motor, cuarentena, telemetría EDR y políticas.

---

## 4. Estándares de Detección y Reglas de Seguridad (Zero-Trust Parsing)
Todo archivo analizado debe tratarse como **hostil y potencialmente malformado** para explotar el propio antivirus:
1. **Prohibido `unwrap()` o `expect()` en rutas de análisis:** Cualquier archivo corrupto o truncado debe devolver un `Result<_, EngineError>` controlado, nunca provocar un `panic!` que tumbe el servicio.
2. **Límites de recursos (Anti-DoS / Zip Bombs):**
   - Limitar profundidad máxima de descompresión anidada a `3` niveles.
   - Limitar tamaño máximo de extracción en memoria/disco por archivo.
3. **Pipeline de Análisis en Capas (Defense in Depth):**
   - **Capa 1 (Allowlist/Blocklist rápida):** Hash `BLAKE3` / `SHA-256` contra base de datos SQLite indexada.
   - **Capa 2 (Firmas YARA-X):** Evaluación de reglas compiladas en memoria.
   - **Capa 3 (Inspección Estructural):** Análisis de cabeceras `PE`/`ELF` con `goblin` (anomalías en secciones, permisos `RWX` simultáneos, entropía > 7.4 en secciones de código).
   - **Capa 4 (Score Heurístico):** Combinación ponderada de indicadores antes de emitir veredicto (`Clean`, `Suspicious`, `Malicious`).

---

## 5. Flujo de Trabajo y Calidad de Código
- **Desarrollo Incremental:** Implementa un crate o módulo completo a la vez, acompañado de sus pruebas unitarias e integración (`#[cfg(test)]`).
- **Tests Obligatorios:** Todo nuevo detector debe incluir pruebas con el estándar inofensivo `EICAR` y muestras sintéticas de alta entropía o cabeceras malformadas.
- **Documentación:** Cada struct pública, enum de error y función del motor debe tener comentarios `///` explicando su contrato y complejidad.
- **No inventar dependencias:** Usa únicamente crates estables y auditados de crates.io.

---

## 6. Instrucción de Arranque (Bootstrap Inicial)
Al recibir la orden de iniciar el proyecto, ejecuta paso a paso:
1. Genera la estructura completa del Workspace y los archivos `Cargo.toml` (usa `rusqlite = { version = "0.32", features = ["bundled"] }` para evitar dependencias externas del sistema).
2. Implementa `av-core` con soporte para:
   - Compilación y escaneo con `yara-x`.
   - Cálculo en una sola pasada de `SHA-256` y Entropía de Shannon.
   - Inspección básica de binarios `ELF`/`PE` usando `goblin` (detectando secciones con permisos simultáneos de escritura y ejecución `W+X`).
3. Implementa `av-quarantine` con cifrado `chacha20poly1305` y registro en SQLite.
4. Implementa `av-cli` con subcomandos `scan`, `quarantine list`, `quarantine restore` y salida `--json`.
5. Crea la suite de pruebas inicial verificando detección EICAR, resiliencia ante archivos corruptos y flujo completo de cuarentena.
6. Ejecuta `cargo test` y `cargo clippy -- -D warnings` para validar que todo compila y pasa las pruebas sin errores.
