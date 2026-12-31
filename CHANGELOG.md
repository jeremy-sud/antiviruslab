# Changelog

Todos los cambios notables de **Aegis EDR / AntivirusLab** se documentan en este archivo.

El formato está basado en [Keep a Changelog 1.1.0](https://keepachangelog.com/es-ES/1.1.0/),
y este proyecto sigue estrictamente [Semantic Versioning 2.0.0](https://semver.org/lang/es/).
Consulta [docs/VERSIONING.md](docs/VERSIONING.md) para conocer las reglas de versionado y publicación.

## [Unreleased]

### Planned
- Backend nativo Linux `fanotify` en `av-monitor` para intercepción *on-access*.
- Subcomandos CLI para gestionar listas `allowlist`/`blocklist` de Capa 1.
- Actualización incremental de reglas YARA-X verificada con firmas `Ed25519`.

## [0.1.0] - 2026-12-30

### Added
- **Workspace modular Rust Edition 2024** con separación estricta en 5 crates: `av-core`, `av-quarantine`, `av-monitor`, `av-daemon` y `av-cli`.
- **`av-core` (motor puro sin estado):**
  - Analizador de una sola pasada (`SinglePassAnalyzer`) para `SHA-256`, `BLAKE3` y entropía de Shannon (`O(n)` tiempo, `O(1)` memoria).
  - Motor de firmas nativo `yara-x` (`YaraEngine`) con carga desde cadenas o directorios `.yar`/`.yara` y timeout anti-DoS.
  - Inspección estructural Zero-Trust de ejecutables `ELF` y `PE` con `goblin` (`inspect_binary`): detección de secciones y segmentos `W+X`, stack ejecutable (`PT_GNU_STACK`), secciones de código con entropía `> 7.4`, secciones de packers conocidos, imports sospechosos y manejo seguro de cabeceras truncadas/malformadas.
  - Descompresión recursiva acotada (`ZIP`, `TAR`, `TAR.GZ`) con límite estricto de profundidad `3` y controles anti-zip-bomb por entrada, tamaño total y conteo máximo.
  - Pipeline Defense in Depth de 4 capas (`ScanEngine`) con reputación Capa 1 (`HashReputationLookup`), scoring heurístico ponderado (`Clean`, `Suspicious`, `Malicious`) y escaneo paralelo de directorios con `rayon`.
- **`av-quarantine` (bóveda cifrada + persistencia SQLite WAL):**
  - Cifrado AEAD `ChaCha20-Poly1305` con nonce CSPRNG de 96 bits por muestra, AAD vinculado a UUID + `SHA-256` y gestión de clave maestra de 256 bits protegida con `zeroize` y permisos `0o600`.
  - Catálogo SQLite en modo `WAL` (`rusqlite` `0.32` `bundled`) con tablas `quarantine_entries`, `hash_reputation` y `scan_telemetry`.
  - Operaciones completas de aislamiento atómico (`quarantine_file`), listado (`list`), restauración con verificación AEAD + `SHA-256` (`restore`) y borrado seguro con sobreescritura en ceros (`secure_delete`).
- **`av-monitor` y `av-daemon`:**
  - Trait `FileMonitor` y monitor asíncrono portable `PollingFileMonitor` con exclusión de prefijos y apagado limpio.
  - Servicio en segundo plano `DaemonService` con cola acotada `tokio::sync::mpsc`, recarga incremental de reglas YARA-X, registro de telemetría y auto-cuarentena opcional.
- **`av-cli`:**
  - Subcomandos `scan`, `quarantine list`, `quarantine restore`, `quarantine delete` y `diagnose` con salida `--json` limpia en `stdout` y logs JSON estructurados con `tracing` en `stderr`.
- **Reglas iniciales:** detección estándar `EICAR` ([rules/test/eicar.yar](rules/test/eicar.yar)) e indicadores genéricos de reverse shell e inyección ([rules/suspicious/generic_indicators.yar](rules/suspicious/generic_indicators.yar)).
- **Calidad y pruebas:** 29 pruebas automatizadas (unitarias + integración CLI end-to-end) y flujo de CI en GitHub Actions.
- **Documentación y gobernanza abierta:** `README.md`, `ROADMAP.md`, `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md`, `NOTICE`, `docs/ARCHITECTURE.md` y `docs/VERSIONING.md`.

### Changed
- Adopción de licencia de código abierto **Apache License 2.0** (`Apache-2.0`) en todo el workspace y su documentación.

### Security
- Endurecimiento en tiempo de compilación en todo el workspace: `unsafe_code = "forbid"`, `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"` y `clippy::panic = "deny"`.
- Protección contra DoS por asignación de `virtual_size` manipulado en cabeceras `PE` mediante slicing con aritmética segura (`checked_add`).

[Unreleased]: https://github.com/jeremy-sud/antiviruslab/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/jeremy-sud/antiviruslab/releases/tag/v0.1.0
