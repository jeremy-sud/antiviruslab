# Roadmap — Aegis EDR / AntivirusLab

Este documento define la evolución planificada de **Aegis EDR (AntivirusLab)** siguiendo [Semantic Versioning 2.0.0](docs/VERSIONING.md). Todas las versiones son de acceso libre bajo licencia **Apache 2.0**.

> **Nota:** Las fechas y el alcance de hitos futuros pueden ajustarse según prioridades de seguridad, hallazgos de pruebas y contribuciones de la comunidad.

---

## Resumen de hitos

| Versión | Nombre del hito | Estado | Enfoque principal |
| :--- | :--- | :---: | :--- |
| **`v0.1.0`** | **Bootstrap del motor y bóveda AEAD** | ✅ Completado | Workspace modular, `av-core` 4 capas, `av-quarantine` AEAD + SQLite WAL, `av-monitor`/`av-daemon` base y `av-cli --json`. |
| **`v0.2.0`** | **Protección en tiempo real Linux y firmas incrementales** | ✅ Completado | Backend nativo `fanotify` (on-access), caché LRU de veredictos, CLI de hashes Capa 1, feeds `Ed25519` atómicos y `systemd` + `SIGHUP`. |
| **`v0.3.0`** | **Análisis binario avanzado y heurística calibrada** | 🚧 Siguiente | Soporte `Mach-O`, validación de firmas digitales (Authenticode/ELF), detección avanzada de packers/ofuscación y tuning de falsos positivos. |
| **`v0.4.0`** | **Telemetría EDR con eBPF y correlación conductual** | 📋 Planificado | Sondas eBPF (`execve`, sockets, `memfd_create`, `ptrace`), motor de correlación de procesos y exportación OpenTelemetry / SIEM (ECS/CEF). |
| **`v0.5.0`** | **Soporte multiplataforma Windows y empaquetado** | 📋 Planificado | Integración `ETW`/`AMSI`, servicio Windows nativo, instaladores `.deb`/`.rpm`/`.msi` y binarios reproducibles. |
| **`v1.0.0`** | **Release estable de producción (LTS)** | 🎯 Objetivo | Auditoría externa de seguridad/fuzzing continuo, estabilidad de API/CLI/esquema SQLite y soporte de largo plazo. |

---

## Detalle por versión

### `v0.1.0` — Bootstrap del motor y bóveda AEAD ✅

**Estado:** Lanzado (`2026-12-30`).

- [x] Estructura modular del workspace Rust Edition 2024 (`av-core`, `av-quarantine`, `av-monitor`, `av-daemon`, `av-cli`) con `#![forbid(unsafe_code)]` y cero `unwrap`/`expect`/`panic!`.
- [x] **Capa 1:** Cálculo en una pasada de `SHA-256`, `BLAKE3` y entropía de Shannon + `HashReputationLookup` respaldado por SQLite WAL.
- [x] **Capa 2:** Compilación y escaneo nativo con `yara-x` y timeouts por muestra.
- [x] **Capa 3:** Inspección estructural Zero-Trust de `ELF`/`PE` con `goblin` (`W+X`, `PT_GNU_STACK`, entropía `> 7.4` en secciones de código, packers, imports peligrosos y resiliencia ante cabeceras corruptas) + descompresión recursiva acotada (`ZIP`, `TAR`, `TAR.GZ`, profundidad máxima `3`, anti-zip-bomb).
- [x] **Capa 4:** Scoring heurístico ponderado (`Clean`, `Suspicious`, `Malicious`) y escaneo paralelo de directorios con `rayon`.
- [x] Cuarentena cifrada con `ChaCha20-Poly1305` (nonce CSPRNG de 96 bits, AAD vinculado a UUID + `SHA-256`, clave maestra con `zeroize` y `0o600`), restauración verificada y borrado seguro en ceros.
- [x] CLI `av-cli` (`scan`, `quarantine list/restore/delete`, `diagnose`) con salida `--json` y logs JSON por `stderr`.
- [x] Base asíncrona de `av-monitor` y `av-daemon` con `tokio` y recarga de reglas YARA-X.
- [x] Suite de 29 pruebas unitarias y de integración (EICAR, archivos corruptos, binarios `W+X`, zip bombs, ciclo de cuarentena y reputación Capa 1) + CI en GitHub Actions.

---

### `v0.2.0` — Protección en tiempo real Linux (`fanotify`) y feed de firmas ✅

**Estado:** Lanzado (`2026-12-30`).

- [x] **Monitor Linux `fanotify` en `av-monitor`:** soporte seguro (`unsafe_code = "forbid"` vía `nix`) para `FAN_OPEN_PERM` y `FAN_CLOSE_WRITE` en modos `observe` y `enforce` (preventivo), protección anti-deadlock por PID propio y fallback automático a `PollingFileMonitor` sin privilegios.
- [x] **Caché de veredictos en memoria (LRU + mtime/inode):** `VerdictCache` thread-safe en `av-core` con invalidación generacional automática al recargar reglas.
- [x] **Gestión de listas Capa 1 desde CLI:** nuevos subcomandos `av-cli hash allow`, `av-cli hash block`, `av-cli hash remove`, `av-cli hash list` y `av-cli hash import` (carga masiva transaccional desde CSV y JSON).
- [x] **Actualización incremental y verificación criptográfica de firmas:** `av-cli rules keygen/sign/verify/update` con firma `Ed25519` estricta (`verify_strict`), validación de `SHA-256`, precompilación en staging con `yara-x` y reemplazo atómico con rollback automático.
- [x] **Despliegue Linux (`systemd`):** configuración declarativa [deploy/aegis.toml](deploy/aegis.toml), unidad endurecida [deploy/aegis-edr.service](deploy/aegis-edr.service) (`ProtectSystem=strict`, `NoNewPrivileges=yes`, `CapabilityBoundingSet=CAP_SYS_ADMIN CAP_DAC_READ_SEARCH`) y recarga en caliente con `SIGHUP`.

---

### `v0.3.0` — Análisis binario avanzado y calibración de falsos positivos 🚧

**Objetivo:** Aumentar la precisión de detección estática manteniendo una tasa mínima de falsos positivos en software legítimo.

- [ ] **Soporte `Mach-O` (macOS):** inspección de segmentos `__TEXT`/`__DATA`, permisos `W+X` y entropía por sección con `goblin`.
- [ ] **Verificación de firmas digitales:** inspección de firmas Authenticode en `PE` y listas de confianza por certificado para reducir falsos positivos en software firmado.
- [ ] **Heurística avanzada de binarios y scripts:** detección de *timestomping*, anomalías de Overlay/Rich Header en PE, scripts PowerShell/Bash ofuscados (Base64/entropía de tokens) y extracción de strings sospechosas.
- [ ] **Extracción de archivos extendida:** soporte seguro acotado para `7z` y `XZ`/`BZIP2` manteniendo los límites estrictos de profundidad `3` y cuota de memoria.
- [ ] **Fuzzing continuo (`cargo-fuzz`):** objetivos fuzz para `inspect_binary`, `extract_recursive` y el pipeline completo de `av-core` garantizando resistencia frente a inputs adversarios.

---

### `v0.4.0` — Telemetría de procesos eBPF y correlación EDR 📋

**Objetivo:** Evolucionar de antivirus basado en archivos a EDR con visibilidad conductual de procesos y red.

- [ ] **Colector eBPF en `av-monitor` (Linux):** eventos de ejecución de procesos (`execve`), ejecución sin archivo (`memfd_create`), depuración/inyección (`ptrace`, `process_vm_writev`) y conexiones salientes anómalas.
- [ ] **Motor de correlación temporal en `av-daemon`:** reglas de comportamiento basadas en árbol de procesos (ej. servidor web generando shell interactiva) con ventanas de tiempo acotadas.
- [ ] **Exportación SIEM y observabilidad:** soporte de salida en formato ECS (Elastic Common Schema), syslog RFC 5424 y métricas Prometheus (`/metrics` local opcional).
- [ ] **Respuesta controlada a incidentes:** comandos CLI para consultar telemetría histórica (`av-cli telemetry tail/query`) y exportar paquetes forenses cifrados.

---

### `v0.5.0` — Multiplataforma Windows y distribución empaquetada 📋

**Objetivo:** Extender la protección en tiempo real a estaciones y servidores Windows y facilitar la instalación en ambos ecosistemas.

- [ ] **Backend Windows `ETW` y `AMSI` en `av-monitor`:** inspección en memoria de scripts y eventos de creación de procesos/archivos sobre las interfaces definidas en `av-monitor`.
- [ ] **Servicio nativo de Windows:** integración con Windows Service Control Manager (SCM) y soporte de ACLs NTFS equivalentes a `0o600` para `master.key` y `blobs/`.
- [ ] **Empaquetado y distribución:** artefactos de release automatizados en GitHub Releases (`.deb`, `.rpm`, binarios estáticos musl para Linux, instalador Windows) firmados con `SHA256SUMS` y provenance SLSA.

---

### `v1.0.0` — Release estable de producción (LTS) 🎯

**Objetivo:** Consolidar compatibilidad de largo plazo para despliegues críticos.

- [ ] API pública estabilizada para `av-core` y `av-quarantine` (garantía SemVer estricta sin cambios disruptivos en `1.x`).
- [ ] Esquema JSON versionado (`schema_version`) en `av-cli` y migraciones automáticas garantizadas en SQLite WAL.
- [ ] Benchmarks reproducibles de rendimiento (MB/s, latencia p99, uso de RSS) y evaluación sobre corpus limpio/malicioso (tasa de falsos positivos documentada).
- [ ] Auditoría de seguridad independiente del parser binario, extractor de archivos y bóveda criptográfica.

---

## Cómo proponer cambios al roadmap

Las propuestas de nuevas funciones, integraciones o reglas se gestionan mediante *Issues* y *Discussions* en [github.com/jeremy-sud/antiviruslab](https://github.com/jeremy-sud/antiviruslab/issues). Consulta [CONTRIBUTING.md](CONTRIBUTING.md) antes de abrir un Pull Request.
