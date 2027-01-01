# Roadmap — Aegis EDR / AntivirusLab

Este documento define la evolución planificada de **Aegis EDR (AntivirusLab)** siguiendo [Semantic Versioning 2.0.0](docs/VERSIONING.md). Todas las versiones son de acceso libre bajo licencia **Apache 2.0**.

> **Nota:** Las fechas y el alcance de hitos futuros pueden ajustarse según prioridades de seguridad, hallazgos de pruebas y contribuciones de la comunidad.

---

## Resumen de hitos

| Versión | Nombre del hito | Estado | Enfoque principal |
| :--- | :--- | :---: | :--- |
| **`v0.1.0`** | **Bootstrap del motor y bóveda AEAD** | ✅ Completado | Workspace modular, `av-core` 4 capas, `av-quarantine` AEAD + SQLite WAL, `av-monitor`/`av-daemon` base y `av-cli --json`. |
| **`v0.2.0`** | **Protección en tiempo real Linux y firmas incrementales** | ✅ Completado | Backend nativo `fanotify` (on-access), caché LRU de veredictos, CLI de hashes Capa 1, feeds `Ed25519` atómicos y `systemd` + `SIGHUP`. |
| **`v0.3.0`** | **Análisis binario avanzado y heurística calibrada** | ✅ Completado | Soporte `Mach-O` (32/64/Fat), Authenticode X.509 + `trusted_signers`, heurísticas PE/scripts ofuscados, `XZ`/`BZIP2`/`7z` y fuzzing (`cargo-fuzz` + CI). |
| **`v0.4.0`** | **Telemetría EDR con eBPF y correlación conductual** | ✅ Completado | Colector Linux `/proc` + especificación CO-RE eBPF, motor de correlación temporal (6 reglas), SIEM ECS 8.11/RFC 5424, Prometheus `/metrics` y paquetes forenses AEAD. |
| **`v0.5.0`** | **Interfaz Local Sencilla y Protección Automática (`av-ui`)** | ✅ Completado | Interfaz web local sencilla y sin tecnicismos (cero Node/Electron), protección automática en tiempo real lista desde el inicio, bajo consumo de RAM (`32 MiB`/caché acotado) y compactación automática de disco. |
| **`v0.6.0`** | **Soporte multiplataforma Windows y empaquetado** | ✅ Completado | Backend Windows `ETW`/`AMSI` + puente en memoria, servicio nativo Windows SCM + ACLs NTFS equivalentes a `0o600`, empaquetado `.deb`/`.rpm`/musl/`.msi` y releases con `SHA256SUMS` + SLSA provenance. |
| **`v1.0.0`** | **Release estable de producción (LTS)** | ✅ Completado | Estabilidad API `1.x` (`av-core`/`av-quarantine`), `schema_version` en `av-cli --json`, migraciones SQLite WAL transaccionales, benchmarks reproducibles (`FPR 0.00%`) y auditoría de seguridad completa. |
| **`v1.1.0`** | **Pack comunitario YARA-X, análisis programados y actualización desde UI** | ✅ Completado | 18 reglas YARA-X comunitarias calibradas (ransomware, webshells, cryptominers, persistencia Linux, reverse shells y evasión Windows con 0% FP), escaneos programados en `av-ui`/`av-daemon` y actualización verificada `Ed25519` de firmas desde la UI. |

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

### `v0.3.0` — Análisis binario avanzado y calibración de falsos positivos ✅

**Estado:** Completado (`2026-12-30`).

- [x] **Soporte `Mach-O` (macOS):** inspección de binarios `Mach-O` 32/64-bit y Universal Fat (`goblin`), permisos `W+X` en segmentos, entropía por sección de código (`> 7.4`), packers, imports macOS de alto riesgo y distinción segura frente a archivos `.class` de Java.
- [x] **Verificación de firmas digitales (PE Authenticode + `trusted_signers`):** parseo defensivo de `IMAGE_DIRECTORY_ENTRY_SECURITY` (`WIN_CERTIFICATE` + PKCS#7/CMS X.509 vía `der-parser` y `x509-parser`), extracción de huellas `SHA-256`, tabla persistente `trusted_signers` en SQLite WAL (`av-cli signer trust/list/remove`) y atenuación calibrada de falsos positivos heurísticos.
- [x] **Heurística avanzada de binarios y scripts:** detección PE de *timestomping* (`TimeDateStamp`), *overlays* de alta entropía (`> 7.4`), integridad XOR del MSVC *Rich Header* y analizador de scripts ofuscados (`av-core::scripts`) con decodificación acotada Base64/UTF-16LE de PowerShell re-escaneada por YARA-X.
- [x] **Extracción de archivos extendida:** soporte 100% Rust puro y acotado para `XZ`/`TAR.XZ` (`lzma-rust2`), `BZIP2`/`TAR.BZ2` (`bzip2-rs`) y `7z` (`sevenz-rust2`) con tope de profundidad `3` y límite de memoria de diccionario de `64 MiB`.
- [x] **Fuzzing continuo (`cargo-fuzz` + regresión CI):** 4 targets `libFuzzer` en `fuzz/` (`fuzz_binary`, `fuzz_archive`, `fuzz_script`, `fuzz_pipeline`) más suite determinista de mutación adversaria en `crates/av-core/tests/adversarial_fuzz.rs`.

---

### `v0.4.0` — Telemetría de procesos eBPF y correlación EDR ✅

**Estado:** Completado (`2026-12-30`).

- [x] **Colector de procesos Linux (`eBPF` CO-RE + `/proc`) en `av-monitor`:** catálogo de sondas CO-RE (`sched_process_exec`, `sys_enter_memfd_create`, `sys_enter_ptrace`, `tcp_v4_connect`) con chequeo de privilegios y colector sin privilegios `LinuxProcfsProcessMonitor` 100% seguro (`unsafe_code = "forbid"`), detectando ejecuciones, `memfd:`, adjuntos `ptrace` (`TracerPid`) y endpoints `/proc/net/tcp{,6}`.
- [x] **Motor de correlación temporal en `av-daemon` (`CorrelationEngine`):** ventana deslizante acotada correlacionando árbol de procesos y escrituras recientes en disco con 6 reglas conductuales (`EDR_WEBSERVER_SHELL_SPAWN`, `EDR_FILELESS_MEMFD_EXEC`, `EDR_PTRACE_PROCESS_INJECTION`, `EDR_REVERSE_SHELL_CMDLINE`, `EDR_TEMP_DIR_EXEC_AFTER_WRITE`, `EDR_SUSPICIOUS_OUTBOUND_CONNECTION`).
- [x] **Exportación SIEM y observabilidad (`av-daemon::siem`):** formateadores **Elastic Common Schema (ECS 8.11.0)** (NDJSON), **Syslog RFC 5424** (UDP) y endpoint HTTP local opcional **Prometheus `/metrics`** + `/healthz` en `tokio::net::TcpListener`.
- [x] **Respuesta controlada a incidentes (`av-quarantine` + `av-cli`):** tabla SQLite WAL `edr_alerts`, comandos `av-cli telemetry tail/query/alerts` y exportación/inspección de paquetes forenses cifrados con `ChaCha20-Poly1305` (`av-cli forensic export/inspect`).

---

### `v0.5.0` — Interfaz Local Sencilla y Protección Automática (`av-ui`) ✅

**Estado:** Completado (`2026-12-31`).

- [x] **Crate dedicado `crates/av-ui/` (separación modular estricta):** servidor HTTP/1.1 local 100% Rust seguro (`unsafe_code = "forbid"`) sobre `tokio::net::TcpListener`, vinculado por defecto a `127.0.0.1` (`--allow-remote` explícito).
- [x] **Protección automática real desde el inicio (`av-monitor`):** vigila automáticamente las carpetas comunes del usuario (`Descargas`/`Downloads`, `Escritorio`/`Desktop` o carpetas configuradas) y aísla amenazas en cuarentena sin intervención manual, con pausa/reanudación en vivo.
- [x] **Bajo consumo real de RAM y espacio:** límites ligeros por defecto (`32 MiB` por archivo, caché LRU acotado a `512` entradas), medición real de memoria RSS (`/proc/self/status`) y tamaño de bóveda en disco, más compactación automática y manual SQLite WAL + `VACUUM` (`av-quarantine::QuarantineManager::compact_storage`).
- [x] **Interfaz sencilla, humana y libre de tecnicismos (`assets/` embebidos):**
  - Pantalla principal **Protección** ("Tu equipo está protegido"), interruptor grande Activa/Pausada, botón de **Análisis rápido** en 1 clic, medidores simples de RAM/espacio y actividad reciente.
  - Vistas limpias de **Cuarentena**, **Historial** (con limpieza rápida) y **Ajustes** (carpetas vigiladas, botón "Liberar espacio ahora" y opciones técnicas ocultas en un acordeón avanzado).
- [x] **Seguridad endurecida y pruebas end-to-end:** token CSPRNG de 256 bits (`X-Aegis-Token`) anti-CSRF, CSP estricta (`script-src 'self'`), anti-XSS en DOM y pruebas verificando protección automática en tiempo real, análisis rápido y compactación.

---

### `v0.6.0` — Multiplataforma Windows y distribución empaquetada ✅

**Estado:** Completado (`2026-12-31`).

- [x] **Backend Windows `ETW` y `AMSI` en `av-monitor`:** catálogo oficial de proveedores ETW (`ETW_PROVIDER_SPECS`), contrato `AMSI` (`AmsiScanRequest`, `AmsiResult`, decodificación acotada UTF-16LE/UTF-8 hasta `4 MiB`), normalizador JSON ETW (`parse_etw_json_event`), `WindowsEtwFileMonitor`/`WindowsEtwProcessMonitor` y puente `DaemonService::inspect_amsi_request` / `amsi_callback` hacia `av-core`.
- [x] **Servicio nativo de Windows (SCM) y ACLs NTFS:** especificación `WindowsServiceSpec` y gestión SCM en `av-daemon` (`--install-windows-service` / `--uninstall-windows-service`), plantillas [deploy/windows/](deploy/windows) (`aegis-windows.toml`, `install-service.ps1`, `uninstall-service.ps1`, `aegis-edr.wxs`) y módulo [av-quarantine::acl](crates/av-quarantine/src/acl.rs) aplicando DACLs NTFS exclusivas (`icacls.exe /inheritance:r`) equivalentes a `0o600`/`0o700` sobre `master.key`, `blobs/` y paquetes forenses.
- [x] **Empaquetado y distribución:** scripts reproducibles `.deb` y `.rpm` en [packaging/linux/](packaging/linux), CI multiplataforma (`ubuntu-latest` + `windows-latest`) y workflow automatizado de GitHub Releases generando `.tar.gz`, `.deb`, `.rpm`, binarios estáticos `musl`, `.zip` y `.msi` (WiX v4) con `SHA256SUMS.txt` y provenance SLSA (`actions/attest-build-provenance`).

---

### `v1.0.0` — Release estable de producción (LTS) ✅

**Estado:** Completado (`2026-12-31`).

- [x] API pública estabilizada para `av-core` y `av-quarantine` (garantía SemVer estricta sin cambios disruptivos en `1.x`, constantes `CORE_API_VERSION`/`QUARANTINE_API_VERSION`/`REPORT_SCHEMA_VERSION`, contrato en [docs/API_STABILITY.md](docs/API_STABILITY.md) y prueba de regresión `api_stability_v1.rs`).
- [x] Esquema JSON versionado (`schema_version = 1`) en todas las salidas `av-cli --json` y motor transaccional de migraciones automáticas en SQLite WAL (`PRAGMA user_version = 2` + tabla `schema_migrations`, actualización transparente desde `0.x` y rechazo seguro de downgrades).
- [x] Benchmarks reproducibles de rendimiento ([crates/av-core/examples/benchmark_corpus.rs](crates/av-core/examples/benchmark_corpus.rs) y [docs/BENCHMARKS.md](docs/BENCHMARKS.md): `255.3 MB/s` paralelo frío, `6,164.9 MB/s` en caché, `p99 = 2.21 ms` frío / `2 µs` en caché, `41.9 MiB` RSS pico) y evaluación de corpus limpio/malicioso (`FPR = 0.00%`, `TPR = 100.00%`).
- [x] Auditoría de seguridad completa del parser binario, extractor de archivos y bóveda criptográfica ([docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md)), corrigiendo y añadiendo regresiones para `AUDIT-001` (TOCTOU atómico `create_new` en restauración), `AUDIT-002` (protección contra path traversal en `vault_filename`), `AUDIT-003` (límite anti-DoS de inundación de directorios en `ZIP`/`TAR`/`7z`) y `AUDIT-004` (ACLs NTFS exclusivas).

---

### `v1.1.0` — Pack comunitario YARA-X, análisis programados y actualización desde UI ✅

**Estado:** Completado (`2026-12-31`, compatible 100% SemVer `1.x`).

- [x] **Pack comunitario de firmas YARA-X calibradas (`rules/`):** 15 nuevas reglas de alta señal (18 en total) cubriendo ransomware (borrado de Shadow Copies y notas de rescate), webshells (PHP/JSP/ASPX), cryptominers (Stratum/XMRig), persistencia Linux (`ld.so.preload`, SSH `authorized_keys`, cron download-exec), reverse shells multi-lenguaje/loaders `memfd` y evasión/LOLBins Windows (`Set-MpPreference`, bypass AMSI, `certutil`/`mshta`/`regsvr32`), validadas con 0% falsos positivos (`community_rules_v11.rs`) e incluidas en el instalador Windows `.msi`.
- [x] **Análisis automáticos programados (`av-ui::scheduler` + `av-daemon`):** programación ligera persistente (`hourly`, `daily`, `weekly`, `off`) con auto-cuarentena, ejecución bajo demanda (`POST /api/schedule`, `POST /api/schedule/run`), controles sencillos en la pestaña **Ajustes** de la UI y opción `scheduled_scan_interval_secs` en `av-daemon`.
- [x] **Actualización criptográfica de firmas desde la UI (`av-ui::updater`):** endpoint `POST /api/rules/update` y formulario en **Opciones avanzadas** soportando carpetas locales o feeds remotos `https://` con verificación estricta `Ed25519` + `SHA-256`, límites anti-DoS (`2 MiB`, `15 s`), precompilación en staging, intercambio atómico y recarga en caliente sin reinicio.

---

## Cómo proponer cambios al roadmap

Las propuestas de nuevas funciones, integraciones o reglas se gestionan mediante *Issues* y *Discussions* en [github.com/jeremy-sud/antiviruslab](https://github.com/jeremy-sud/antiviruslab/issues). Consulta [CONTRIBUTING.md](CONTRIBUTING.md) antes de abrir un Pull Request.
