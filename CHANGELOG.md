# Changelog

Todos los cambios notables de **Aegis EDR / AntivirusLab** se documentan en este archivo.

El formato está basado en [Keep a Changelog 1.1.0](https://keepachangelog.com/es-ES/1.1.0/),
y este proyecto sigue estrictamente [Semantic Versioning 2.0.0](https://semver.org/lang/es/).
Consulta [docs/VERSIONING.md](docs/VERSIONING.md) para conocer las reglas de versionado y publicación.

## [Unreleased]

### Planned
- Analizadores Zero-Trust de documentos maliciosos (PDF `/JavaScript`/`/Launch`, macros Office OOXML/RTF y accesos directos Windows `.lnk`) + Escudo Anti-Ransomware y análisis automático de memorias USB (`v1.3.0`).

## [1.2.0] - 2026-12-31

### Added
- **Autodiagnóstico integrado sin efectos secundarios (`av-core::diagnostics`, `av-quarantine`, `av-cli`, `av-ui`):**
  - 6 comprobaciones en memoria en `av-core` (`yara_rules_loaded`, `eicar_signature_detection`, `clean_false_positive_guard`, `elf_wx_binary_parser`, `script_utf16le_deobfuscation`, `archive_anti_zip_bomb`) y 4 comprobaciones de bóveda en `av-quarantine` (`sqlite_wal_mode`, `sqlite_schema_version`, `aead_quarantine_crypto` con verificación de rechazo ante manipulación de 1 bit, `vault_acl_hardening`).
  - Nuevo flag `av-cli diagnose --self-test --json` (código de salida `0` si todo pasa, `1` si alguna comprobación falla) integrado como gate de verificación de binarios compilados en `.github/workflows/release.yml` (Linux y Windows) y como comprobación post-instalación automática en `scripts/install.sh` y `scripts/install.ps1`.
  - Nuevo endpoint `POST /api/diagnostics/selftest` (11 comprobaciones incluyendo el controlador de tiempo real) y botón **"Comprobar ahora"** en la interfaz web.
- **Modos inteligentes de protección y pausa temporal (`av-ui::modes`, `av-ui::protection`):**
  - 4 perfiles en 1 clic desde la pantalla principal: **Equilibrado**, **Modo Juego / Silencioso** (silencia notificaciones y pospone barridos programados), **Estricto** (`100 MiB`, umbrales `20`/`55`, vigilancia `1 s`) y **Ahorro de Batería** (detección real de batería Linux `/sys/class/power_supply`).
  - Pausa temporal segura **Pausar 15 min** (`POST /api/protection/pause`) con reactivación automática garantizada (`check_auto_resume`).
- **Experiencia de escritorio y personalización (`av-ui::desktop` + UI):**
  - Notificaciones nativas discretas (`notify-send` en Linux, silenciadas automáticamente en Modo Juego), inicio automático opcional con la sesión (XDG `.desktop` en Linux / `HKCU\...\Run` en Windows), selector de **Tema (Automático / Oscuro / Claro)**, **Idioma (Español / English)** y tarjeta de bienvenida en primer inicio persistidos en `ui_prefs.json`.
- **Pruebas:** suite ampliada a **85 pruebas automatizadas** cubriendo el autodiagnóstico completo en CLI y UI (incluyendo detección de estado degradado), modos de protección, detección de batería sysfs, inicio automático XDG/Windows y pausa temporal con reactivación.

## [1.1.0] - 2026-12-31

### Added
- **Pack comunitario de firmas YARA-X (`rules/`):** 15 nuevas reglas calibradas (18 reglas totales en 8 archivos) cubriendo ransomware (`ransomware/`), webshells PHP/JSP/ASPX (`webshells/`), cryptominers Stratum/XMRig (`miners/`), persistencia Linux (`persistence/`), reverse shells multi-lenguaje y loaders `memfd` (`trojans/`), y evasión/AMSI-bypass/LOLBins Windows (`windows/`), incluidas también en el instalador WiX v4 `deploy/windows/aegis-edr.wxs`.
- **Análisis automáticos programados (`av-ui::scheduler` + `av-daemon`):**
  - Programador ligero en segundo plano en `av-ui` (`daily`, `weekly`, `hourly`, `off`), persistido en `schedule.json` sin alterar el esquema SQLite (`user_version = 2`), con endpoints `GET /api/schedule`, `POST /api/schedule` y `POST /api/schedule/run` y tarjeta sencilla en la pestaña **Ajustes**.
  - Soporte opcional `scheduled_scan_interval_secs` en `av-daemon` (`aegis.toml` y `aegis-windows.toml`).
- **Actualización verificada de firmas `Ed25519` desde la UI (`av-ui::updater`):**
  - Nuevo endpoint `POST /api/rules/update` y formulario en **Opciones avanzadas** para instalar actualizaciones firmadas desde carpeta local o URL remota `https://` con verificación estricta `Ed25519` + `SHA-256`, cuotas de descarga (`2 MiB`, `15 s`), precompilación YARA-X en staging, rollback automático y recarga en caliente sin reiniciar.
- **Pruebas:** suite ampliada a **79 pruebas automatizadas** validando las 15 nuevas reglas comunitarias con **0% falsos positivos**, persistencia y ejecución del programador de escaneos y actualizaciones de firmas `Ed25519` (incluyendo rechazo de claves inválidas y recarga en vivo).

## [1.0.0] - 2026-12-31

### Added
- **Estabilidad de API `1.x` LTS (`av-core` y `av-quarantine`):**
  - Constantes públicas `CORE_API_VERSION`, `REPORT_SCHEMA_VERSION` (`1`), `QUARANTINE_API_VERSION` y `CURRENT_SQLITE_SCHEMA_VERSION` (`2`).
  - Campo `schema_version` en `ScanReport` y `DirectoryScanSummary` con `#[serde(default)]` preservando deserialización retrocompatible de reportes `0.x`.
  - Contrato documentado en [docs/API_STABILITY.md](docs/API_STABILITY.md) y prueba de estabilidad continua en `crates/av-core/tests/api_stability_v1.rs`.
- **Esquema JSON versionado en `av-cli` y migraciones automáticas SQLite WAL:**
  - Todas las salidas `av-cli --json` emiten `"schema_version": 1`; `av-cli diagnose --json` incorpora además `sqlite_schema_version`.
  - Motor transaccional de migraciones SQLite WAL (`PRAGMA user_version` + tabla de auditoría `schema_migrations`, actualización transparente desde `v0.1.0`–`v0.6.0` preservando todos los datos y rechazo seguro `SchemaVersionUnsupported` ante bases futuras).
- **Benchmarks reproducibles y evaluación de corpus (`docs/BENCHMARKS.md`):**
  - Harness reproducible `crates/av-core/examples/benchmark_corpus.rs` midiendo throughput (`255.3 MB/s` paralelo frío, `6,164.9 MB/s` en caché), latencia (`p99 = 2.21 ms` frío / `2 µs` en caché), RSS (`41.9 MiB` pico) y evaluación de corpus (`FPR = 0.00%`, `TPR = 100.00%`).
- **Auditoría de seguridad pre-LTS (`docs/SECURITY_AUDIT.md`):**
  - Informe técnico completo de invariantes y hallazgos remediados (`AUDIT-001`..`AUDIT-004`) con **75 pruebas automatizadas** aprobadas.

### Security
- **`AUDIT-001` (TOCTOU en restauración):** `QuarantineManager::restore(..., force = false)` utiliza ahora apertura atómica `OpenOptions::create_new(true)` (`O_CREAT | O_EXCL` / `CREATE_NEW`), eliminando carreras de sobreescritura y seguimiento de symlinks.
- **`AUDIT-002` (Path traversal en catálogo SQLite):** validación estricta `safe_blob_path` en `restore` y `secure_delete`, rechazando cualquier `vault_filename` fuera de `blobs/*.qbin`.
- **`AUDIT-003` (DoS por inundación de directorios en archivos):** tope `max_headers_per_level` en extractores `ZIP`, `TAR` y `7z` para detener contenedores con miles de directorios vacíos.

## [0.6.0] - 2026-12-31

### Added
- **Backend Windows `ETW` y `AMSI` (`crates/av-monitor/src/windows.rs` + `av-daemon`):**
  - Catálogo oficial `ETW_PROVIDER_SPECS` (5 proveedores: `Kernel-Process`, `Kernel-File`, `Threat-Intelligence`, `Kernel-Network` y `Antimalware-Scan-Interface`), contrato oficial `AMSI` (`AmsiScanRequest`, `AmsiResult` con códigos `0`/`1`/`16384`/`32768`, decodificación segura UTF-16LE/UTF-8 acotada a `4 MiB`), normalizador `parse_etw_json_event`, `WindowsEtwFileMonitor` y `WindowsEtwProcessMonitor`.
  - Puente `DaemonService::inspect_amsi_request` y `DaemonService::amsi_callback` conectando inspección AMSI en memoria directamente al motor de 4 capas (`av-core`), SQLite WAL y alertas SIEM.
- **Servicio nativo Windows SCM y endurecimiento NTFS ACL (`av-quarantine::acl`, `av-daemon::windows_service`, `deploy/windows/`):**
  - Módulo `av-quarantine::acl` aplicando DACLs NTFS explícitas (`%SystemRoot%\System32\icacls.exe /inheritance:r`, solo `SYSTEM`, `Administrators` y propietario) equivalentes a `0o600`/`0o700` en Windows y `0o600`/`0o700` estrictos en Unix para `master.key`, `blobs/`, bóveda y paquetes `.aegis`.
  - Especificación `WindowsServiceSpec` y flags `--install-windows-service` / `--uninstall-windows-service` en `av-daemon`, además de plantillas listas en `deploy/windows/` (`aegis-windows.toml`, `install-service.ps1`, `uninstall-service.ps1` e instalador WiX v4 `aegis-edr.wxs`).
  - Diagnósticos extendidos en `av-cli diagnose --json` reportando `platform_os`, `platform_arch`, `vault_acl_mode` y `vault_disk_bytes`.
- **Empaquetado multiplataforma y releases reproducibles (`packaging/linux/` + `.github/workflows/`):**
  - Builders reproducibles `.deb` (`packaging/linux/build-deb.sh`) y `.rpm` (`packaging/linux/aegis-edr.spec` + `build-rpm.sh`).
  - Matriz CI en `ubuntu-latest` y `windows-latest` (`.github/workflows/ci.yml`) y workflow de Release (`.github/workflows/release.yml`) generando `.tar.gz` (GNU y `musl` estático), `.deb`, `.rpm`, `.zip` Windows y `.msi` WiX v4 con `SHA256SUMS.txt` unificado y provenance SLSA (`actions/attest-build-provenance@v2`).
- **Pruebas:** suite ampliada a **70 pruebas automatizadas** validando proveedores ETW, decodificación AMSI UTF-16LE, bloqueo AMSI en memoria, construcción de argumentos NTFS `icacls` / permisos Unix `0o600`/`0o700` y comandos Windows SCM.

### Security
- Endurecimiento de permisos de bóveda en ambos sistemas operativos (`0o700`/`0o600` en Unix y DACLs NTFS sin herencia en Windows resolviendo `%SystemRoot%\System32\icacls.exe` y `sc.exe` por ruta absoluta sin depender de `PATH`).
- Trazabilidad criptográfica de artefactos de release mediante `SHA256SUMS.txt` y atestación SLSA Build Provenance.

## [0.5.0] - 2026-12-31

### Added
- **Interfaz Local Sencilla y Protección Automática (`crates/av-ui/`):**
  - Servidor HTTP/1.1 asíncrono 100% Rust seguro (`unsafe_code = "forbid"`, sin dependencias de Node.js, Electron ni CDNs) sobre `tokio::net::TcpListener`, vinculado exclusivamente a `127.0.0.1:8787` por defecto (`--allow-remote` explícito).
  - **Protección automática en tiempo real integrada (`ProtectionController` sobre `av-monitor`):** arranca activa detectando carpetas comunes del usuario (`Descargas`/`Downloads`, `Escritorio`/`Desktop` o `--watch`), aísla amenazas automáticamente en cuarentena y permite pausar/reanudar o gestionar carpetas desde la interfaz (`POST /api/protection`, `POST /api/protection/folders`, `POST /api/scan/quick`).
  - **Bajo consumo de RAM y espacio (`av-ui` + `av-quarantine::compact_storage`):** límites ligeros por defecto (`32 MiB` por archivo, caché LRU acotado a `512` entradas), lectura real de memoria RSS (`/proc/self/status`) y tamaño de disco, compactación automática cada 50 eventos y botón manual `POST /api/maintenance/compact` con `PRAGMA wal_checkpoint(TRUNCATE)` + `VACUUM`.
  - **Experiencia web sencilla y libre de tecnicismos (`crates/av-ui/assets/`):** 4 vistas claras (**Protección** con estado en vivo y análisis rápido en 1 clic, **Cuarentena**, **Historial** y **Ajustes** con opciones técnicas ocultas en un acordeón avanzado).
- **Empaquetado y documentación:** inclusión del binario `av-ui` en `.github/workflows/release.yml` y actualización de `ROADMAP.md`, `AGENTS.md`, `README.md`, `docs/ARCHITECTURE.md` y `SECURITY.md`.
- **Pruebas:** suite ampliada a **64 pruebas automatizadas** cubriendo detección y cuarentena automática en tiempo real, análisis rápido en 1 clic, compactación SQLite WAL + `VACUUM`, bloqueo de enlaces no-loopback, CSP/anti-CSRF `X-Aegis-Token` y límites `413 Payload Too Large`.

### Security
- Protección anti-CSRF y anti-DNS-rebinding mediante token de sesión CSPRNG de 256 bits (`getrandom`) inyectado en `<meta name="aegis-token">` y validado en tiempo constante (`constant_time_eq`) mediante `X-Aegis-Token` en todos los endpoints mutantes (`POST`/`PUT`/`PATCH`/`DELETE`).
- Endurecimiento de navegador y parser HTTP: `Content-Security-Policy` estricta (`script-src 'self'`, cero `'unsafe-inline'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, construcción DOM anti-XSS exclusivamente vía `createElement`/`textContent` y límites anti-DoS (`16 KiB` cabeceras, `1 MiB` cuerpo, `10 s` timeout).

## [0.4.0] - 2026-12-30

### Added
- **Telemetría de procesos Linux (`av-monitor::process`):**
  - Nuevo trait `ProcessTelemetryMonitor`, catálogo de hooks CO-RE eBPF (`EBPF_PROBE_SPECS`), verificación de requisitos `check_ebpf_readiness`, selector `select_process_monitor` y colector sin privilegios `LinuxProcfsProcessMonitor` (detecta `exec`, ejecuciones *fileless* `/memfd:*`, adjuntos `ptrace` vía `TracerPid`, terminaciones y parseo `/proc/net/tcp{,6}`).
- **Motor de correlación conductual EDR (`av-daemon::correlation`):**
  - `CorrelationEngine` con ventana deslizante acotada (`max_tracked_processes`, `max_tracked_files`) y 6 reglas EDR de alta señal: `EDR_WEBSERVER_SHELL_SPAWN`, `EDR_FILELESS_MEMFD_EXEC`, `EDR_PTRACE_PROCESS_INJECTION`, `EDR_REVERSE_SHELL_CMDLINE`, `EDR_TEMP_DIR_EXEC_AFTER_WRITE` (correlación cruzada archivo+proceso) y `EDR_SUSPICIOUS_OUTBOUND_CONNECTION`.
- **Exportación SIEM y métricas Prometheus (`av-daemon::siem`):**
  - Formateadores **Elastic Common Schema (ECS 8.11.0)** (archivo NDJSON), **Syslog RFC 5424** (UDP) y servidor HTTP local opcional `/metrics` (formato Prometheus 0.0.4) + `/healthz` configurable desde `deploy/aegis.toml`.
- **Respuesta a incidentes y paquetes forenses cifrados (`av-quarantine` + `av-cli`):**
  - Tabla SQLite WAL `edr_alerts` y consultas filtradas `query_telemetry` / `query_edr_alerts`.
  - Exportación y descifrado de paquetes forenses autenticados con `ChaCha20-Poly1305` (encabezado `AEGISFR1`, nonce CSPRNG de 96 bits, AAD `aegis-edr-forensic-bundle-v1`, permisos `0o600`).
  - Nuevos subcomandos CLI `av-cli telemetry tail/query/alerts` y `av-cli forensic export/inspect` con salida `--json`.
- **Pruebas:** suite ampliada a **57 pruebas automatizadas** cubriendo colector de procesos, 6 reglas de correlación EDR, SIEM ECS/RFC 5424, servidor HTTP Prometheus `/metrics`, paquetes forenses AEAD y flujo CLI completo.

### Security
- Confidencialidad e integridad autenticada (`ChaCha20-Poly1305`) en paquetes forenses exportados (`0o600`), rechazando cualquier modificación de un solo bit antes de entregar evidencia.
- Tablas acotadas en el motor de correlación temporal para prevenir agotamiento de memoria bajo tormentas de creación de procesos o archivos.

## [0.3.0] - 2026-12-30

### Added
- **Inspección estructural `Mach-O` (32/64-bit y Universal Fat) en `av-core::binary`:**
  - Análisis de segmentos `W+X`, entropía de secciones de código (`> 7.4`), packers (`UPX`/`__UPX`), imports macOS de inyección/depuración (`ptrace`, `task_for_pid`, `mach_vm_write`, `mach_vm_protect`) y detección segura sin falsos positivos frente a bytecode Java (`0xCAFEBABE`).
- **Firmas digitales PE Authenticode y lista de editores confiables (`av-core::signature`, `av-quarantine`, `av-cli`):**
  - Parseo zero-trust de `IMAGE_DIRECTORY_ENTRY_SECURITY` (`WIN_CERTIFICATE` + PKCS#7 SignedData + certificados X.509 DER vía `der-parser` y `x509-parser`).
  - Nueva tabla `trusted_signers` en SQLite WAL (`QuarantineStore` implementa `TrustedSignerLookup`) y subcomandos `av-cli signer trust`, `signer list` y `signer remove`.
  - Calibración de falsos positivos: atenuación al 50% de pesos puramente heurísticos en ejecutables con firma Authenticode válida de un editor confiable (sin anular jamás blocklist Capa 1 ni coincidencias YARA-X).
- **Heurística avanzada de ejecutables PE y scripts ofuscados (`av-core::binary` + `av-core::scripts`):**
  - Detección PE de *timestomping* (`TimeDateStamp`), *overlays* no referenciados de alta entropía (`> 7.4`, excluyendo cola Authenticode válida) y verificación XOR del MSVC *Rich Header*.
  - Nuevo analizador `inspect_script` para PowerShell, Bash/sh, Python y JS: detecta `-EncodedCommand`, *download-and-execute cradles* (`curl|bash`, `IEX`+`DownloadString`), ofuscación por *backticks*, `eval`/`exec`+Base64 y tokens de alta entropía; decodifica payloads Base64/UTF-16LE acotados para re-escaneo automático con Capa 2 YARA-X.
- **Extracción de archivos extendida 100% Rust puro (`av-core::archive`):**
  - Soporte acotado para `XZ`/`TAR.XZ` (`lzma-rust2`), `BZIP2`/`TAR.BZ2` (`bzip2-rs`) y `7z` (`sevenz-rust2`) con límite de memoria de diccionario de `64 MiB`, profundidad máxima `3` y cuotas anti-zip-bomb.
- **Fuzzing continuo (`fuzz/` + CI):**
  - 4 targets `cargo-fuzz` en [fuzz/](fuzz/) (`fuzz_binary`, `fuzz_archive`, `fuzz_script`, `fuzz_pipeline`) y suite determinista de fuzzing adversario en `crates/av-core/tests/adversarial_fuzz.rs`.
- **Pruebas:** suite ampliada a **49 pruebas automatizadas** (unitarias, fuzzing adversario determinista e integración CLI end-to-end).

### Security
- Límite explícito de `64 MiB` para diccionarios LZMA2/XZ/7z previniendo ataques OOM por cabeceras de compresión manipuladas.
- Validación estricta de rangos y límites ASN.1/DER en cadenas de certificados PKCS#7 (tope de 16 certificados por firma) sin panics ante blobs truncados o malformados.

## [0.2.0] - 2026-12-30

### Added
- **Monitor nativo Linux `fanotify` en `av-monitor` (`FanotifyFileMonitor`):**
  - Intercepción en tiempo real de `FAN_CLOSE_WRITE` (`observe`) y `FAN_OPEN_PERM` (`enforce` preventivo con `FAN_ALLOW`/`FAN_DENY`), 100% en Rust seguro (`unsafe_code = "forbid"`) sobre `nix::sys::fanotify` y `nix::poll`.
  - Selector `select_monitor` con preferencia `auto`/`fanotify`/`polling` y fallback automático sin privilegios hacia `PollingFileMonitor`.
- **Caché LRU de veredictos en memoria (`av-core::VerdictCache`):**
  - Indexado por ruta, tamaño, `mtime`, `dev` e `inode` (`FileFingerprint`) en $O(\log C)$ con invalidación generacional instantánea al recargar reglas.
- **Feeds incrementales firmados con `Ed25519` (`av-core::feed` y `av-cli rules`):**
  - Generación de claves (`rules keygen`), firma de manifiestos (`rules sign`), verificación estricta `Ed25519` + `SHA-256` (`rules verify`) y actualización atómica con precompilación YARA-X en staging y rollback automático (`rules update`).
- **Gestión CLI de reputación Capa 1 (`av-quarantine` y `av-cli hash`):**
  - Nuevos subcomandos `av-cli hash allow`, `block`, `remove`, `list` e `import` (carga masiva transaccional desde CSV y JSON con validación estricta de hashes hex de 64 caracteres).
- **Despliegue Linux de producción (`av-daemon` y `deploy/`):**
  - Soporte de configuración declarativa TOML (`--config aegis.toml` con sobreescritura por flags CLI).
  - Recarga en caliente de reglas YARA-X e invalidación de caché ante señal `SIGHUP` + apagado limpio ante `SIGINT`/`SIGTERM`.
  - Plantillas endurecidas [deploy/aegis.toml](deploy/aegis.toml) y [deploy/aegis-edr.service](deploy/aegis-edr.service).
- **Pruebas:** suite ampliada a **40 pruebas automatizadas** (unitarias + integración CLI end-to-end cubriendo `hash`, `rules Ed25519`, `VerdictCache`, `fanotify` y `aegis.toml`).

### Security
- Verificación `Ed25519` estricta (`verify_strict`), rechazo de *path traversal* y bloqueo de archivos `.yar` no listados en `manifest.json` antes de cualquier compilación o reemplazo de reglas.
- Exclusión del propio PID y prefijos excluidos en `fanotify` para impedir *deadlocks* del kernel durante `FAN_OPEN_PERM`.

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

[Unreleased]: https://github.com/jeremy-sud/antiviruslab/compare/v1.2.0...HEAD
[1.2.0]: https://github.com/jeremy-sud/antiviruslab/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/jeremy-sud/antiviruslab/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/jeremy-sud/antiviruslab/compare/v0.6.0...v1.0.0
[0.6.0]: https://github.com/jeremy-sud/antiviruslab/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/jeremy-sud/antiviruslab/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/jeremy-sud/antiviruslab/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/jeremy-sud/antiviruslab/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/jeremy-sud/antiviruslab/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/jeremy-sud/antiviruslab/releases/tag/v0.1.0
