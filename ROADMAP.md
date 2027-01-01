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
| **`v1.2.0`** | **Modos inteligentes de protección y experiencia de escritorio** | 🚧 Siguiente | Selector en 1 clic (**Equilibrado**, **Modo Juego/Silencioso**, **Estricto**, **Ahorro de Batería**), análisis completo/USB, notificaciones nativas, arranque con sesión, tema Claro/Oscuro y soporte ES/EN manteniendo una UI ultra-sencilla. |
| **`v1.3.0`** | **Escudo de documentos modernos, USB y Anti-Ransomware activo** | 📋 Planificado | Analizadores Zero-Trust para PDF (`/JavaScript`/`/Launch`), Office OOXML/RTF (macros VBA y plantillas remotas) y `.lnk`, más Escudo Anti-Ransomware (carpetas protegidas + canarios) y análisis automático de pendrives USB. |
| **`v1.4.0`** | **Protección web local, feeds IOC y chequeo de privacidad** | 📋 Planificado | Escudo local de descargas/URLs maliciosas (sin nube, feeds firmados `Ed25519`), importador STIX 2.1 / ThreatFox, vista simple *"Qué programas usan Internet"* y chequeo de salud del equipo en 1 clic. |
| **`v1.5.0`** | **Bandeja del sistema, exclusiones visuales y asistente inteligente** | 📋 Planificado | Icono ligero en bandeja del sistema (`< 30 MiB` RAM), Centro de Exclusiones en 1 clic (juegos/proyectos), explicación humana de falsos positivos en Cuarentena y resumen semanal tranquilo. |
| **`v1.6.0`** | **Sandbox ligero, reputación adaptativa y soporte macOS** | 📋 Planificado | Pre-detonación aislada opcional de scripts (Linux namespaces/seccomp), lista blanca adaptativa de paquetes firmados del SO y empaquetado nativo macOS (`.pkg`/`.dmg`, Apple Silicon & Intel). |
| **`v2.0.0`** | **Ecosistema abierto de seguridad personal y flotas** | 🎯 Visión | Consola central auto-hospedada opcional (mTLS) para casa/laboratorio/PYME, sistema de detectores comunitarios aislados en **WebAssembly (WASM)** y certificación comunitaria *"Zero-Telemetry Verified"*. |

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

## Evolución planificada (`v1.2.0` → `v2.0.0`)

> **Compromiso de experiencia de usuario:** cada nueva capacidad seguirá estrictamente [docs/UI_DESIGN_PRINCIPLES.md](docs/UI_DESIGN_PRINCIPLES.md). La pantalla principal permanecerá limpia, tranquila y comprensible en 2 segundos; toda complejidad técnica seguirá encapsulada bajo *Opciones avanzadas*.

---

### `v1.2.0` — Modos inteligentes de protección y experiencia de escritorio 🚧

**Objetivo:** Hacer que Aegis se adapte automáticamente a lo que estás haciendo (jugar, trabajar en portátil, máxima seguridad) y ofrezca una experiencia de escritorio pulida sin añadir fricción ni consumir más RAM.

- [ ] **Modos de operación en 1 clic desde la pantalla principal (`av-ui` + `av-daemon`):**
  - **Modo Equilibrado (por defecto):** protección en tiempo real activa, análisis rápido diario y consumo mínimo (`32 MiB`/archivo, caché `512`).
  - **Modo Juego / Silencioso (No Molestar):** pausa análisis programados, silencia avisos emergentes y baja prioridad de I/O y CPU manteniendo el escudo ligero activo para cero caídas de FPS o interrupciones en videollamadas.
  - **Modo Estricto (Máxima Seguridad):** amplía el análisis profundo hasta `100 MiB`, aplica cuarentena preventiva ante scripts ofuscados de riesgo medio-alto y activa bloqueo preventivo `fanotify enforce` cuando el host tiene privilegios.
  - **Modo Ahorro de Batería (Portátil):** detecta automáticamente alimentación por batería (`/sys/class/power_supply/` en Linux / estado de energía en Windows), alarga cadencias de vigilancia y pospone escaneos pesados hasta conectar el cargador.
- [ ] **Nuevos modos de análisis sencillos en la UI:**
  - *Análisis rápido* (carpetas críticas), *Análisis completo del equipo*, *Análisis personalizado* (selector visual de carpetas/archivos) y botón rápido *"Pausar protección 15 minutos"* (con reactivación automática garantizada para que nadie olvide volver a activarlo).
- [ ] **Experiencia de escritorio amigable:**
  - Notificaciones nativas discretas cuando se aísla una amenaza (`notify-send`/D-Bus en Linux, Toast nativo en Windows).
  - Arranque automático opcional al iniciar sesión (XDG autostart en Linux / registro de usuario en Windows) controlable con un interruptor en *Ajustes*.
  - Selector de **Tema (Oscuro / Claro / Automático del sistema)** e **Idioma (Español / English)** sin recargar el servidor ni depender de fuentes externas.
  - Asistente de bienvenida de 30 segundos en el primer inicio (elige tu modo y carpetas protegidas en 2 clics).

---

### `v1.3.0` — Escudo de documentos modernos, USB y Anti-Ransomware activo 📋

**Objetivo:** Cerrar los vectores más comunes que atacan a usuarios domésticos y oficinas (documentos adjuntos maliciosos, memorias USB infectadas y cifrado de archivos por ransomware).

- [ ] **Analizadores Zero-Trust de documentos en `av-core` (`unsafe_code = "forbid"`):**
  - **PDF:** detección defensiva de `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile` y flujos `/FlateDecode` sospechosos.
  - **Office (`DOCX`/`XLSX`/`PPTX` OOXML y `RTF`):** inspección de `vbaProject.bin` (macros auto-ejecutables `AutoOpen`/`Document_Open`), plantillas remotas externas (`externalTarget` en `settings.xml.rels`) y objetos OLE embebidos.
  - **Accesos directos Windows (`.lnk`) y archivos de disco (`.iso`/`.img`):** extracción de comandos ocultos en `.lnk` invocando `powershell`, `mshta` o `cmd`.
- [ ] **Escudo Anti-Ransomware (Carpetas Protegidas):**
  - Protección reforzada de `Documentos`, `Imágenes` y `Escritorio` combinando detección de ráfagas rápidas de cifrado/renombrado masivo con archivos señuelo opcionales (*honeyfiles* invisibles).
  - Tarjeta clara en la UI: *"Escudo Anti-Ransomware: Activo"* con interruptor simple para proteger carpetas personales.
- [ ] **Escudo de memorias USB y discos externos:**
  - Detección automática al conectar unidades extraíbles, escaneo ligero instantáneo de archivos ejecutables/scripts/`.lnk` en la raíz y aviso tranquilo *"USB revisada: segura"* o *"Amenaza bloqueada en USB"*.

---

### `v1.4.0` — Protección web local, inteligencia de amenazas (IOCs) y control de privacidad 📋

**Objetivo:** Proteger descargas y conexiones sin enviar nunca el historial de navegación ni archivos privados a servidores de terceros.

- [ ] **Escudo de Descargas y Sitios Peligrosos (100% local):**
  - Base local compacta (Bloom filter + SQLite) de dominios/URLs maliciosas y phishing actualizada mediante feeds comunitarios firmados con `Ed25519`, sin consultas en la nube ni rastreo.
- [ ] **Importador de Inteligencia de Amenazas (IOCs):**
  - Importación directa en `av-cli` y *Opciones avanzadas* de feeds estándar **STIX 2.1**, **ThreatFox** y **MalwareBazaar** (hashes, dominios y reglas comunitarias).
- [ ] **Monitor sencillo de red ("¿Qué programas usan Internet?"):**
  - Vista humana y legible en `av-ui` mostrando programas con conexiones salientes activas y resaltando automáticamente procesos anómalos (por ejemplo, binarios ejecutados desde `/tmp` o scripts conectándose a IPs desconocidas).
- [ ] **Chequeo de Salud y Privacidad en 1 clic:**
  - Revisión guiada que verifica en lenguaje claro: estado del firewall del sistema, permisos de la bóveda, frescura de firmas, espacio libre y protección automática.

---

### `v1.5.0` — Bandeja del sistema, exclusiones visuales y asistente de falsos positivos 📋

**Objetivo:** Perfeccionar el uso diario para que Aegis sea invisible cuando todo va bien y extraordinariamente útil cuando el usuario necesita tomar una decisión.

- [ ] **Icono ligero en la bandeja del sistema (*System Tray* opcional):**
  - Menú rápido nativo (*Abrir Aegis*, *Análisis rápido*, *Modo Juego*, *Pausar 15 min*, *Salir*) manteniendo el consumo total por debajo de `30 MiB` RAM.
- [ ] **Centro de Exclusiones sencillo en *Ajustes*:**
  - Permite añadir carpetas o archivos de confianza en 1 clic (por ejemplo, carpetas de proyectos de software, compilaciones o videojuegos) para acelerar el equipo y evitar revisiones innecesarias.
- [ ] **Asistente de Cuarentena ("¿Por qué se bloqueó este archivo?"):**
  - Traduce los indicadores técnicos del motor a una explicación comprensible en español/inglés (*"Contiene instrucciones usadas habitualmente para robar contraseñas"*), con botón directo *"Confiar siempre y restaurar"* para falsos positivos legítimos.
- [ ] **Resumen semanal tranquilo:**
  - Tarjeta opcional discreta dentro de la app (sin popups intrusivos) con 3 datos claros: archivos protegidos, amenazas bloqueadas y memoria promedio utilizada.

---

### `v1.6.0` — Sandbox ligero, reputación adaptativa y soporte nativo macOS 📋

**Objetivo:** Elevar la precisión ante amenazas desconocidas (*zero-day*) y completar cobertura en los tres principales sistemas de escritorio.

- [ ] **Pre-análisis aislado de scripts (Sandbox ligero opcional en Linux):**
  - Ejecución controlada de muestras de script desconocidas en namespaces/seccomp sin red ni acceso a `$HOME` para observar intentos de descarga o persistencia antes de autorizarlas.
- [ ] **Reputación adaptativa local de paquetes del sistema:**
  - Reconocimiento local de binarios intactos instalados por `dpkg`/`rpm`, certificados Authenticode confiables y firmas Apple notarizadas para reducir aún más CPU y falsos positivos.
- [ ] **Soporte nativo macOS (Apple Silicon `aarch64` & Intel `x86_64`):**
  - Monitor de eventos nativo (FSEvents / preparación EndpointSecurity) y distribución empaquetada `.pkg`/`.dmg` firmada con `SHA256SUMS` y SLSA provenance.

---

### `v2.0.0` — Plataforma abierta de seguridad personal y flotas (Ecosistema Aegis) 🎯

**Objetivo:** Escalar Aegis desde equipos individuales hasta familias, laboratorios universitarios y pequeñas empresas sin perder el modelo 100% libre, privado y ligero.

- [ ] **Consola central auto-hospedada opcional (100% Open Source):**
  - Permite supervisar múltiples equipos Linux, Windows y macOS desde un panel unificado sobre comunicación cifrada **mTLS**, con políticas centralizadas y cero dependencia de nubes propietarias.
- [ ] **Plugins detectores en WebAssembly (WASM):**
  - Arquitectura de extensiones comunitarias ejecutadas en sandbox WASM sin acceso directo al sistema de archivos ni a la memoria del host, permitiendo crear nuevos analizadores con seguridad garantizada.
- [ ] **Auditoría independiente externa y sello comunitario *"Zero-Telemetry Verified"*.**

---

## Cómo proponer cambios al roadmap

Las propuestas de nuevas funciones, integraciones o reglas se gestionan mediante *Issues* y *Discussions* en [github.com/jeremy-sud/antiviruslab](https://github.com/jeremy-sud/antiviruslab/issues). Consulta [CONTRIBUTING.md](CONTRIBUTING.md) y [docs/UI_DESIGN_PRINCIPLES.md](docs/UI_DESIGN_PRINCIPLES.md) antes de abrir un Pull Request.
