# Arquitectura Técnica — Aegis EDR / AntivirusLab

Este documento detalla la arquitectura modular, las decisiones de seguridad y el modelo de datos de **Aegis EDR (AntivirusLab)**.

---

## 1. Principios de diseño

1. **Separación modular estricta:** la lógica pura de análisis nunca se acopla a la interfaz de usuario, a bases de datos ni a llamadas específicas del sistema operativo.
2. **Zero-Trust Parsing:** todo archivo escaneado se considera potencialmente hostil o diseñado para explotar el propio motor antivirus. Por ello:
   - `unsafe_code = "forbid"` en todo el workspace.
   - `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, `clippy::panic = "deny"`.
   - Toda ruta de análisis devuelve `Result<_, EngineError>` o hallazgos estructurados.
3. **Defensa contra DoS y bombas de descompresión:** límites estrictos por tamaño de archivo, tamaño por miembro extraído, presupuesto total de extracción, conteo máximo de entradas, profundidad de anidamiento (`MAX_ARCHIVE_DEPTH = 3`) y timeout de ejecución YARA-X.
4. **Privacidad y soberanía:** operación 100% local sin telemetría externa ni envío de archivos a terceros.

---

## 2. Grafo de dependencias entre crates

```mermaid
flowchart TD
    CORE["av-core (motor puro sin estado)"]
    QUAR["av-quarantine (AEAD + SQLite WAL)"]
    MON["av-monitor (abstracción de watchers)"]
    CLI["av-cli (binario CLI)"]
    DAEMON["av-daemon (servicio asíncrono)"]
    UI["av-ui (interfaz local sencilla + protección automática)"]

    QUAR --> CORE
    CLI --> CORE
    CLI --> QUAR
    DAEMON --> CORE
    DAEMON --> QUAR
    DAEMON --> MON
    UI --> CORE
    UI --> QUAR
    UI --> MON
```

- `av-core` define el trait `HashReputationLookup`, manteniendo el núcleo libre de dependencias de base de datos.
- `av-quarantine` implementa `HashReputationLookup` sobre `QuarantineStore` (SQLite WAL), inyectándose en `ScanEngine::with_reputation(...)` desde `av-cli`, `av-daemon` y `av-ui`.

---

## 3. Pipeline de análisis en 4 capas (`av-core`)

### Capa 1 — Métricas en una pasada y reputación de hashes

`SinglePassAnalyzer` lee el flujo de entrada una única vez en bloques de 64 KiB (o sobre slice en memoria) para calcular simultáneamente:
- `SHA-256` (64 caracteres hexadecimales).
- `BLAKE3` (64 caracteres hexadecimales).
- Tamaño exacto en bytes.
- Entropía de Shannon $H = -\sum_{i=0}^{255} p_i \log_2(p_i)$ en el rango `[0.0, 8.0]`.

A continuación consulta `HashReputationLookup`:
- **`Allowlisted`:** cortocircuito inmediato con veredicto `Clean` (`score = 0`).
- **`Blocklisted`:** agrega el indicador `HASH_BLOCKLISTED` con peso `100` (prioridad sobre allowlist en caso de conflicto).
- **`Unknown`:** continúa hacia las capas 2, 3 y 4.

### Capa 2 — Firmas YARA-X

`YaraEngine` compila reglas `.yar`/`.yara` en un objeto inmutable `Arc<yara_x::Rules>` compartible entre hilos `rayon`/`tokio`. Cada escaneo crea un `yara_x::Scanner` aislado con `DEFAULT_YARA_TIMEOUT` (10 s) y mapea el metadato `severity` a pesos heurísticos:

| Severidad YARA (`meta.severity`) | Peso por defecto |
| :--- | :---: |
| `low` / `info` | `20` |
| `medium` / `moderate` | `45` |
| `high` (valor por defecto) | `75` |
| `critical` / `severe` | `100` |

### Capa 3 — Inspección estructural (`goblin`), scripts ofuscados y archivos comprimidos

#### Binarios `ELF`, `PE` y `Mach-O`
- Slicing defensivo con `usize::try_from` y `checked_add`: nunca se llama a helpers que alojen `virtual_size` controlado por el atacante.
- Anomalías detectadas:
  - `WritableExecutableSection` (`W+X` en sección ELF o PE): peso `45`.
  - `WritableExecutableSegment` (`PT_LOAD` en ELF o `LC_SEGMENT` en Mach-O con `W+X`): peso `45`.
  - `MalformedHeader` (firma mágica `\x7fELF`, `MZ`+`PE\0\0` o Mach-O truncada/corrupta): peso `35`.
  - `HighEntropyCodeSection` (sección ejecutable/código >= 256 B con entropía `> 7.4`): peso `30`.
  - `ExecutableStack` (`PT_GNU_STACK` con `PF_X`): peso `25`.
  - `SuspiciousPackerSection` (`UPX0`/`UPX1`, `__UPX`, `.themida`, `.vmp0`, `.aspack`, etc.): peso `25`.
  - `SuspiciousOverlay` (PE con >= 1024 B no referenciados tras última sección y entropía `> 7.4`, excluyendo firma Authenticode válida): peso `25`.
  - `InvalidDigitalSignature` (tabla `IMAGE_DIRECTORY_ENTRY_SECURITY` corrupta o PKCS#7/X.509 inválido): peso `25`.
  - `CorruptRichHeader` (checksum XOR del MSVC *Rich Header* manipulado): peso `20`.
  - `SuspiciousTimestamp` (`TimeDateStamp` PE fuera de rango plausible, excluyendo `0` de builds reproducibles): peso `15`.
  - `SectionOutOfBounds` (offset + tamaño excede el archivo): peso `25`.
  - `SuspiciousImport` (APIs de inyección como `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, `ptrace`, `memfd_create`, `task_for_pid`, `mach_vm_write`): peso proporcional acotado (`15..=45`).
- **Calibración por editores confiables (`TrustedSignerLookup`):** cuando un PE contiene una cadena X.509 válida cuya huella `SHA-256` está registrada en `trusted_signers`, los pesos puramente heurísticos se atenúan al 50% (sin anular nunca blocklist Capa 1 ni coincidencias YARA-X).

#### Scripts ofuscados (`av-core::scripts`)
- Analiza flujos UTF-8 imprimibles (<= 2 MiB) para PowerShell, Bash/sh, Python y JS detectando `-EncodedCommand`, *download-and-execute cradles*, ofuscación por *backticks*, `eval`/`exec`+Base64 y tokens opacos de alta entropía.
- Decodifica payloads Base64 (UTF-8 y UTF-16LE de PowerShell) de forma acotada (hasta 4 payloads de 64 KiB) y los re-evalúa automáticamente contra Capa 2 YARA-X.

#### Archivos comprimidos (`ZIP`, `TAR`, `GZ`, `XZ`, `BZ2`, `7z`)
- Detección por números mágicos (`PK\x03\x04`, `\x1f\x8b`, `ustar`, `\xfd7zXZ\x00`, `BZh`, `7z\xbc\xaf\x27\x1c`) usando codecs 100% Rust puro.
- Profundidad máxima estricta: `MAX_ARCHIVE_DEPTH = 3` y límite de memoria de diccionario de `64 MiB` para LZMA2/XZ/7z.
- Lectura acotada mediante `std::io::Read::take(budget + 1)` con topes por entrada (`32 MiB`), acumulado (`64 MiB`) y cantidad de entradas (`256`).
- Si un archivo dispara un límite anti-DoS, el extractor detiene la expansión sin fallo fatal y emite `ARCHIVE_RESOURCE_LIMIT` (peso `40`, marcando el contenedor como `Suspicious`).
- Cada miembro extraído pasa recursivamente por las capas 1–3 conservando su ruta virtual (`outer.zip!inner.zip!payload`).

### Capa 4 — Scoring heurístico y veredicto

Los pesos de todos los indicadores se suman con aritmética saturada acotada a `[0, 100]`:

| Rango de puntaje | Veredicto |
| :---: | :--- |
| `0 .. 29` | `Clean` |
| `30 .. 69` | `Suspicious` |
| `70 .. 100` | `Malicious` |

---

## 4. Bóveda de cuarentena y persistencia (`av-quarantine`)

### Estructura en disco

```text
quarantine/
├── master.key          # Clave simétrica de 256 bits (permisos 0o600 en Unix)
├── catalog.db          # Base de datos SQLite en modo WAL (+ -wal / -shm)
└── blobs/
    └── <uuid>.qbin     # Ciphertext ChaCha20-Poly1305 + tag Poly1305 (0o600)
```

### Garantías criptográficas

- **Algoritmo:** `ChaCha20-Poly1305` (RFC 8439) puro en Rust.
- **Nonce:** 96 bits generados desde `OsRng` por cada archivo aislado.
- **AAD (Additional Authenticated Data):** `aegis-edr-quarantine-v1:<uuid>:<sha256>`. Impide renombrar o intercambiar blobs cifrados entre registros distintos del catálogo.
- **Gestión de clave:** almacenada en memoria dentro de `zeroize::Zeroizing<[u8; 32]>` para borrado automático al liberar.
- **Aislamiento atómico:** el archivo original solo se elimina después de escribir y sincronizar (`sync_all`) el blob cifrado y confirmar la inserción en SQLite; ante cualquier error intermedio se revierte el blob.
- **Restauración verificada:** descifra validando la etiqueta Poly1305, recalcula `SHA-256` del texto plano, impide sobreescribir archivos existentes salvo `--force`, sincroniza a disco y sobreescribe en ceros el blob retirado.

### Esquema SQLite (`WAL`, `synchronous = FULL`, `foreign_keys = ON`)

- `quarantine_entries`: inventario y ciclo de vida (`quarantined`, `restored`, `deleted`), rutas, hashes `SHA-256`/`BLAKE3`, veredicto, puntaje, `nonce_hex` y marcas temporales UTC RFC 3339.
- `hash_reputation`: tabla indexada de hashes confiables (`allow`) y maliciosos (`block`) para Capa 1.
- `trusted_signers`: huellas `SHA-256` de certificados X.509 de editores confiables para calibración Authenticode.
- `scan_telemetry`: bitácora persistente de veredictos, puntajes e indicadores serializados en JSON.
- `edr_alerts`: bitácora persistente de alertas conductuales EDR (`rule_id`, severidad, árbol `pid`/`ppid`/`comm`, `cmdline`, red y archivo correlacionado).
- `schema_migrations` + `PRAGMA user_version`: motor transaccional de migraciones automáticas (`CURRENT_SQLITE_SCHEMA_VERSION = 2`) con índices compuestos de producción y rechazo de downgrades inseguros (`SchemaVersionUnsupported`).
- **Paquetes forenses cifrados (`AEGISFR1`):** `export_forensic_bundle` serializa cuarentena, telemetría, alertas EDR y editores confiables en un sobre `AEGISFR1 || nonce(12B) || ciphertext+tag` bajo `ChaCha20-Poly1305` (`0o600` / NTFS DACL exclusivo).

---

## 5. Modelo de concurrencia, caché y tiempo real (`rayon`, `tokio`, `fanotify`)

- **Escaneo bajo demanda (`av-cli`):** `WalkDir` recolecta archivos regulares (sin seguir enlaces simbólicos para evitar ciclos) y `rayon::par_iter()` ejecuta el pipeline en paralelo sobre la misma instancia inmutable de `ScanEngine`.
- **Caché LRU de veredictos (`av-core::VerdictCache`):** acelera accesos repetidos sobre archivos inmutables usando una clave `(path, size, mtime, dev, inode, generation)` en $O(\log C)$. Cualquier recarga de reglas (`SIGHUP`) incrementa `generation` y limpia el caché instantáneamente.
- **Feeds firmados `Ed25519` (`av-core::feed`):** los paquetes de reglas incluyen `manifest.json` firmado con `Ed25519` (`verify_strict`), verificando digests `SHA-256`, ausencia de archivos no declarados y precompilación en directorio staging antes de ejecutar el intercambio atómico con rollback.
- **Monitor Linux `fanotify` (`av-monitor::FanotifyFileMonitor`):** implementado sin `unsafe` mediante `nix::sys::fanotify` + `nix::poll` con dos modos (`observe` sobre `FAN_CLOSE_WRITE` y `enforce` preventivo sobre `FAN_OPEN_PERM`). Ignora eventos del propio PID y prefijos excluidos devolviendo `FAN_ALLOW` de inmediato para prevenir *deadlocks* del kernel, con fallback automático a `PollingFileMonitor` en entornos sin `CAP_SYS_ADMIN`.
- **Telemetría de procesos y correlación EDR (`av-monitor::process` + `av-daemon::correlation`):** `LinuxProcfsProcessMonitor` (con catálogo de hooks CO-RE eBPF y fallback automático `Auto`) alimenta un `CorrelationEngine` con ventana deslizante acotada (6 reglas conductuales cruzando árbol de procesos, `memfd:`, `ptrace`, red y escrituras recientes en `/tmp`/`/var/tmp`/`/dev/shm`).
- **SIEM y métricas (`av-daemon::siem`):** exportación nativa a **Elastic Common Schema 8.11** (NDJSON), **Syslog RFC 5424** (UDP) y endpoint HTTP loopback opcional **Prometheus `/metrics`** + `/healthz`.
- **Servicio continuo (`av-daemon`):** configurable mediante `deploy/aegis.toml` y unidad endurecida `deploy/aegis-edr.service` en Linux (`SIGHUP` para recarga en caliente), o mediante `deploy/windows/aegis-windows.toml`, `WindowsServiceSpec` (Windows SCM) e instalador WiX v4 (`deploy/windows/aegis-edr.wxs`) en Windows.
- **Backend Windows `ETW` / `AMSI` (`av-monitor::windows` + `av-daemon`):** catálogo oficial `ETW_PROVIDER_SPECS`, normalización de eventos JSON ETW, contrato `AmsiScanRequest` / `AmsiResult` (`0`, `1`, `16384`, `32768`) con decodificación acotada UTF-16LE/UTF-8 (`4 MiB`), y puente directo `DaemonService::inspect_amsi_request` / `amsi_callback` hacia el pipeline de 4 capas.
- **Endurecimiento multiplataforma de bóveda (`av-quarantine::acl`):** aplica `0o700`/`0o600` en Unix y DACLs NTFS exclusivas sin herencia (`%SystemRoot%\System32\icacls.exe /inheritance:r` para `SYSTEM`, `Administrators` y propietario) en Windows sobre `master.key`, `blobs/` y paquetes `.aegis`.

---

## 6. Consola Web Local y Modelo de Seguridad (`av-ui`)

Para preservar la separación modular estricta (`AGENTS.md` Sección 3) y evitar dependencias externas pesadas (Node.js, Electron, WebKit o CDNs), la interfaz gráfica se implementa en el crate dedicado `crates/av-ui/`:

- **Autocontenida y 100% Rust seguro:** servidor HTTP/1.1 asíncrono sobre `tokio::net::TcpListener` con `#![forbid(unsafe_code)]`; `index.html`, `styles.css` y `app.js` se incrustan en tiempo de compilación vía `include_str!`.
- **Aislamiento de red por defecto:** `UiConfig::validate()` rechaza cualquier dirección no-loopback (`UiError::NonLoopbackForbidden`) salvo que se pase explícitamente `--allow-remote`.
- **Protección anti-CSRF y DNS-rebinding:** al arrancar, `UiState` genera un token de sesión CSPRNG de 256 bits (`getrandom`) inyectado en `<meta name="aegis-token">` y validado en tiempo constante (`constant_time_eq`) mediante la cabecera `X-Aegis-Token` en todos los endpoints mutantes (`POST`, `PUT`, `PATCH`, `DELETE`).
- **Cabeceras endurecidas y anti-XSS:** cada respuesta incluye `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` y `Cache-Control: no-store`. El cliente JS construye el DOM exclusivamente mediante `createElement` y `textContent` (cero `innerHTML` sobre datos dinámicos).
- **Protección automática y bajo consumo (`ProtectionController` + `compact_storage`):** arranca automáticamente con vigilancia en tiempo real sobre las carpetas del usuario mediante `av-monitor` (`fanotify` con fallback ligero a polling de `2.5 s`) y cuarentena automática de amenazas. Usa topes conservadores (`32 MiB` por archivo y caché LRU de `512` entradas), reporta RAM real (`/proc/self/status`) y tamaño en disco, y compacta periódicamente SQLite WAL + `VACUUM` para mantener mínimo el uso de espacio.
- **Límites anti-DoS HTTP:** cabeceras acotadas a `16 KiB` (`MAX_HEADER_BYTES`), cuerpos JSON acotados a `1 MiB` (`MAX_BODY_BYTES`, rechazando excesos con `413 Payload Too Large`) y timeout de lectura de `10 s` (`READ_TIMEOUT`). Todas las operaciones de escaneo, SQLite y criptografía AEAD corren fuera del hilo reactor en `tokio::task::spawn_blocking`.
