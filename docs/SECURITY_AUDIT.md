# Informe de Auditoría de Seguridad Pre-LTS — Aegis EDR `v1.0.0`

**Fecha de auditoría:** 2026-12-31  
**Alcance:** Parser binario (`av-core::binary`, `av-core::signature`), extractor recursivo de archivos (`av-core::archive`), analizador de scripts (`av-core::scripts`), actualización de firmas `Ed25519` (`av-core::feed`), bóveda criptográfica y SQLite WAL (`av-quarantine`) y servidor web local (`av-ui`).  
**Metodología:** Revisión estática línea por línea, endurecimiento por compilador (`#![forbid(unsafe_code)]`, `clippy -D warnings`, `unwrap`/`expect`/`panic` prohibidos), fuzzing adversario determinista (`crates/av-core/tests/adversarial_fuzz.rs`) y 4 targets `cargo-fuzz` en `fuzz/`.

---

## 1. Hallazgos identificados y remediados antes de `v1.0.0`

| ID | Severidad | Componente | Descripción del hallazgo | Remediación aplicada y prueba de regresión |
| :---: | :---: | :--- | :--- | :--- |
| **`AUDIT-001`** | Media | `av-quarantine::manager` (`restore`) | Al restaurar con `force = false`, la comprobación `target_path.exists()` seguida de `OpenOptions::create(true).truncate(true)` abría una ventana TOCTOU susceptible a reemplazo de archivo o symlink durante la ventana de descifrado. | Sustituido por `OpenOptions::new().write(true).create_new(true)` (`O_CREAT \| O_EXCL` / `CREATE_NEW` atómico a nivel de kernel), traduciendo `ErrorKind::AlreadyExists` a `QuarantineError::DestinationExists`. Verificado en `audit_rejects_vault_filename_path_traversal_and_toctou_overwrite`. |
| **`AUDIT-002`** | Media | `av-quarantine::manager` (`restore`, `secure_delete`) | Una fila alterada maliciosamente en `catalog.db` (`vault_filename = "../../..."`) podría inducir lectura o sobreescritura/borrado fuera de `blobs/`. | Se añadió validación estricta `safe_blob_path` exigiendo nombre simple terminado en `.qbin`, prohibiendo `/`, `\`, `..` y bytes `\0` antes de unir a `blobs_dir`. Verificado en `audit_rejects_vault_filename_path_traversal_and_toctou_overwrite`. |
| **`AUDIT-003`** | Media | `av-core::archive` (`ZIP`, `TAR`, `7z`) | Un contenedor adversario con cientos de miles de entradas de directorio vacías podía iterar indefinidamente sin consumir `max_entries` (que solo contaba archivos extraídos), creando un vector de DoS por CPU. | Se impuso un límite estricto de cabeceras inspeccionadas por nivel (`max_headers_per_level = max(max_entries * 8, 64)`) en `extract_zip`, `extract_tar` y `extract_sevenz`, disparando `limit_triggered = true`. Verificado en `audit_halts_empty_directory_header_flood_zip_dos`. |
| **`AUDIT-004`** | Media | `av-quarantine::acl` (`Windows`) | Los permisos `0o600`/`0o700` solo se aplicaban en Unix; en Windows `master.key` y `blobs/` heredaban ACLs permisivas del directorio padre. | Implementado `av-quarantine::acl` invocando `%SystemRoot%\System32\icacls.exe /inheritance:r` (ruta absoluta, nunca `PATH`) otorgando control exclusivo a `SYSTEM`, `Administrators` y el usuario propietario. Verificado en `acl::tests`. |

**Estado final de hallazgos abiertos:** `0` críticos, `0` altos, `0` medios, `0` bajos.

---

## 2. Invariantes de seguridad verificadas por subsistema

### A. Parser binario (`ELF`, `PE`, `Mach-O` y Authenticode PKCS#7/X.509)
- **Aritmética segura y slicing acotado:** todas las secciones utilizan `usize::try_from` y `checked_add` sobre el buffer real en disco; nunca se asigna memoria en función de `virtual_size` ni offsets controlados por el atacante.
- **Authenticode defensivo (`av-core::signature`):** valida offsets de archivo `>= 0x40`, `dwLength`, revisión `WIN_CERTIFICATE`, estructura ASN.1/DER PKCS#7 `SignedData` y limita la extracción a `MAX_CERTS_PER_SIGNATURE = 16` certificados por binario.
- **Sin falsos positivos por colisión mágica:** el número mágico `0xCAFEBABE` diferencia archivos `.class` de Java (`nfat_arch >= 32`) frente a ejecutables Universal Fat `Mach-O`.
- **Resiliencia:** cabeceras truncadas o corruptas emiten `BinaryAnomalyKind::MalformedHeader` sin provocar panics.

### B. Extractor recursivo de archivos (`ZIP`, `TAR`, `GZ`, `XZ`, `BZ2`, `7z`)
- **Profundidad máxima infranqueable:** `MAX_ARCHIVE_DEPTH = 3`, rechazada en validación de configuración y reforzada en tiempo de ejecución.
- **Cuotas anti-zip-bomb y anti-OOM:**
  - Lectura acotada vía `Read::take(budget + 1)` (`32 MiB` por entrada, `64 MiB` acumulado, `256` archivos máximo).
  - Tope de cabecera por nivel (`AUDIT-003`) contra bombas de directorios vacíos.
  - Límite de diccionario de `64 MiB` (`DECODER_MEMORY_LIMIT_KB = 65536`) en decoders LZMA2/XZ y `7z`.
  - Codecs 100% Rust puro (cero dependencias C/C++ nativas vulnerables a corrupción de memoria).

### C. Bóveda criptográfica AEAD y SQLite WAL (`av-quarantine`)
- **Cifrado autenticado:** `ChaCha20-Poly1305` (RFC 8439) con nonce aleatorio de 96 bits (`OsRng`) por muestra y por paquete forense `.aegis`.
- **Vinculación criptográfica de metadatos (AAD):**
  - Cuarentena: `aegis-edr-quarantine-v1:<uuid>:<sha256>` (impide intercambiar blobs entre registros).
  - Forense: `aegis-edr-forensic-bundle-v1` + encabezado mágico `AEGISFR1`.
- **Protección de claves en memoria y disco:** `VaultKey` encapsulado en `zeroize::Zeroizing<[u8; 32]>`, permisos `0o600`/`0o700` en Unix y DACLs NTFS exclusivas en Windows.
- **Integridad y durabilidad SQLite:** modo `WAL`, `synchronous = FULL`, `foreign_keys = ON`, consultas 100% parametrizadas (inmunes a inyección SQL), migraciones transaccionales versionadas (`PRAGMA user_version`) y rechazo de downgrades inseguros.

### D. Actualización de firmas (`Ed25519`) y consola local (`av-ui`)
- **Feeds firmados (`av-core::feed`):** verificación estricta `Ed25519::verify_strict` con separación de dominio (`aegis-edr-rule-feed-v1`), rechazo de *path traversal*, rechazo de archivos `.yar` no declarados en `manifest.json`, precompilación en staging y rollback automático.
- **Consola web local (`av-ui`):** enlace exclusivamente a `127.0.0.1` por defecto, token CSPRNG de 256 bits (`X-Aegis-Token`) comparado en tiempo constante (`constant_time_eq`), CSP estricta (`script-src 'self'`, `frame-ancestors 'none'`), construcción DOM exclusivamente con `createElement`/`textContent` (anti-XSS) y límites HTTP (`16 KiB` cabeceras, `1 MiB` cuerpo, `10 s` timeout).

---

## 3. Cobertura de fuzzing y verificación continua

- **Suite adversaria determinista en CI:** `crates/av-core/tests/adversarial_fuzz.rs` muta semillas reales `ELF`, `PE`, `Mach-O`, `ZIP`, `XZ`, `7z`, Authenticode y scripts ofuscados validando cero panics en cada ejecución de `cargo test --workspace`.
- **Fuzzing continuo (`cargo-fuzz`):** 4 targets dedicados en [fuzz/fuzz_targets/](../fuzz/fuzz_targets) (`fuzz_binary`, `fuzz_archive`, `fuzz_script`, `fuzz_pipeline`).
- **Compilación endurecida global:** `unsafe_code = "forbid"`, `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, `clippy::panic = "deny"`.
