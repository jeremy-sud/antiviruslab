# Garantía de Estabilidad de API, CLI JSON y Migraciones SQLite (`1.x` LTS)

A partir de **`v1.0.0`**, **Aegis EDR / AntivirusLab** ofrece compatibilidad estricta bajo [Semantic Versioning 2.0.0](VERSIONING.md) a lo largo de toda la serie **`1.x`**.

---

## 1. Estabilidad de crates Rust (`av-core` y `av-quarantine`)

### `av-core` (`CORE_API_VERSION = "1.0.0"`)
- **Superficie estable:** `ScanEngine`, `ScanConfig`, `ScanReport`, `DirectoryScanSummary`, `Verdict`, `Indicator`, `IndicatorSource`, `SinglePassAnalyzer`, `FileMetrics`, `YaraEngine`, `YaraMatch`, `RuleSeverity`, `VerdictCache`, `CacheStats`, `FileFingerprint`, `HashReputationLookup`, `HashReputation`, `TrustedSignerLookup`, `DigitalSignatureInfo`, `BinaryReport`, `ScriptReport`, `ArchiveLimits`, `MAX_ARCHIVE_DEPTH` y el módulo `feed` (`Ed25519`).
- **Compromisos `1.x`:**
  - Ninguna firma pública ni tipo reexportado en la raíz de `av-core` se eliminará o romperá en versiones `1.y.z`.
  - Nuevos campos JSON en `ScanReport` y `DirectoryScanSummary` serán siempre aditivos y llevarán valores por defecto (`#[serde(default)]`) para deserializar reportes de versiones anteriores (`0.x` y `1.x`).
  - La prueba de contrato [api_stability_v1.rs](../crates/av-core/tests/api_stability_v1.rs) se ejecuta en CI en cada commit para bloquear regresiones accidentales.

### `av-quarantine` (`QUARANTINE_API_VERSION = "1.0.0"`)
- **Superficie estable:** `QuarantineManager`, `QuarantineStore`, `QuarantineRecord`, `QuarantineStatus`, `RestoreResult`, `StorageCompactionSummary`, `VaultKey`, `EncryptedBlob`, `ForensicBundle`, `ForensicExportSummary`, `VaultAclMode`, `SchemaMigrationRecord` y `CURRENT_SQLITE_SCHEMA_VERSION`.
- **Formato criptográfico en disco:**
  - Blobs de cuarentena (`blobs/<uuid>.qbin`): `ChaCha20-Poly1305` (RFC 8439), nonce de 96 bits, AAD `aegis-edr-quarantine-v1:<uuid>:<sha256>`.
  - Paquetes forenses (`.aegis`): `AEGISFR1 (8 B) || nonce (12 B) || ciphertext+tag`, AAD `aegis-edr-forensic-bundle-v1`, `schema_version = 1`.
  - Ningún cambio en `1.x` romperá el descifrado de blobs o paquetes forenses creados en `0.x` o `1.x`.

---

## 2. Esquema JSON versionado en `av-cli --json`

Todas las salidas de `av-cli --json` incluyen explícitamente el campo de nivel superior:

```json
{
  "schema_version": 1
}
```

- **Regla de evolución:** dentro de `schema_version = 1` solo se permiten adiciones de campos opcionales; nunca se renombrarán ni eliminarán claves existentes ni cambiarán los códigos de salida (`0` = limpio/sospechoso, `1` = error, `2` = amenaza maliciosa).
- **Verificación continua:** la prueba de integración `cli_v1_json_schema_version_and_sqlite_migration_contract` en [integration.rs](../crates/av-cli/tests/integration.rs) valida `schema_version = 1` y `sqlite_schema_version = 2`.

---

## 3. Migraciones automáticas garantizadas en SQLite WAL

`QuarantineStore::open` ejecuta automáticamente migraciones transaccionales (`BEGIN IMMEDIATE ... COMMIT`) controladas por `PRAGMA user_version` y auditadas en la tabla `schema_migrations`:

| Versión (`user_version`) | Nombre | Garantía |
| :---: | :--- | :--- |
| `1` | `001_initial_tables` | Idempotente sobre bases `v0.1.0`–`v0.6.0` (`user_version = 0`): preserva el 100% de cuarentena, hashes Capa 1, editores confiables, telemetría y alertas EDR existentes. |
| `2` | `002_v1_lts_composite_indices` | Añade índices compuestos de producción (`idx_quarantine_status_date`, `idx_telemetry_verdict_id`, `idx_edr_alerts_severity_obs`) sin bloqueo destructivo. |

- **Protección contra downgrade inseguro:** si un binario antiguo intenta abrir una base con `PRAGMA user_version > CURRENT_SQLITE_SCHEMA_VERSION`, `QuarantineStore::open` rechaza la apertura con `QuarantineError::SchemaVersionUnsupported` sin modificar la base de datos.
