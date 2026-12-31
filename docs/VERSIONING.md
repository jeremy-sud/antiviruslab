# Política de Versionado y Releases — Aegis EDR / AntivirusLab

**Aegis EDR (AntivirusLab)** sigue estrictamente **[Semantic Versioning 2.0.0 (SemVer)](https://semver.org/)** combinado con **[Conventional Commits 1.0.0](https://www.conventionalcommits.org/)** y **[Keep a Changelog 1.1.0](https://keepachangelog.com/)**.

---

## 1. Formato de versión (`MAJOR.MINOR.PATCH`)

Cada versión publicada tiene el formato `vMAJOR.MINOR.PATCH` (por ejemplo, `v0.1.0`, `v1.2.3`):

- **`MAJOR` (`X.0.0`):** cambios incompatibles en las APIs públicas de `av-core`/`av-quarantine`, en la interfaz CLI (`av-cli`), en el formato JSON de salida o cambios disruptivos en el formato de la bóveda de cuarentena.
- **`MINOR` (`0.Y.0`):** nuevas capacidades retrocompatibles (nuevos backends de monitoreo, nuevos analizadores binarios, nuevos subcomandos o campos aditivos en JSON/SQLite).
- **`PATCH` (`0.0.Z`):** correcciones de errores, parches de seguridad, mejoras de rendimiento, ajustes heurísticos para reducir falsos positivos o nuevas reglas YARA-X sin romper contratos.

### Fase `0.x.y` (Desarrollo inicial previo a `1.0.0`)

Mientras la versión principal sea `0`:
- Los incrementos `MINOR` (`0.1.0` → `0.2.0`) pueden introducir ajustes de API o esquema documentados explícitamente en `CHANGELOG.md`.
- Los incrementos `PATCH` (`0.1.0` → `0.1.1`) están reservados exclusivamente para correcciones, endurecimiento de seguridad y actualizaciones de reglas/documentación retrocompatibles.

### Pre-releases

Cuando se publiquen candidatos previos a un hito mayor o menor, se emplean sufijos SemVer estándar:
- `v0.2.0-alpha.1` — integración temprana experimental.
- `v0.2.0-beta.1` — funcionalidades completas en etapa de pruebas.
- `v0.2.0-rc.1` — *Release Candidate* congelado para validación final.

---

## 2. Versionado sincronizado del workspace (*Lockstep Versioning*)

Todos los crates del workspace (`av-core`, `av-quarantine`, `av-monitor`, `av-daemon`, `av-cli`) heredan una única fuente de verdad desde `[workspace.package].version` en `Cargo.toml`.

Esto garantiza que:
- Los contratos internos entre `av-core`, `av-quarantine` y `av-cli`/`av-daemon` siempre coincidan.
- Cualquier etiqueta Git `vX.Y.Z` identifica de manera unívoca el estado completo del motor, las reglas base y las herramientas CLI/daemon.

---

## 3. Convención de commits (*Conventional Commits*)

Todos los commits en `main` deben seguir el formato:

```text
<tipo>(<alcance opcional>): <descripción concisa en imperativo>

[cuerpo opcional explicando el porqué]

[pie opcional: BREAKING CHANGE: ... / Refs: #123]
```

| Tipo | Impacto SemVer | Uso |
| :--- | :---: | :--- |
| `feat` | `MINOR` | Nueva funcionalidad en motor, cuarentena, monitor, daemon o CLI. |
| `fix` | `PATCH` | Corrección de bug o falso positivo/negativo. |
| `security` | `PATCH` | Endurecimiento criptográfico, mitigación anti-DoS o parche CVE. |
| `perf` | `PATCH` | Optimización de rendimiento o memoria sin cambiar API. |
| `docs` | — | Cambios en documentación (`README`, `ROADMAP`, `docs/`, doc comments). |
| `test` | — | Nuevas pruebas unitarias, de integración o corpus sintético. |
| `ci` / `build` / `chore` | — | Workflows CI, dependencias, scripts o mantenimiento. |
| `refactor` | — | Refactorización interna sin cambio de comportamiento observable. |
| `!` o `BREAKING CHANGE:` | `MAJOR` | Cambio incompatible en API pública, CLI o formato persistido. |

Ejemplos:
- `feat(av-monitor): add Linux fanotify on-access watcher`
- `fix(av-core): guard PE section slicing against malformed raw offset`
- `security(av-quarantine): bind archive entry UUID into AEAD AAD`

---

## 4. Compatibilidad de esquemas y formatos

1. **Salida JSON de `av-cli`:** agregar nuevos campos a objetos JSON se considera cambio retrocompatible (`MINOR`). Eliminar o renombrar campos existentes requiere incremento `MAJOR` (a partir de `v1.0.0`).
2. **Catálogo SQLite WAL (`catalog.db`):** los cambios de esquema deben aplicarse mediante migraciones idempotentes hacia adelante sin pérdida de registros históricos de cuarentena.
3. **Bóveda cifrada (`blobs/*.qbin`):** el prefijo de dominio AAD (`aegis-edr-quarantine-v1:`) versiona el sobre criptográfico; cualquier futuro formato `v2` mantendrá capacidad de descifrado para muestras `v1`.

---

## 5. Flujo oficial de publicación (Release Checklist)

Antes de etiquetar una nueva versión `vX.Y.Z`:

1. Verificar que el árbol de trabajo esté limpio y actualizado con `origin/main`.
2. Actualizar `[workspace.package].version` en `Cargo.toml` y sincronizar `Cargo.lock` con `cargo check --workspace`.
3. Mover las entradas de `[Unreleased]` a `[X.Y.Z] - YYYY-MM-DD` en `CHANGELOG.md` y actualizar los enlaces de comparación al final del archivo.
4. Actualizar el estado de hitos en `ROADMAP.md` y el badge de versión en `README.md`.
5. Ejecutar la batería completa de verificación local:
   ```bash
   cargo fmt --all -- --check
   cargo test --workspace
   cargo clippy --workspace --all-targets -- -D warnings
   ```
6. Crear el commit de release y una etiqueta Git anotada:
   ```bash
   git commit -m "chore(release): prepare vX.Y.Z"
   git tag -a vX.Y.Z -m "Release vX.Y.Z"
   git push origin main --follow-tags
   ```
7. Publicar el Release en GitHub adjuntando notas desde `CHANGELOG.md` y hashes `SHA-256` de los binarios compilados.
