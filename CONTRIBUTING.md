# Guía de Contribución — Aegis EDR / AntivirusLab

¡Gracias por tu interés en contribuir a **Aegis EDR / AntivirusLab**! Este proyecto es software libre bajo licencia **Apache 2.0** y acepta aportes de código, reglas YARA-X, pruebas de robustez y documentación.

---

## 1. Entorno de desarrollo

Requisitos:
- Rust estable (`>= 1.85`, Edition 2024) con `rustfmt` y `clippy`.
- Compilador C (`gcc` o `clang`) para compilar `rusqlite` con feature `bundled`.

```bash
git clone https://github.com/jeremy-sud/antiviruslab.git
cd antiviruslab
cargo test --workspace
```

---

## 2. Reglas obligatorias de ingeniería

Todo Pull Request debe respetar las reglas definidas en [AGENTS.md](AGENTS.md):

1. **Separación modular estricta:** no mezcles lógica de análisis puro (`av-core`) con I/O de base de datos (`av-quarantine`), hooks del SO (`av-monitor`) o presentación CLI (`av-cli`).
2. **Cero `unsafe`, cero panics, cero placeholders:**
   - Prohibido `unsafe`, `.unwrap()`, `.expect()`, `panic!()`, `todo!()` y `unimplemented!()`.
   - Cualquier error de parseo o archivo corrupto debe devolverse como `Result<_, Error>` o registrarse como anomalía controlada.
3. **Documentación `///` obligatoria:** toda `struct`, `enum`, variante, campo público, trait y función pública debe incluir comentarios `///` explicando su contrato y complejidad algorítmica.
4. **Pruebas obligatorias para nuevos detectores:** incluye pruebas unitarias con:
   - El estándar inofensivo `EICAR` (cuando aplique).
   - Muestras sintéticas de alta entropía o cabeceras malformadas/truncadas.
   - Casos benignos para verificar ausencia de falsos positivos.
5. **Dependencias auditadas:** utiliza únicamente crates estables y auditados de crates.io.

---

## 3. Verificaciones obligatorias antes de abrir un PR

Ejecuta estos comandos localmente; la CI de GitHub bloqueará cualquier PR que no pase todos ellos:

```bash
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

---

## 4. Convención de commits y versionado

Utilizamos **Conventional Commits** y **Semantic Versioning 2.0.0**. Consulta [docs/VERSIONING.md](docs/VERSIONING.md) para los prefijos (`feat`, `fix`, `security`, `docs`, `test`, `refactor`, `ci`, `chore`).

Si tu cambio agrega una característica visible o corrige un error relevante, añade una entrada en la sección `[Unreleased]` de [CHANGELOG.md](CHANGELOG.md).

---

## 5. Contribución de reglas YARA-X (`rules/`) e interfaz (`av-ui`)

- **Reglas YARA-X:** sigue la guía detallada en [docs/WRITING_RULES.md](docs/WRITING_RULES.md) (estructura `rules/<familia>/<nombre>.yar`, metadatos obligatorios, `filesize` bounds, pruebas 0% falsos positivos y firmado `Ed25519`).
- **Interfaz de usuario (`av-ui`):** todo cambio visual o nuevo modo debe respetar [docs/UI_DESIGN_PRINCIPLES.md](docs/UI_DESIGN_PRINCIPLES.md) (cero jerga en pantalla principal, divulgación progresiva, cero `innerHTML` y compatibilidad estricta con CSP).
- Valida siempre ejecutando `cargo test --workspace` y `cargo run -p av-cli -- diagnose --json`.

---

## 6. Licencia de las contribuciones

Al enviar un Pull Request a este repositorio aceptas que tus contribuciones se licencien bajo la **Licencia Apache, Versión 2.0** ([LICENSE](LICENSE)), conforme a la Cláusula 5 de dicha licencia (*Submission of Contributions*).
