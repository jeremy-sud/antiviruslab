# Aegis EDR / AntivirusLab

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-Edition%202024-orange.svg)](https://www.rust-lang.org/)
[![Version](https://img.shields.io/badge/version-v1.2.0%20LTS-brightgreen.svg)](CHANGELOG.md)
[![CI](https://github.com/jeremy-sud/antiviruslab/actions/workflows/ci.yml/badge.svg)](https://github.com/jeremy-sud/antiviruslab/actions/workflows/ci.yml)

**Aegis EDR (AntivirusLab)** es un motor Antivirus y EDR **100% libre y de código abierto** bajo licencia **Apache 2.0**, escrito íntegramente en **Rust (Edition 2024)** con enfoque *Zero-Trust Parsing*, seguridad de memoria (`unsafe_code = "forbid"`), alta velocidad paralela y cero dependencias propietarias.

> ¿Curiosidad por cómo y por qué nació este antivirus? Lee nuestra historia y manifiesto en [**docs/STORY.md**](docs/STORY.md), o empieza directamente con la [**Guía de Usuario**](docs/USER_GUIDE.md).

Diseñado con prioridad en **Linux** y arquitectura modular extensible a **Windows**, Aegis combina firmas nativas `yara-x`, análisis criptográfico y de entropía en una sola pasada, inspección estructural de binarios `ELF`/`PE`/`Mach-O`, descompresión recursiva protegida contra *zip bombs*, bóveda de cuarentena cifrada con `ChaCha20-Poly1305` y catálogo local persistente en SQLite modo `WAL`.

---

## Descargar e Instalar (Para cualquier usuario)

No necesitas compilar código ni instalar Rust. Descarga el paquete para tu sistema operativo desde [**GitHub Releases (última versión)**](https://github.com/jeremy-sud/antiviruslab/releases/latest):

| Sistema Operativo | Enlace directo (`v1.2.0` LTS) | Cómo instalar |
| :--- | :--- | :--- |
| **Windows 10 / 11 (64 bits)** | [Descargar instalador `.msi`](https://github.com/jeremy-sud/antiviruslab/releases/download/v1.2.0/aegis-edr-v1.2.0-x86_64-windows.msi) · [Portátil `.zip`](https://github.com/jeremy-sud/antiviruslab/releases/download/v1.2.0/aegis-edr-v1.2.0-x86_64-pc-windows-msvc.zip) | Haz doble clic en el `.msi` y sigue el asistente. |
| **Ubuntu / Debian / Linux Mint** | [Descargar paquete `.deb`](https://github.com/jeremy-sud/antiviruslab/releases/download/v1.2.0/aegis-edr_1.2.0_amd64.deb) | `sudo apt install ./aegis-edr_1.2.0_amd64.deb` |
| **Fedora / RHEL / Rocky** | [Descargar paquete `.rpm`](https://github.com/jeremy-sud/antiviruslab/releases/download/v1.2.0/aegis-edr-1.2.0-1.x86_64.rpm) | `sudo dnf install ./aegis-edr-1.2.0-1.x86_64.rpm` |
| **Cualquier Linux (`x86_64` estático)** | [Descargar `.tar.gz` (`musl`)](https://github.com/jeremy-sud/antiviruslab/releases/download/v1.2.0/aegis-edr-v1.2.0-x86_64-unknown-linux-musl.tar.gz) | Descomprime y ejecuta `./av-ui` |

> **Verificación de integridad:** todos los archivos incluyen checksums en [`SHA256SUMS.txt`](https://github.com/jeremy-sud/antiviruslab/releases/latest/download/SHA256SUMS.txt) y atestación criptográfica **SLSA Build Provenance**.

### Instalación rápida en 1 paso (verifica SHA-256 automáticamente)

**Linux (sin necesidad de `sudo`):**
```bash
curl -fsSL https://raw.githubusercontent.com/jeremy-sud/antiviruslab/main/scripts/install.sh | bash
```

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/jeremy-sud/antiviruslab/main/scripts/install.ps1 | iex
```

### Cómo empezar a usarlo
1. Abre **Aegis Antivirus** desde el menú de aplicaciones (o ejecuta `aegis-antivirus` en Linux / `av-ui` en terminal).
2. Abre `http://127.0.0.1:8787` en tu navegador: verás de inmediato **"Tu equipo está protegido"**, con la protección automática activa en segundo plano, consumo mínimo de RAM/espacio y botón de **Análisis rápido** en 1 clic.

---

## Características principales

- **Pipeline Defense in Depth (4 capas):**
  1. **Capa 1 — Reputación rápida de hashes:** cálculo simultáneo en una sola pasada de `SHA-256`, `BLAKE3` y entropía de Shannon (`O(n)` tiempo, `O(1)` memoria) + consulta a listas `allowlist`/`blocklist` en SQLite WAL.
  2. **Capa 2 — Motor de firmas `yara-x`:** compilación y evaluación nativa en Rust (sin bindings C heredados de `libyara`), segura entre hilos y protegida con timeout anti-DoS.
  3. **Capa 3 — Inspección estructural Zero-Trust (`goblin`), scripts ofuscados y archivos comprimidos:** análisis de cabeceras `ELF` (32/64), `PE` (32/64 con Authenticode X.509, *timestomping*, *overlays* y *Rich Header*) y `Mach-O` (32/64/Fat); de-ofuscación de scripts PowerShell/Bash/Python/JS (incluyendo decodificación UTF-16LE Base64 re-escaneada por YARA-X); y extracción recursiva 100% Rust puro (`ZIP`, `TAR`, `GZ`, `XZ`, `BZ2`, `7z`) con tope estricto de profundidad `3` y límites anti-zip-bomb/diccionario (`64 MiB`).
  4. **Capa 4 — Scoring heurístico ponderado:** correlación de indicadores en un puntaje normalizado `[0, 100]` con veredictos claros: `clean`, `suspicious` o `malicious`.
- **Cuarentena cifrada AEAD (`ChaCha20-Poly1305`):**
  - Nonce CSPRNG único de 96 bits por muestra aislada.
  - AAD (Additional Authenticated Data) vinculado al UUID del registro y su `SHA-256` original para impedir intercambio o manipulación de blobs.
  - Clave maestra de 256 bits protegida en memoria con `zeroize` y permisos `0o600` en disco.
  - Restauración verificada (tag Poly1305 + `SHA-256` + protección contra sobreescritura) y borrado seguro con sobreescritura en ceros.
- **Protección en tiempo real Linux (`fanotify`) y caché LRU:** intercepción *on-access* (`FAN_OPEN_PERM` en modo preventivo y `FAN_CLOSE_WRITE` en modo observación) con fallback automático sin privilegios a polling, caché LRU de veredictos por `mtime`/`inode` y recarga en caliente por `SIGHUP`.
- **Actualización de firmas verificada con `Ed25519`:** firma, verificación estricta y reemplazo atómico de bundles de reglas YARA-X con precompilación en staging y rollback automático.
- **Paralelismo y ejecución asíncrona:** `rayon` para escaneo recursivo paralelo en CLI y `tokio` para monitoreo continuo y cola de eventos en el daemon (`av-daemon`).
- **Telemetría EDR, correlación conductual y SIEM:** colector de procesos Linux (`/proc` sin privilegios + catálogo CO-RE eBPF), motor de correlación temporal (servidor web → shell, ejecución *fileless* `memfd:`, `ptrace`, drop+exec en `/tmp` y conexiones C2), exportación **ECS 8.11** / **Syslog RFC 5424**, métricas **Prometheus `/metrics`** y paquetes forenses cifrados con `ChaCha20-Poly1305`.
- **Interfaz Local Sencilla y Automática (`av-ui`):** aplicación web local 100% Rust puro (cero Node.js/Electron/CDNs), pensada para cualquier usuario sin tecnicismos: muestra el estado activo del antivirus, incluye modos en 1 clic (**Equilibrado**, **Modo Juego**, **Estricto**, **Ahorro Batería**), pausa temporal de 15 min con auto-reactivación, tema Claro/Oscuro/Sistema, idioma Español/English, autodiagnóstico en vivo, análisis programados y actualización verificada `Ed25519` manteniendo mínimo consumo de RAM y espacio.
- **Pack Comunitario de Firmas YARA-X (`rules/`):** 18 reglas calibradas con 0% falsos positivos cubriendo ransomware, webshells (PHP/JSP/ASPX), cryptominers (Stratum/XMRig), persistencia Linux, reverse shells multi-lenguaje, loaders `memfd` y evasión/AMSI-bypass/LOLBins en Windows.
- **Multiplataforma Linux y Windows + Distribución Reproducible:** backend Windows `ETW`/`AMSI` (inspección en memoria de scripts UTF-16LE/UTF-8), servicio nativo Windows SCM con ACLs NTFS exclusivas (`icacls /inheritance:r` equivalentes a `0o600`), empaquetado `.deb`/`.rpm`/estático `musl`/`.msi` (WiX v4) y releases firmados con `SHA256SUMS` + SLSA Provenance.
- **Observabilidad lista para SIEM:** salida `--json` limpia en `stdout` y logs estructurados JSON con `tracing` en `stderr`.
- **Garantías de robustez:** prohibido `unsafe`, `unwrap()`, `expect()` y `panic!()` en todo el workspace mediante lints de compilación.

---

## Arquitectura del pipeline

```mermaid
flowchart LR
    A["Archivo / Flujo de entrada"] --> B["Capa 1: SHA-256 + BLAKE3 + Entropía (1 pasada) + SQLite Allow/Block"]
    B -->|Allowlist| C["Clean (score 0)"]
    B -->|Blocklist / Unknown| D["Capa 2: Firmas YARA-X en memoria"]
    D --> E["Capa 3: Inspección ELF/PE (goblin) + Archivos ZIP/TAR/GZ (profundidad <= 3)"]
    E --> F["Capa 4: Score heurístico ponderado (0..100)"]
    F -->|0..29| G["Clean"]
    F -->|30..69| H["Suspicious"]
    F -->|70..100| I["Malicious -> Cuarentena AEAD opcional"]
```

---

## Estructura del workspace

| Ruta / Crate | Responsabilidad |
| :--- | :--- |
| [`crates/av-core`](crates/av-core) | Motor puro sin estado: `yara-x`, hashing `SHA-256`/`BLAKE3` + entropía de Shannon en una pasada, parser `ELF`/`PE` con `goblin`, descompresión acotada y pipeline paralelo con `rayon`. |
| [`crates/av-quarantine`](crates/av-quarantine) | Bóveda cifrada `ChaCha20-Poly1305`, clave maestra `zeroize`, catálogo SQLite `WAL` (`rusqlite` bundled), tabla de reputación Capa 1 y telemetría de escaneos. |
| [`crates/av-monitor`](crates/av-monitor) | Abstracciones de monitoreo de sistema de archivos en tiempo real (`FileMonitor`) y monitor asíncrono portable (`PollingFileMonitor`), listo para backends `fanotify`/`eBPF` y `ETW`/`AMSI`. |
| [`crates/av-daemon`](crates/av-daemon) | Servicio asíncrono en segundo plano (`tokio`), cola acotada de eventos, recarga incremental de reglas YARA-X, telemetría y auto-cuarentena opcional. |
| [`crates/av-cli`](crates/av-cli) | Interfaz de línea de comandos (`clap`) para escaneo bajo demanda, gestión de cuarentena y diagnóstico con soporte `--json`. |
| [`crates/av-ui`](crates/av-ui) | Interfaz web local sencilla, ligera y automática (`127.0.0.1:8787`) con protección en tiempo real integrada, análisis rápido en 1 clic, control de RAM/espacio y opciones avanzadas plegables. |
| [`rules/`](rules) | Reglas YARA-X (`.yar`) organizadas por familia y severidad (incluye [EICAR](rules/test/eicar.yar) e indicadores genéricos). |
| [`quarantine/`](quarantine) | Directorio aislado por defecto para blobs cifrados `.qbin` y catálogo SQLite WAL. |

Consulta la guía técnica detallada en [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Inicio rápido

### Requisitos previos

- **Rust >= 1.85** (Edition 2024; probado con Rust `1.101.0`) y `cargo`.
- Compilador C estándar (`gcc` o `clang`) únicamente para compilar el SQLite embebido (`rusqlite` feature `bundled`, sin librerías externas del sistema).

### Compilación y pruebas

```bash
git clone https://github.com/jeremy-sud/antiviruslab.git
cd antiviruslab

# Compilar todo el workspace
cargo build --workspace

# Ejecutar toda la suite de pruebas unitarias y de integración
cargo test --workspace

# Verificar formato y lints estrictos
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

---

## Uso de la CLI (`av-cli`)

### 1. Diagnóstico y autodiagnóstico del motor y bóveda

```bash
# Diagnóstico rápido de estado y versión
cargo run -p av-cli -- diagnose --json

# Autodiagnóstico completo en memoria (10 pruebas: EICAR, 0 FP, W+X ELF, scripts, anti-zip-bomb, AEAD y WAL)
cargo run -p av-cli -- diagnose --self-test --json
```

### 2. Escaneo de un archivo o directorio

```bash
# Salida legible para humanos
cargo run -p av-cli -- scan --rules rules ./mi-directorio

# Salida JSON estructurada (ideal para automatización / SIEM)
cargo run -p av-cli -- scan --rules rules --json ./mi-directorio

# Escaneo con aislamiento automático en cuarentena para amenazas maliciosas
cargo run -p av-cli -- scan --rules rules --quarantine --json ./mi-directorio
```

#### Códigos de salida de `av-cli`

| Código | Significado |
| :---: | :--- |
| `0` | Operación completada sin amenazas maliciosas (`clean` o únicamente `suspicious`). |
| `1` | Error operacional, de I/O, configuración o argumentos inválidos. |
| `2` | Se detectó al menos un archivo clasificado como `malicious`. |

#### Ejemplo de salida `--json` (`scan`)

```json
{
  "scanned_at": "2026-12-30T18:15:00Z",
  "rules_loaded": 3,
  "summary": {
    "root": "./samples",
    "files_scanned": 2,
    "clean_count": 1,
    "suspicious_count": 0,
    "malicious_count": 1,
    "error_count": 0,
    "reports": [
      {
        "target": "./samples/eicar.com",
        "verdict": "malicious",
        "score": 100,
        "metrics": {
          "size_bytes": 68,
          "sha256": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
          "shannon_entropy": 4.78
        }
      }
    ]
  },
  "quarantined": []
}
```

### 3. Gestión de cuarentena

```bash
# Listar muestras activas en cuarentena
cargo run -p av-cli -- quarantine list --json

# Listar historial completo (activas, restauradas y eliminadas)
cargo run -p av-cli -- quarantine list --all --json

# Restaurar una muestra a su ruta original (verifica AEAD + SHA-256)
cargo run -p av-cli -- quarantine restore <UUID> --json

# Restaurar a una ruta alternativa permitiendo sobreescritura
cargo run -p av-cli -- quarantine restore <UUID> --destination /ruta/segura --force --json

# Borrado seguro permanente (sobreescritura en ceros + unlink)
cargo run -p av-cli -- quarantine delete <UUID> --json
```

### 4. Gestión de reputación de hashes Capa 1 (`av-cli hash`)

```bash
# Agregar hashes a allowlist o blocklist en SQLite WAL
cargo run -p av-cli -- hash allow <SHA256_64HEX> --algorithm sha256 --reason "Binario firmado interno" --json
cargo run -p av-cli -- hash block <BLAKE3_64HEX> --algorithm blake3 --threat "Trojan.Custom" --json

# Listar, filtrar, eliminar o importar masivamente desde CSV o JSON
cargo run -p av-cli -- hash list --classification block --json
cargo run -p av-cli -- hash import ./reputation_feed.csv --json
cargo run -p av-cli -- hash remove <HASH_64HEX> --json
```

### 5. Editores confiables Authenticode (`av-cli signer`)

```bash
# Confiar en la huella SHA-256 de un certificado X.509 para reducir falsos positivos heurísticos
cargo run -p av-cli -- signer trust <CERT_SHA256_64HEX> --publisher "Acme Corp" --json
cargo run -p av-cli -- signer list --json
cargo run -p av-cli -- signer remove <CERT_SHA256_64HEX> --json
```

### 6. Actualización firmada de reglas YARA-X (`Ed25519`)

```bash
# Generar par de claves Ed25519 (mantén secret_key_hex fuera de línea)
cargo run -p av-cli -- rules keygen --json

# Firmar un directorio de reglas en manifest.json
cargo run -p av-cli -- rules sign --bundle ./rules_bundle --feed-version 2026.12.30-1 --secret-key <SECRET_HEX> --json

# Verificar firma y digests sin modificar las reglas activas
cargo run -p av-cli -- rules verify --bundle ./rules_bundle --public-key <PUBLIC_HEX> --json

# Aplicar actualización atómica con precompilación en staging y rollback automático
cargo run -p av-cli -- rules update --bundle ./rules_bundle --public-key <PUBLIC_HEX> --rules ./rules --json
```

### 7. Telemetría histórica, alertas EDR y paquetes forenses cifrados

```bash
# Consultar escaneos recientes y filtrar por veredicto o SHA-256
cargo run -p av-cli -- telemetry tail --verdict malicious --json
cargo run -p av-cli -- telemetry query --sha256 <SHA256_64HEX> --json

# Consultar alertas conductuales EDR generadas por el motor de correlación
cargo run -p av-cli -- telemetry alerts --severity critical --json

# Exportar e inspeccionar paquetes forenses cifrados con ChaCha20-Poly1305 (0o600)
cargo run -p av-cli -- forensic export --output ./incidente.aegis --json
cargo run -p av-cli -- forensic inspect ./incidente.aegis --json
```

### 8. Servicio en segundo plano (`av-daemon`) y `systemd`

```bash
# Arranque usando configuración declarativa TOML (soporta SIGHUP para recarga en caliente)
cargo run -p av-daemon -- --config deploy/aegis.toml

# O mediante flags CLI (con fallback automático de fanotify a polling sin root)
cargo run -p av-daemon -- \
  --rules rules \
  --quarantine-dir quarantine \
  --watch /ruta/a/monitorear \
  --backend auto \
  --fanotify-mode observe \
  --auto-quarantine true
```

En servidores Linux con `systemd`, revisa las plantillas endurecidas en [deploy/aegis.toml](deploy/aegis.toml) y [deploy/aegis-edr.service](deploy/aegis-edr.service).

### 9. Interfaz Sencilla y Protección Automática (`av-ui`)

```bash
# Inicia Aegis con protección automática activa en Descargas/Escritorio (escucha en 127.0.0.1:8787)
cargo run -p av-ui -- --rules rules --quarantine-dir quarantine

# Proteger una carpeta personalizada y usar otro puerto local
cargo run -p av-ui -- --bind 127.0.0.1:9090 --watch ~/Descargas --rules rules --quarantine-dir quarantine
```

Abre `http://127.0.0.1:8787` en tu navegador: verás de inmediato el estado de protección activa, el consumo ligero de RAM y espacio, el botón de **Análisis rápido**, la gestión sencilla de **Cuarentena**, **Historial** y **Ajustes** (con un botón para liberar espacio y un apartado plegable de opciones avanzadas para usuarios técnicos).

Para administrar un servidor Linux remoto sin exponer la consola a la red, utiliza un túnel SSH hacia `127.0.0.1:8787`:

```bash
ssh -L 8787:127.0.0.1:8787 usuario@servidor-linux
```

### 10. Despliegue en Windows (SCM / MSI) y empaquetado Linux (`.deb` / `.rpm`)

```powershell
# En Windows (PowerShell como Administrador) — instala servicio SCM y aplica ACLs NTFS estrictas:
.\deploy\windows\install-service.ps1 -SourceDir .\
```

```bash
# En Linux — construir paquete reproducible .deb o .rpm tras `cargo build --release`:
bash packaging/linux/build-deb.sh 1.2.0 target/release dist
bash packaging/linux/build-rpm.sh 1.2.0 target/release dist
```

Los artefactos multiplataforma (`.tar.gz` GNU y `musl` estático, `.deb`, `.rpm`, `.zip` Windows y `.msi` WiX v4) se generan automáticamente en GitHub Releases con `SHA256SUMS.txt` y provenance SLSA.

---

## Reglas YARA-X

Coloca cualquier archivo `.yar` o `.yara` dentro de `rules/` (por ejemplo, `rules/<familia>/<nombre>.yar`). El motor lee automáticamente los metadatos `severity` (`low`, `medium`, `high`, `critical`), `family` y `description`:

```yara
rule Example_Suspicious_Pattern
{
    meta:
        description = "Detecta patrón sospechoso de prueba"
        family = "custom"
        severity = "high"

    strings:
        $marker = "SUSPICIOUS_MARKER_EXAMPLE" ascii

    condition:
        $marker
}
```

---

## Centro de Documentación

### Para usuarios y comunidad
- [**docs/STORY.md**](docs/STORY.md) — **Historia y Manifiesto:** cómo y por qué nació Aegis EDR / AntivirusLab y sus 5 pilares.
- [**docs/USER_GUIDE.md**](docs/USER_GUIDE.md) — **Guía de Usuario (sin tecnicismos):** instalación, escudo, cuarentena, análisis programados y prueba segura EICAR.
- [**docs/FAQ.md**](docs/FAQ.md) — **Preguntas Frecuentes:** privacidad local, uso de RAM, falsos positivos y solución de problemas.
- [**ROADMAP.md**](ROADMAP.md) — **Hoja de ruta completa (`v0.1.0` → `v2.0.0`):** nuevos modos inteligentes, escudo de documentos, Anti-Ransomware, protección web local y ecosistema WASM.

### Para desarrolladores, analistas y auditores
- [**docs/ARCHITECTURE.md**](docs/ARCHITECTURE.md) — Arquitectura interna de 4 capas, scoring, SQLite WAL, criptografía AEAD y seguridad de `av-ui`.
- [**docs/UI_DESIGN_PRINCIPLES.md**](docs/UI_DESIGN_PRINCIPLES.md) — Principios de diseño UX para mantener la interfaz sencilla, rápida y segura.
- [**docs/WRITING_RULES.md**](docs/WRITING_RULES.md) — Cómo crear, probar (0% falsos positivos) y firmar feeds comunitarios de reglas YARA-X con `Ed25519`.
- [**docs/API_STABILITY.md**](docs/API_STABILITY.md) — Garantías SemVer `1.x`, esquema JSON `schema_version = 1` y migraciones SQLite WAL.
- [**docs/BENCHMARKS.md**](docs/BENCHMARKS.md) — Benchmarks reproducibles (MB/s, latencia p99, RSS) y evaluación sobre corpus limpio/malicioso (`FPR = 0.00%`).
- [**docs/SECURITY_AUDIT.md**](docs/SECURITY_AUDIT.md) — Informe de auditoría de seguridad pre-LTS y hallazgos remediados.
- [**docs/VERSIONING.md**](docs/VERSIONING.md) — Política de Semantic Versioning 2.0.0, Conventional Commits y flujo de releases.
- [**CHANGELOG.md**](CHANGELOG.md) — Historial completo de versiones (*Keep a Changelog*).
- [**SECURITY.md**](SECURITY.md) — Política de seguridad y reporte responsable de vulnerabilidades.
- [**CONTRIBUTING.md**](CONTRIBUTING.md) — Guía para contribuir con código, interfaz y reglas YARA-X.
- [**AGENTS.md**](AGENTS.md) — Especificación arquitectónica y reglas de ingeniería del proyecto.

---

## Licencia

Este proyecto es software libre distribuido bajo la **Licencia Apache, Versión 2.0** ([LICENSE](LICENSE) y [NOTICE](NOTICE)).

Cualquier persona u organización puede usar, estudiar, modificar y redistribuir este código libremente, incluso en proyectos comerciales o de código abierto, respetando los términos de atribución y protección de patentes de la licencia Apache 2.0.
