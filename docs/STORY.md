# Historia y Manifiesto — ¿Cómo y por qué nació Aegis EDR / AntivirusLab?

## 1. El problema que originó este proyecto

Durante años, proteger una computadora personal o un servidor Linux/Windows obligaba a aceptar concesiones incómodas:

1. **Consumo desmedido de recursos:** muchos antivirus comerciales consumen cientos de megabytes de RAM en reposo, disparan el ventilador al abrir una carpeta de proyectos y ocupan gigabytes de disco en telemetría y archivos temporales.
2. **Privacidad opaca:** enviar automáticamente documentos personales, scripts internos o ejecutables privados a la "nube" de un tercero choca con las necesidades de privacidad de usuarios comunes, desarrolladores, investigadores y empresas.
3. **Interfaces confusas o invasivas:** por un lado, productos comerciales llenos de anuncios, alertas alarmistas para vender suscripciones y decenas de menús innecesarios; por el otro, herramientas open-source puramente de consola difíciles de usar para personas no técnicas.
4. **Superficie de ataque del propio antivirus:** los motores heredados escritos en C/C++ parsean archivos maliciosos —precisamente los archivos más hostiles de Internet— con privilegios elevados. Un desbordamiento de búfer en un descompresor o parser binario convierte al propio antivirus en un vector de intrusión.

---

## 2. Cómo nació Aegis EDR (AntivirusLab)

**Aegis EDR / AntivirusLab** nació a finales de 2026 con una pregunta concreta de ingeniería:

> *¿Es posible construir un antivirus y EDR moderno, gratuito y de código abierto (`Apache-2.0`), escrito 100% en Rust seguro, que consuma muy poca RAM y espacio, proteja de verdad en tiempo real y tenga una interfaz tan sencilla que cualquier persona pueda entenderla en dos segundos?*

El proyecto comenzó como un laboratorio estricto de ingeniería de sistemas en **Rust (Edition 2024)** guiado por reglas no negociables ([AGENTS.md](../AGENTS.md)):
- **Cero `unsafe`** en todo el workspace (`unsafe_code = "forbid"`).
- **Cero `panic!` / `unwrap()` / `expect()`** en rutas de análisis: ningún archivo corrupto, truncado o bomba de descompresión debe poder tumbar el servicio.
- **Separación modular estricta:** el motor puro (`av-core`) nunca se mezcla con base de datos (`av-quarantine`), monitores del sistema operativo (`av-monitor`), servicio (`av-daemon`), CLI (`av-cli`) ni interfaz (`av-ui`).

---

## 3. El Manifiesto Aegis (5 Pilares)

### 1. Privacidad radical: tus archivos nunca salen de tu equipo
Aegis funciona **100% en local**. No sube muestras a servidores externos, no requiere cuentas, no rastrea tu actividad y no muestra publicidad. Tus archivos aislados en cuarentena se cifran localmente con `ChaCha20-Poly1305` bajo una clave que solo existe en tu equipo.

### 2. Seguridad desde el compilador (*Zero-Trust Parsing*)
Todo archivo que entra al motor se trata como un artefacto potencialmente diseñado para explotar el antivirus. El análisis binario (`ELF`, `PE`, `Mach-O`), la extracción recursiva (`ZIP`, `TAR`, `GZ`, `XZ`, `BZ2`, `7z`, profundidad máxima `3`) y las firmas (`yara-x`) operan en Rust seguro con cuotas estrictas de memoria y tiempo.

### 3. Respeto absoluto por tu hardware
Un buen antivirus debe ser casi invisible: Aegis usa límites ligeros de memoria, caché LRU acotado por metadatos del sistema de archivos (`VerdictCache`, respuestas en `1–2 µs` sobre archivos sin cambios), compactación automática de SQLite WAL + `VACUUM`, y una interfaz embebida en el propio binario sin Node.js ni Electron.

### 4. Sencillez para las personas, profundidad para los expertos
La mayoría de los usuarios solo quieren abrir su antivirus, ver claramente **"Tu equipo está protegido"**, saber que trabaja de forma automática y poder lanzar un **Análisis rápido** en 1 clic. Los administradores y equipos SOC, por su parte, siguen teniendo acceso a JSON estructurado, SIEM (ECS 8.11 / RFC 5424), Prometheus `/metrics`, paquetes forenses cifrados y feeds firmados `Ed25519`.

### 5. Software libre, auditable y sin candados
Distribuido bajo licencia **Apache 2.0**, cualquiera puede estudiar el código, auditar cómo protege sus archivos, crear sus propias reglas YARA-X, compilar sus propios binarios reproducibles o integrarlo libremente en entornos personales o empresariales.

---

## 4. Línea temporal de evolución

- **`v0.1.0` — Los cimientos:** motor de 4 capas en Rust puro (`yara-x`, hashes/entropía en 1 pasada, `goblin`, descompresión anti-zip-bomb), bóveda `ChaCha20-Poly1305` + SQLite WAL y CLI `--json`.
- **`v0.2.0` — Tiempo real en Linux:** intercepción nativa `fanotify` sin `unsafe`, `VerdictCache` LRU, reputación Capa 1 y feeds de reglas firmados con `Ed25519`.
- **`v0.3.0` — Precisión ante amenazas modernas:** soporte `Mach-O`, firmas PE Authenticode X.509, de-ofuscación de scripts PowerShell/Bash/Python/JS, soporte `XZ`/`BZ2`/`7z` en Rust puro y suite de fuzzing continuo.
- **`v0.4.0` — Capacidades EDR y SIEM:** colector de procesos Linux, motor de correlación conductual (6 reglas), exportación ECS 8.11 / Syslog / Prometheus y paquetes forenses cifrados `.aegis`.
- **`v0.5.0` — Interfaz sencilla y automática (`av-ui`):** aplicación local ligera sin tecnicismos con protección automática activa desde el arranque y control real de RAM y espacio en disco.
- **`v0.6.0` — Multiplataforma Windows y distribución:** backend Windows `ETW`/`AMSI`, servicio nativo Windows SCM, endurecimiento NTFS ACL, instaladores `.msi`/`.deb`/`.rpm`/`musl` y provenance SLSA.
- **`v1.0.0` LTS — Madurez de producción:** garantía SemVer `1.x`, `schema_version` en CLI JSON, migraciones transaccionales SQLite WAL, benchmarks reproducibles (`0.00%` falsos positivos) y auditoría de seguridad documentada.
- **`v1.1.0` — Defensa comunitaria completa:** 18 reglas YARA-X comunitarias, análisis automáticos programados y actualización criptográfica de firmas desde la propia interfaz.
- **`v1.2.0` → `v2.0.0` — El futuro:** modos inteligentes (Juego, Estricto, Batería), escudo de documentos PDF/Office y Anti-Ransomware, protección web local sin nube, bandeja del sistema ligera y ecosistema extensible con plugins WASM (ver [ROADMAP.md](../ROADMAP.md)).
