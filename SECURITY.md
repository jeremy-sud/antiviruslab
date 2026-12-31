# Política de Seguridad — Aegis EDR / AntivirusLab

La seguridad del propio motor de análisis es una prioridad fundamental de **Aegis EDR / AntivirusLab**: un antivirus procesa contenido no confiable por definición y nunca debe convertirse en un vector de escalada de privilegios o denegación de servicio.

---

## Versiones soportadas

| Versión | Estado de soporte de seguridad |
| :--- | :---: |
| `1.0.x` (LTS) | ✅ Soportada activamente (Largo Plazo) |
| `0.6.x` | ⚠️ Mantenimiento crítico (actualizar a `1.0.x`) |
| `< 0.6.0` | ❌ No soportada |

---

## Garantías de seguridad incorporadas

- **Sin código inseguro:** `unsafe_code = "forbid"` en todo el workspace.
- **Sin panics en rutas de análisis:** prohibidos `unwrap()`, `expect()` y `panic!()` vía lints de Clippy (`-D warnings`).
- **Protección contra zip bombs y DoS:** límite estricto de profundidad de extracción de archivos (`3` niveles), límites de tamaño por miembro y acumulado, límite de tamaño de archivo y timeout en evaluación de reglas YARA-X.
- **Aislamiento criptográfico:** cuarentena cifrada con `ChaCha20-Poly1305` (AEAD), nonces CSPRNG de 96 bits, AAD vinculado a UUID + `SHA-256`, clave en `zeroize::Zeroizing` y permisos restringidos (`0o600`/`0o700` en Unix y DACLs NTFS exclusivas sin herencia vía `%SystemRoot%\System32\icacls.exe` en Windows).
- **Cadena de suministro y releases verificables:** artefactos oficiales firmados con `SHA256SUMS.txt` y provenance SLSA Build Level 3 (`actions/attest-build-provenance`).
- **Auditoría de seguridad documentada:** revisa el informe completo de invariantes y hallazgos remediados en [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md).
- **Separación de privilegios preparada:** el motor puro (`av-core`) no requiere privilegios elevados y no ejecuta comandos externos ni evalúa binarios dinámicamente.
- **Consola web local endurecida (`av-ui`):** escucha exclusivamente en `127.0.0.1` por defecto, exige un token CSPRNG de 256 bits (`X-Aegis-Token`) verificado en tiempo constante contra CSRF/DNS-rebinding, aplica CSP estricta (`script-src 'self'`, `frame-ancestors 'none'`) y limita cabeceras (`16 KiB`) y cuerpos HTTP (`1 MiB`).

---

## Reporte responsable de vulnerabilidades

Si descubres una vulnerabilidad de seguridad (por ejemplo: un archivo malformado que provoque un panic/OOM, un bypass de límites anti-zip-bomb, una falla criptográfica en la cuarentena o una condición de carrera de tipo TOCTOU en restauración):

1. **No abras un Issue público** con detalles explotables o pruebas de concepto antes de coordinar la corrección.
2. Utiliza **GitHub Private Vulnerability Reporting** en la pestaña *Security → Advisories* de [github.com/jeremy-sud/antiviruslab](https://github.com/jeremy-sud/antiviruslab/security/advisories) o escribe directamente al mantenedor (`deadmooncr@gmail.com`) con el asunto `[SECURITY] Aegis EDR: <resumen>`.
3. Incluye, en la medida de lo posible:
   - Versión afectada (`av-cli --version` o hash de commit).
   - Descripción técnica del impacto y pasos reproducibles (usa muestras sintéticas inofensivas o hashes, nunca malware activo sin cifrar).
   - Sugerencia de mitigación o parche si dispones de uno.

### Tiempos objetivo de respuesta

- **Confirmación de recepción:** dentro de las primeras **72 horas**.
- **Evaluación inicial y severidad:** dentro de **7 días**.
- **Corrección y publicación de aviso:** coordinada con el investigador antes de la divulgación pública.

---

## Notas operativas para administradores

- Protege el acceso al directorio `quarantine/` y en particular a `quarantine/master.key` (solo legible por la cuenta del servicio).
- Nunca restaures muestras cuarentenadas (`quarantine restore`) sobre un directorio en ejecución sin analizarlas primero en un entorno aislado.
- No almacenes muestras reales de malware sin cifrar dentro del repositorio Git; utiliza siempre la cadena estándar inofensiva `EICAR` o artefactos sintéticos generados en memoria durante las pruebas.
- Mantén `av-ui` vinculado a `127.0.0.1` (valor por defecto); para acceso remoto en servidores, utiliza reenvío de puertos por SSH (`ssh -L 8787:127.0.0.1:8787`) o un proxy inverso con TLS y autenticación en lugar de exponer `--allow-remote` en redes no confiables.
