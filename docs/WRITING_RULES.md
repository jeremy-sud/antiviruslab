# Guía para Crear, Probar y Firmar Reglas YARA-X

**Aegis EDR** utiliza **`yara-x`** (el motor oficial de YARA reescrito en Rust) para la Capa 2 de detección. Esta guía explica cómo escribir reglas limpias con **0% falsos positivos**, probarlas localmente y distribuirlas con firma criptográfica `Ed25519`.

---

## 1. Organización del directorio `rules/`

Cada archivo `.yar` o `.yara` se agrupa por familia de amenaza:

```text
rules/
├── test/           # Pruebas estándar inofensivas (EICAR)
├── suspicious/     # Indicadores genéricos multi-plataforma
├── ransomware/     # Destrucción de Shadow Copies y notas de rescate
├── webshells/      # Webshells PHP, JSP y ASPX
├── miners/         # Cryptominers Stratum / XMRig
├── persistence/    # Persistencia Linux (ld.so.preload, SSH, cron)
├── trojans/        # Reverse shells multi-lenguaje y loaders fileless
└── windows/        # Evasión Defender, bypass AMSI y LOLBins
```

---

## 2. Anatomía de una regla Aegis de alta precisión

El motor lee los metadatos `severity`, `family` y `description` y asigna el peso heurístico de Capa 2:

| `meta.severity` | Peso en Capa 4 | Efecto típico |
| :--- | :---: | :--- |
| `low` / `info` | `20` | Informativo / combinado con otras señales |
| `medium` | `45` | Clasifica como `Suspicious` (`>= 30`) |
| `high` | `75` | Clasifica como `Malicious` (`>= 70`) |
| `critical` | `100` | Clasifica inmediatamente como `Malicious` (`100`) |

### Buenas prácticas anti-falsos positivos
1. **Acota siempre `filesize`** (ej. `filesize < 2MB` para scripts o `filesize < 256KB` para notas de texto) para evitar escaneos costosos en archivos multimedia gigantes.
2. **Exige múltiples indicadores combinados** (por ejemplo, etiqueta de lenguaje + función peligrosa + parámetro controlado por el usuario) en lugar de una única palabra aislada como `"bitcoin"` o `"eval"`.
3. **Usa `ascii`, `wide` y `nocase` con criterio:** `wide` es clave en scripts Windows UTF-16LE y PowerShell.
4. **Evita expresiones regulares con backtracking catastrófico:** prioriza cadenas literales y patrones simples de tiempo lineal.

### Ejemplo completo

```yara
rule Example_Suspicious_Dropper_Script
{
    meta:
        description = "Detecta scripts que descargan y ejecutan un binario oculto en /tmp"
        family = "trojan"
        severity = "high"
        author = "Tu Nombre o Comunidad"

    strings:
        $dl1 = "curl -fsSL http" ascii
        $dl2 = "wget -qO /tmp/" ascii
        $chmod = "chmod +x /tmp/" ascii
        $exec = "/tmp/." ascii

    condition:
        filesize < 1MB and ($dl1 or $dl2) and $chmod and $exec
}
```

---

## 3. Cómo probar tus reglas localmente

```bash
# 1. Verificar que todas las reglas en rules/ compilan limpiamente en yara-x
cargo run -p av-cli -- diagnose --rules rules --json

# 2. Probar una muestra sintética concreta
cargo run -p av-cli -- scan --rules rules --json ./muestra_sintetica.txt

# 3. Ejecutar la suite de pruebas comunitaria y anti-falsos positivos
cargo test -p av-core --test community_rules_v11

# 4. Verificar que el corpus limpio sigue manteniendo FPR = 0.00%
cargo run --release -p av-core --example benchmark_corpus
```

> **Regla de seguridad:** nunca subas malware real sin cifrar al repositorio Git; utiliza siempre cadenas sintéticas mínimas construidas en pruebas o `EICAR`.

---

## 4. Cómo empaquetar, firmar (`Ed25519`) y distribuir un feed de reglas

Aegis solo acepta actualizaciones automatizadas de reglas firmadas criptográficamente con `Ed25519` (`verify_strict`):

```bash
# 1. Generar par de claves Ed25519 (guarda secret_key_hex fuera de línea)
cargo run -p av-cli -- rules keygen --json

# 2. Firmar un directorio de reglas (precompila en yara-x y genera manifest.json)
cargo run -p av-cli -- rules sign \
  --bundle ./mi_feed_reglas \
  --feed-version 2026.12.31-1 \
  --secret-key <SECRET_KEY_HEX> \
  --json

# 3. Verificar integridad y firma sin tocar las reglas activas
cargo run -p av-cli -- rules verify \
  --bundle ./mi_feed_reglas \
  --public-key <PUBLIC_KEY_HEX> \
  --json

# 4. Instalar atómicamente desde CLI (o desde Ajustes -> Opciones avanzadas en la UI)
cargo run -p av-cli -- rules update \
  --bundle ./mi_feed_reglas \
  --public-key <PUBLIC_KEY_HEX> \
  --rules ./rules \
  --json
```

Si publicas `mi_feed_reglas/` (incluyendo `manifest.json` y los `.yar`) en cualquier servidor `https://` estático (como GitHub Pages o un bucket TLS), cualquier usuario de `av-ui` podrá pegar esa URL y tu clave pública `Ed25519` para recibir actualizaciones verificadas en caliente sin reiniciar el antivirus.
