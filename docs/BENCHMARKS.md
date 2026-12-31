# Benchmarks Reproducibles y Evaluación de Corpus — Aegis EDR `v1.0.0` LTS

Este documento registra el rendimiento real y la tasa de falsos positivos de **Aegis EDR** obtenidos mediante el benchmark determinista [benchmark_corpus.rs](../crates/av-core/examples/benchmark_corpus.rs).

---

## 1. Cómo reproducir el benchmark

```bash
cargo run --release -p av-core --example benchmark_corpus
```

El generador de muestras emplea una semilla fija (`XorShift64(0xAE61_5100_2026_1231)`) y compila las reglas reales del directorio `rules/` para que cualquier usuario o auditor pueda reproducir exactamente la misma evaluación.

---

## 2. Entorno de referencia medido

- **CPU:** `12th Gen Intel(R) Core(TM) i5-1235U` (`12` hilos lógicos)
- **Sistema Operativo:** `Linux 6.12.0-16-generic x86_64`
- **Perfil de compilación:** `cargo run --release` (`Rust Edition 2024`)
- **Reglas activas:** reglas predeterminadas en `rules/` (`3` reglas YARA-X compiladas)

---

## 3. Rendimiento (Throughput, Latencia y Memoria RSS)

### Velocidad de escaneo (MB/s)

| Escenario | Throughput medido | Notas |
| :--- | :---: | :--- |
| Capa 1 en una pasada (`SHA-256` + `BLAKE3` + entropía, 16 MiB × 8) | **`107.1 MB/s`** | Lectura única $O(n)$, cero asignaciones por bloque |
| Pipeline completo 4 capas en 1 hilo (`scan_bytes`, 1 MiB × 32) | **`77.7 MB/s`** | Incluye Capa 1 + YARA-X + Capa 3 + scoring |
| Escaneo paralelo de directorio (`rayon`, 100 archivos × 100 KiB — frío) | **`255.3 MB/s`** | Escala automáticamente con núcleos disponibles |
| Escaneo paralelo de directorio (`rayon` + `VerdictCache` — tibio) | **`6,164.9 MB/s`** | Aceleración ~24× en archivos sin modificar |

### Percentiles de latencia

| Operación | p50 | p95 | p99 |
| :--- | :---: | :---: | :---: |
| `scan_bytes` (archivo de `1 MiB`, 1 hilo) | `12.41 ms` | `15.99 ms` | `20.81 ms` |
| `scan_file` (archivo de `64 KiB`, frío) | `0.87 ms` | `1.90 ms` | `2.21 ms` |
| `scan_file` (archivo de `64 KiB`, acierto `VerdictCache`) | `2 µs` | `2 µs` | `2 µs` |

### Consumo de memoria (RSS)

- **Memoria residente pico (`VmHWM`) durante el benchmark completo** (incluyendo el buffer sintético de `16 MiB` reservado por el propio harness, reglas YARA-X compiladas y 100 entradas en caché): **`41.9 MiB`**.
- **Huella base estimada del motor en operación ligera (`av-ui`):** `~18–26 MiB` RSS con límite de `32 MiB` por archivo y caché LRU acotado a `512` entradas.

---

## 4. Evaluación sobre corpus limpio vs. malicioso

| Conjunto de pruebas | Muestras | Clasificación correcta | Errores | Tasa |
| :--- | :---: | :---: | :---: | :---: |
| **Corpus limpio** (Markdown/JSON, scripts Rust/Python/Bash/JS/PS, ELF64 limpios, Java `.class` `0xCAFEBABE`, archivos ZIP limpios) | `60` | `60` (`Clean`) | `0` falsos positivos | **FPR = `0.00%`** |
| **Corpus de amenazas** (EICAR directo/prefijado/ZIP profundidad 1 y 3, PowerShell UTF-16LE `-EncodedCommand`, ELF64 `W+X` empaquetado UPX de alta entropía, cabeceras ELF corruptas, blocklist Capa 1) | `20` | `20` (`18 Malicious`, `2 Suspicious`) | `0` falsos negativos | **TPR = `100.00%`** |
