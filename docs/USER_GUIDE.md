# Guía de Usuario — Aegis Antivirus

Esta guía está pensada para **cualquier persona** que quiera instalar y usar **Aegis Antivirus** en su computadora, sin necesidad de conocimientos técnicos.

---

## 1. Instalación rápida

Descarga siempre desde la página oficial de lanzamientos:  
👉 [**GitHub Releases (última versión)**](https://github.com/jeremy-sud/antiviruslab/releases/latest)

### En Windows 10 / 11 (64 bits)
- **Opción más fácil:** descarga el archivo `.msi`, haz doble clic y sigue el asistente.
- **Opción portátil (sin administrador):** abre PowerShell y ejecuta:
  ```powershell
  irm https://raw.githubusercontent.com/jeremy-sud/antiviruslab/main/scripts/install.ps1 | iex
  ```

### En Linux (Ubuntu, Debian, Mint, Fedora u otras distribuciones)
- **Ubuntu / Debian / Linux Mint:** descarga el `.deb` y ejecuta `sudo apt install ./aegis-edr_*.deb`.
- **Fedora / RHEL / Rocky:** descarga el `.rpm` y ejecuta `sudo dnf install ./aegis-edr-*.rpm`.
- **Cualquier Linux (1 solo paso, sin `sudo`):**
  ```bash
  curl -fsSL https://raw.githubusercontent.com/jeremy-sud/antiviruslab/main/scripts/install.sh | bash
  ```

---

## 2. Cómo abrir Aegis

1. Abre **Aegis Antivirus** desde tu menú de aplicaciones (o ejecuta `aegis-antivirus` en Linux / `av-ui.exe` en Windows).
2. Se abrirá tu navegador en **`http://127.0.0.1:8787`**.
   > Esta dirección apunta **exclusivamente a tu propia computadora** (no usa Internet ni expone tu equipo a la red).

---

## 3. Conociendo las 4 secciones de la interfaz

### 1. Protección (Pantalla principal)
Es el centro de control diario. Aquí ves de inmediato:
- **Estado del escudo:**
  - **Verde (*Tu equipo está protegido*):** la protección automática vigila tus archivos nuevos en segundo plano.
  - **Ámbar (*La protección automática está pausada*):** activa el interruptor superior derecho cuando quieras reanudarla.
- **Modos en 1 clic:** debajo del escudo puedes cambiar en cualquier momento entre **Equilibrado** (uso diario ligero), **Modo Juego** (sin avisos ni interrupciones), **Estricto** (máxima protección) y **Ahorro Batería** (ideal para portátiles).
- **Pausar 15 min:** si necesitas pausar un momento, pulsa *Pausar 15 min* y Aegis se reactivará automáticamente al terminar.
- **Análisis rápido (1 clic):** revisa automáticamente tus carpetas vigiladas (por ejemplo `Descargas` y `Escritorio`) y aísla cualquier amenaza encontrada.
- **Analizar carpeta o archivo:** te permite revisar una ruta concreta cuando descargas algo puntual.
- **Indicadores de consumo ligero:** muestra en vivo cuánta **memoria RAM** y **espacio en disco** está usando Aegis, junto con el resumen de actividad reciente.

### 2. Cuarentena
Cuando Aegis detecta un archivo peligroso, lo mueve automáticamente a **Cuarentena** cifrado de forma segura para que **no pueda ejecutarse ni dañar tu equipo**.
- **Restaurar:** solo si estás seguro de que se trata de un archivo legítimo tuyo (un falso positivo). Puedes devolverlo a su carpeta original o a otra ubicación segura.
- **Eliminar:** borra el archivo de forma definitiva e irrecuperable (sobreescribiendo sus datos en ceros).

### 3. Historial
Muestra en lenguaje claro los últimos archivos revisados (*Seguro*, *Sospechoso*, *Amenaza*) y permite filtrarlos o limpiar registros antiguos con el botón **Limpiar historial**.

### 4. Ajustes
Controles sencillos para personalizar cómo trabaja Aegis:
- **Comprobar que el antivirus funciona:** pulsa **Comprobar ahora** para ejecutar 11 pruebas internas seguras en milisegundos (detección EICAR, cero falsos positivos, cifrado, anti-zip-bomb y base de datos) sin tocar tus archivos.
- **Apariencia y escritorio:** elige **Tema (Automático / Oscuro / Claro)**, **Idioma (Español / English)**, activa notificaciones discretas de escritorio o el inicio automático con tu sesión.
- **Protección en tiempo real:** activar o pausar la vigilancia automática.
- **Aislar amenazas automáticamente:** recomendado mantenerlo activado para actuar al instante sin interrumpirte.
- **Análisis automático programado:** elige si quieres una revisión periódica (*Cada día*, *Cada semana* o *Cada hora*) y ejecútala cuando quieras con **Ejecutar ahora**.
- **Carpetas protegidas automáticamente:** añade o quita las carpetas que Aegis vigila en segundo plano.
- **Memoria y espacio en disco:** pulsa **Liberar espacio ahora** en cualquier momento para vaciar la caché en memoria y compactar la base de datos local sin tocar nunca tus archivos activos en cuarentena.
- **Opciones avanzadas (plegado por defecto):** reservado para usuarios técnicos que quieran recargar definiciones, instalar feeds de firmas `Ed25519`, agregar exclusiones por huella o exportar un informe cifrado `.aegis`.

---

## 4. Cómo comprobar que el antivirus funciona (prueba segura)

No descargues virus reales para probar Aegis. Usa el archivo estándar e inofensivo **EICAR** creado por la industria de seguridad justamente para comprobar que un antivirus responde:

1. Crea un archivo de texto llamado `prueba_eicar.txt` dentro de tu carpeta `Descargas` con exactamente esta línea (68 caracteres):
   ```text
   X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*
   ```
2. En pocos segundos (o al pulsar **Análisis rápido**), Aegis lo detectará automáticamente, lo moverá a **Cuarentena** y desaparecerá de `Descargas`.
3. Entra a la pestaña **Cuarentena** y pulsa **Eliminar** para limpiar la prueba.

---

## 5. Buenas prácticas rápidas

- Mantén activadas la **Protección en tiempo real** y **Aislar amenazas automáticamente**.
- No restaures archivos de Cuarentena salvo que sepas exactamente de dónde proceden y confíes en ellos.
- Si tienes preguntas adicionales, consulta [FAQ.md](FAQ.md).
