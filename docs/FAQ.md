# Preguntas Frecuentes y Resolución de Problemas (FAQ)

---

## Privacidad y seguridad

### ¿Aegis envía mis archivos, historial o datos a Internet?
**No, nunca.** Todo el análisis (firmas YARA-X, análisis estructural de ejecutables, scripts, descompresión y cuarentena cifrada) ocurre 100% en tu equipo. Aegis solo realiza conexiones salientes si tú pides explícitamente descargar una actualización firmada desde una URL `https://`.

### ¿Por qué la interfaz se abre en `http://127.0.0.1:8787` en el navegador? ¿Es seguro?
Sí, y está diseñado así a propósito por dos razones: **consumir muy poca RAM** (evitando empaquetar un navegador Chromium entero como hacen las apps Electron) y **funcionar igual en Linux y Windows**.
- Por defecto solo escucha en `127.0.0.1` (tu propia máquina; nadie en tu Wi-Fi ni en Internet puede conectarse).
- Cada sesión genera un token criptográfico aleatorio de 256 bits (`X-Aegis-Token`) verificado en tiempo constante para bloquear ataques CSRF desde otras pestañas del navegador.
- Aplica `Content-Security-Policy` estricta (`script-src 'self'`) y `X-Frame-Options: DENY`.

### ¿Cómo protejo un servidor Linux remoto sin abrir el puerto al exterior?
Mantén `av-ui` en `127.0.0.1:8787` y usa un túnel SSH cifrado desde tu computadora:
```bash
ssh -L 8787:127.0.0.1:8787 usuario@tu-servidor
```
Luego abre `http://127.0.0.1:8787` localmente.

---

## Rendimiento y uso diario

### ¿Por qué Aegis consume tan poca RAM y espacio en disco?
1. Está escrito en **Rust nativo** (sin máquina virtual Java, sin Node.js y sin Electron).
2. La interfaz local aplica límites ligeros por defecto (`32 MiB` por archivo y caché LRU acotado a `512` entradas).
3. El caché de veredictos recuerda archivos que no han cambiado y los valida en `1–2 µs`.
4. Compacta automáticamente el historial antiguo de SQLite WAL y ejecuta `VACUUM` (y puedes forzarlo en cualquier momento con **Ajustes → Liberar espacio ahora**).

### ¿Puedo usarlo junto a Windows Defender?
Sí. En Windows, `av-ui` funciona perfectamente como capa complementaria ligera para vigilar carpetas específicas (`Descargas`, `Escritorio`), realizar análisis bajo demanda y auditar scripts/binarios. Si decides ejecutar `av-daemon` como servicio continuo junto a otro antivirus, añade la carpeta de cuarentena de Aegis (`C:\ProgramData\AegisEDR\quarantine`) a las exclusiones del otro antivirus para evitar conflictos al escribir archivos cifrados.

### ¿Qué hago si Aegis aísla un archivo mío que es legítimo (falso positivo)?
1. Ve a la pestaña **Cuarentena**, localiza el archivo y pulsa **Restaurar**.
2. Si deseas evitar que vuelva a marcarse ese archivo exacto, puedes añadir su huella `SHA-256` como *Permitir (exclusión)* en **Ajustes → Opciones avanzadas**, o confiar en el certificado de su editor con `av-cli signer trust`.
3. Si crees que una regla comunitaria generó un falso positivo, abre un *Issue* en GitHub para mejorarla.

---

## Resolución de problemas comunes

### El puerto `8787` ya está ocupado al iniciar `av-ui`
Inicia Aegis en otro puerto local libre:
```bash
av-ui --bind 127.0.0.1:9090 --rules rules --quarantine-dir quarantine
```
O mediante variable de entorno: `AEGIS_UI_BIND=127.0.0.1:9090 aegis-antivirus`.

### En Linux aparece un aviso de que `fanotify` no está disponible y usa `polling`
Es completamente normal cuando ejecutas Aegis como usuario estándar sin `root` (`CAP_SYS_ADMIN`). Aegis cambia automáticamente a su vigilante ligero sin privilegios (`PollingFileMonitor`), manteniendo la protección automática activa con mínimo consumo de CPU. Si necesitas intercepción a nivel de kernel (`FAN_OPEN_PERM`), utiliza el servicio `systemd` incluido en [deploy/aegis-edr.service](../deploy/aegis-edr.service).

### ¿Cómo compruebo la salud del motor, reglas cargadas y base de datos?
Desde la interfaz web entra en **Ajustes → Comprobar que el antivirus funciona → Comprobar ahora**, o desde terminal ejecuta:
```bash
av-cli diagnose --self-test --json
```
Ejecuta 10 pruebas en memoria sin tocar tus archivos (EICAR, control de cero falsos positivos, análisis binario `W+X`, scripts UTF-16LE, protección anti-zip-bomb, cifrado AEAD `ChaCha20-Poly1305` con prueba de manipulación, SQLite WAL, versión de esquema `2` y permisos ACL).
