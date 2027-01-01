#!/usr/bin/env bash
set -euo pipefail

# Instalador oficial de Aegis Antivirus / Aegis EDR para Linux (x86_64)
# Descarga la última versión desde GitHub Releases, verifica su firma SHA-256
# e instala los binarios estáticos musl sin requerir privilegios root por defecto.
#
# Uso rápido:
#   curl -fsSL https://raw.githubusercontent.com/jeremy-sud/antiviruslab/main/scripts/install.sh | bash
#
# Variables opcionales:
#   AEGIS_VERSION=v1.2.0       (por defecto: última versión publicada)
#   AEGIS_INSTALL_DIR=...      (por defecto: ~/.local/bin o /usr/local/bin si eres root)
#   AEGIS_DATA_DIR=...         (por defecto: ~/.local/share/aegis o /var/lib/aegis si eres root)

REPO="jeremy-sud/antiviruslab"
BASE_URL="https://github.com/${REPO}/releases"

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Error: se requiere '$1' para completar la instalación." >&2
    exit 1
  fi
}

need_cmd curl
need_cmd tar
need_cmd sha256sum

OS="$(uname -s)"
ARCH="$(uname -m)"
if [[ "${OS}" != "Linux" ]]; then
  echo "Error: este instalador es para Linux (detectado: ${OS}). En Windows usa scripts/install.ps1." >&2
  exit 1
fi
if [[ "${ARCH}" != "x86_64" && "${ARCH}" != "amd64" ]]; then
  echo "Error: arquitectura '${ARCH}' no soportada por binarios precompilados; compila desde fuente con 'cargo build --release'." >&2
  exit 1
fi

if [[ -n "${AEGIS_VERSION:-}" ]]; then
  TAG="${AEGIS_VERSION}"
else
  EFFECTIVE_URL="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "${BASE_URL}/latest")"
  TAG="${EFFECTIVE_URL##*/}"
  if [[ -z "${TAG}" || "${TAG}" == "latest" ]]; then
    echo "Error: no se encontró ninguna release publicada en ${BASE_URL}." >&2
    echo "Publica primero un tag (ej. v1.2.0) o indica AEGIS_VERSION=v1.2.0." >&2
    exit 1
  fi
fi

if [[ "$(id -u)" -eq 0 ]]; then
  BIN_DIR="${AEGIS_INSTALL_DIR:-/usr/local/bin}"
  DATA_DIR="${AEGIS_DATA_DIR:-/var/lib/aegis}"
  RULES_DIR="${DATA_DIR}/rules"
  QUARANTINE_DIR="${DATA_DIR}/quarantine"
else
  BIN_DIR="${AEGIS_INSTALL_DIR:-${HOME}/.local/bin}"
  DATA_DIR="${AEGIS_DATA_DIR:-${HOME}/.local/share/aegis}"
  RULES_DIR="${DATA_DIR}/rules"
  QUARANTINE_DIR="${DATA_DIR}/quarantine"
fi

ARCHIVE_NAME="aegis-edr-${TAG}-x86_64-unknown-linux-musl.tar.gz"
DOWNLOAD_BASE="${BASE_URL}/download/${TAG}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "[Aegis Antivirus] Descargando ${TAG} (${ARCHIVE_NAME})..."
curl -fsSL "${DOWNLOAD_BASE}/${ARCHIVE_NAME}" -o "${TMP_DIR}/${ARCHIVE_NAME}"
curl -fsSL "${DOWNLOAD_BASE}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

echo "[Aegis Antivirus] Verificando integridad criptográfica SHA-256..."
EXPECTED_LINE="$(grep -F "  ${ARCHIVE_NAME}" "${TMP_DIR}/SHA256SUMS.txt" || true)"
if [[ -z "${EXPECTED_LINE}" ]]; then
  echo "Error: no se encontró el checksum de ${ARCHIVE_NAME} en SHA256SUMS.txt." >&2
  exit 1
fi
(cd "${TMP_DIR}" && printf '%s\n' "${EXPECTED_LINE}" | sha256sum -c -)

echo "[Aegis Antivirus] Instalando binarios en ${BIN_DIR}..."
tar -xzf "${TMP_DIR}/${ARCHIVE_NAME}" -C "${TMP_DIR}"
EXTRACTED_DIR="${TMP_DIR}/aegis-edr-${TAG}-x86_64-unknown-linux-musl"

mkdir -p "${BIN_DIR}" "${RULES_DIR}" "${QUARANTINE_DIR}"
chmod 0700 "${QUARANTINE_DIR}"

install -m 0755 "${EXTRACTED_DIR}/av-ui" "${BIN_DIR}/av-ui"
install -m 0755 "${EXTRACTED_DIR}/av-cli" "${BIN_DIR}/av-cli"
install -m 0755 "${EXTRACTED_DIR}/av-daemon" "${BIN_DIR}/av-daemon"
cp -r "${EXTRACTED_DIR}/rules/." "${RULES_DIR}/"

# Crear lanzador sencillo `aegis-antivirus` que inicia la interfaz local y abre el navegador
cat > "${BIN_DIR}/aegis-antivirus" <<EOF
#!/usr/bin/env bash
set -euo pipefail
BIND_ADDR="\${AEGIS_UI_BIND:-127.0.0.1:8787}"
if command -v xdg-open >/dev/null 2>&1; then
  (sleep 1 && xdg-open "http://\${BIND_ADDR}" >/dev/null 2>&1) &
fi
exec "${BIN_DIR}/av-ui" --bind "\${BIND_ADDR}" --rules "${RULES_DIR}" --quarantine-dir "${QUARANTINE_DIR}" "\$@"
EOF
chmod 0755 "${BIN_DIR}/aegis-antivirus"

# Crear acceso directo en el menú de aplicaciones (entornos de escritorio Linux)
if [[ "$(id -u)" -ne 0 ]]; then
  APP_DIR="${HOME}/.local/share/applications"
  mkdir -p "${APP_DIR}"
  cat > "${APP_DIR}/aegis-antivirus.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Aegis Antivirus
Comment=Protección automática ligera y local (Apache-2.0)
Exec=${BIN_DIR}/aegis-antivirus
Terminal=false
Categories=System;Security;Utility;
EOF
fi

# Verificación post-instalación sin efectos secundarios (v1.2.0+)
DIAG_HELP="$("${BIN_DIR}/av-cli" diagnose --help 2>/dev/null || true)"
if [[ "${DIAG_HELP}" == *"--self-test"* ]]; then
  echo "[Aegis Antivirus] Ejecutando autodiagnóstico de verificación..."
  "${BIN_DIR}/av-cli" --quarantine-dir "${QUARANTINE_DIR}" diagnose --rules "${RULES_DIR}" --self-test
fi

echo ""
echo "================================================================"
echo "  Aegis Antivirus ${TAG} instalado correctamente"
echo "================================================================"
echo "  Binarios   : ${BIN_DIR}/aegis-antivirus (av-ui, av-cli, av-daemon)"
echo "  Reglas     : ${RULES_DIR}"
echo "  Cuarentena : ${QUARANTINE_DIR}"
echo ""
echo "  Para iniciarlo ahora:"
echo "    ${BIN_DIR}/aegis-antivirus"
echo "  Luego abre http://127.0.0.1:8787 en tu navegador."
if [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
  echo ""
  echo "  Sugerencia: añade ${BIN_DIR} a tu PATH para ejecutar 'aegis-antivirus' directamente."
fi
echo "================================================================"
