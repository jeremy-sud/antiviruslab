#!/usr/bin/env bash
set -euo pipefail

# Builds a reproducible Debian/Ubuntu .deb package for Aegis EDR / AntivirusLab.
# Usage: ./packaging/linux/build-deb.sh <version> [bin_dir] [out_dir]

VERSION="${1:?Usage: build-deb.sh <version> [bin_dir] [out_dir]}"
VERSION="${VERSION#v}"
BIN_DIR="${2:-target/release}"
OUT_DIR="${3:-dist}"
ARCH="${DEB_ARCH:-amd64}"
PKG_NAME="aegis-edr"
STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "${STAGE_DIR}"' EXIT

for bin in av-cli av-daemon av-ui; do
  if [[ ! -x "${BIN_DIR}/${bin}" ]]; then
    echo "Error: compiled release binary not found: ${BIN_DIR}/${bin}" >&2
    exit 1
  fi
done

mkdir -p \
  "${STAGE_DIR}/DEBIAN" \
  "${STAGE_DIR}/usr/bin" \
  "${STAGE_DIR}/etc/aegis" \
  "${STAGE_DIR}/usr/share/aegis/rules" \
  "${STAGE_DIR}/lib/systemd/system" \
  "${STAGE_DIR}/usr/share/doc/${PKG_NAME}"

install -m 0755 "${BIN_DIR}/av-cli" "${STAGE_DIR}/usr/bin/av-cli"
install -m 0755 "${BIN_DIR}/av-daemon" "${STAGE_DIR}/usr/bin/av-daemon"
install -m 0755 "${BIN_DIR}/av-ui" "${STAGE_DIR}/usr/bin/av-ui"
install -m 0644 deploy/aegis.toml "${STAGE_DIR}/etc/aegis/aegis.toml"
install -m 0644 deploy/aegis-edr.service "${STAGE_DIR}/lib/systemd/system/aegis-edr.service"
cp -r rules/. "${STAGE_DIR}/usr/share/aegis/rules/"
install -m 0644 LICENSE NOTICE README.md CHANGELOG.md "${STAGE_DIR}/usr/share/doc/${PKG_NAME}/"

cat > "${STAGE_DIR}/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Maintainer: Jeremy Alva <deadmooncr@gmail.com>
Homepage: https://github.com/jeremy-sud/antiviruslab
Description: Aegis EDR open-source Antivirus & Endpoint Detection Engine
 Pure-Rust (Apache-2.0) 4-layer antivirus and EDR suite featuring YARA-X,
 ELF/PE/Mach-O structural inspection, ChaCha20-Poly1305 encrypted quarantine,
 Linux fanotify real-time protection, behavioral correlation, and a lightweight
 local web interface (av-ui).
EOF

cat > "${STAGE_DIR}/DEBIAN/conffiles" <<EOF
/etc/aegis/aegis.toml
EOF

cat > "${STAGE_DIR}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
mkdir -p /var/lib/aegis/quarantine /etc/aegis/rules
chmod 0700 /var/lib/aegis/quarantine
if [ -d /usr/share/aegis/rules ] && [ -z "$(ls -A /etc/aegis/rules 2>/dev/null)" ]; then
    cp -r /usr/share/aegis/rules/. /etc/aegis/rules/
fi
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
fi
EOF
chmod 0755 "${STAGE_DIR}/DEBIAN/postinst"

cat > "${STAGE_DIR}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] && command -v systemctl >/dev/null 2>&1; then
    systemctl stop aegis-edr.service || true
    systemctl disable aegis-edr.service || true
fi
EOF
chmod 0755 "${STAGE_DIR}/DEBIAN/prerm"

# Normalize timestamps for reproducible package builds when SOURCE_DATE_EPOCH is set.
if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then
  find "${STAGE_DIR}" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +
fi

mkdir -p "${OUT_DIR}"
OUT_DEB="${OUT_DIR}/${PKG_NAME}_${VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "${STAGE_DIR}" "${OUT_DEB}"
echo "Built reproducible Debian package: ${OUT_DEB}"
