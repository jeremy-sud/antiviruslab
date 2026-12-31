#!/usr/bin/env bash
set -euo pipefail

# Builds an RPM package for Aegis EDR / AntivirusLab using rpmbuild.
# Usage: ./packaging/linux/build-rpm.sh <version> [bin_dir] [out_dir]

VERSION="${1:?Usage: build-rpm.sh <version> [bin_dir] [out_dir]}"
VERSION="${VERSION#v}"
REPO_ROOT="$(pwd)"
BIN_DIR="$(cd "${2:-target/release}" && pwd)"
OUT_DIR="${3:-dist}"
RPM_TOPDIR="$(mktemp -d)"
trap 'rm -rf "${RPM_TOPDIR}"' EXIT

mkdir -p "${RPM_TOPDIR}"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "${OUT_DIR}"

rpmbuild -bb \
  --define "_topdir ${RPM_TOPDIR}" \
  --define "pkg_version ${VERSION}" \
  --define "bin_dir ${BIN_DIR}" \
  --define "repo_root ${REPO_ROOT}" \
  --define "debug_package %{nil}" \
  "${REPO_ROOT}/packaging/linux/aegis-edr.spec"

find "${RPM_TOPDIR}/RPMS" -name '*.rpm' -exec cp {} "${OUT_DIR}/" \;
echo "Built RPM package(s) in ${OUT_DIR}:"
ls -lh "${OUT_DIR}"/*.rpm
