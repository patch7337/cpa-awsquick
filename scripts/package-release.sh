#!/usr/bin/env bash
set -euo pipefail

VERSION="0.9.35"
OUTPUT_DIR=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version|-v)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for $1" >&2
        exit 2
      fi
      VERSION="$2"
      shift 2
      ;;
    --output-dir|-o)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for $1" >&2
        exit 2
      fi
      OUTPUT_DIR="$2"
      shift 2
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
SRC_DIR="${REPO_ROOT}/src"

if [[ -z "${OUTPUT_DIR}" ]]; then
  OUTPUT_DIR="${REPO_ROOT}/dist"
fi

CLEAN_VERSION="${VERSION#v}"
if [[ -z "${CLEAN_VERSION}" || ! "${CLEAN_VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9._-]+)?$ ]]; then
  echo "Invalid --version value: ${VERSION}" >&2
  exit 2
fi
GOOS_VAL="${GOOS:-$(go env GOOS)}"
GOARCH_VAL="${GOARCH:-$(go env GOARCH)}"

case "${GOOS_VAL}" in
  darwin)  EXT=".dylib" ;;
  linux)   EXT=".so" ;;
  windows) EXT=".dll" ;;
  *)
    echo "Unsupported GOOS: ${GOOS_VAL}" >&2
    exit 1
    ;;
esac

# pluginstore requires the dynamic library at the zip root to be named exactly <id><ext>.
BIN_NAME="cpa-awsquick${EXT}"
ZIP_NAME="cpa-awsquick_${CLEAN_VERSION}_${GOOS_VAL}_${GOARCH_VAL}.zip"

mkdir -p "${OUTPUT_DIR}"
RESOLVED_OUT="$(cd "${OUTPUT_DIR}" && pwd)"
BIN_PATH="${RESOLVED_OUT}/${BIN_NAME}"
ZIP_PATH="${RESOLVED_OUT}/${ZIP_NAME}"
CHECKSUMS_PATH="${RESOLVED_OUT}/checksums.txt"

(
  cd "${SRC_DIR}"
  export CGO_ENABLED=1
  export GOOS="${GOOS_VAL}"
  export GOARCH="${GOARCH_VAL}"
  if [[ "${GOARCH_VAL}" == "amd64" ]]; then
    export GOAMD64=v1
    export CGO_CFLAGS="-march=x86-64${CGO_CFLAGS:+ ${CGO_CFLAGS}}"
  elif [[ "${GOARCH_VAL}" == "arm64" && ( "${GOOS_VAL}" == "linux" || "${GOOS_VAL}" == "windows" ) ]]; then
    export GOARM64=v8.0
    export CGO_CFLAGS="-march=armv8-a${CGO_CFLAGS:+ ${CGO_CFLAGS}}"
  fi

  echo "Building ${BIN_PATH} (pluginVersion=${CLEAN_VERSION})..."
  go build -buildmode=c-shared -ldflags "-s -w -X main.pluginVersion=${CLEAN_VERSION}" -o "${BIN_PATH}" ./cmd/plugin
)
rm -f "${RESOLVED_OUT}/cpa-awsquick.h"

rm -f "${ZIP_PATH}"
if command -v zip >/dev/null 2>&1; then
  (cd "${RESOLVED_OUT}" && zip -q -j "${ZIP_NAME}" "${BIN_NAME}")
else
  python3 - "${ZIP_PATH}" "${BIN_PATH}" "${BIN_NAME}" <<'PY'
import sys, zipfile
zip_path, bin_path, bin_name = sys.argv[1], sys.argv[2], sys.argv[3]
with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    zf.write(bin_path, arcname=bin_name)
PY
fi

if command -v sha256sum >/dev/null 2>&1; then
  HASH="$(sha256sum "${ZIP_PATH}" | awk '{print $1}')"
else
  HASH="$(shasum -a 256 "${ZIP_PATH}" | awk '{print $1}')"
fi
TMP_SUMS="${CHECKSUMS_PATH}.tmp"
if [[ -f "${CHECKSUMS_PATH}" ]]; then
  awk -v target="${ZIP_NAME}" '$2 != target && NF > 0 { print $0 }' "${CHECKSUMS_PATH}" > "${TMP_SUMS}" || true
else
  : > "${TMP_SUMS}"
fi
printf '%s  %s\n' "${HASH}" "${ZIP_NAME}" >> "${TMP_SUMS}"
mv "${TMP_SUMS}" "${CHECKSUMS_PATH}"

echo "Packaged:"
echo "  Binary:    ${BIN_PATH}"
echo "  Archive:   ${ZIP_PATH}"
echo "  Checksums: ${CHECKSUMS_PATH} (${HASH}  ${ZIP_NAME})"
