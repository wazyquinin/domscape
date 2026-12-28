#!/usr/bin/env bash
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SRC_DIR}/.." && pwd)"
DST_DIR="${HOME}/.gemini/config/plugins/domscape"

mkdir -p "${DST_DIR}"
if command -v rsync >/dev/null 2>&1; then
  rsync -a --delete --exclude='install.sh' "${SRC_DIR}/" "${DST_DIR}/"
else
  find "${DST_DIR}" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
  cp -a "${SRC_DIR}/." "${DST_DIR}/"
  rm -f "${DST_DIR}/install.sh"
fi

cat > "${DST_DIR}/mcp_config.json" <<EOF
{
  "mcpServers": {
    "domscape": {
      "command": "${REPO_DIR}/build/domscape",
      "args": ["mcp"]
    }
  }
}
EOF

echo "Installed DOMScape plugin to ${DST_DIR} (binary: ${REPO_DIR}/build/domscape)"
