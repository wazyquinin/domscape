#!/usr/bin/env bash
set -euo pipefail

PREFIX="${PREFIX:-$HOME/.local}"
BUILD_DIR="${BUILD_DIR:-build}"

for tool in cmake ninja c++; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "Error: required build tool '$tool' not found in PATH" >&2
    exit 1
  fi
done

echo "Configuring DOMScape (Release)..."
cmake -S . -B "$BUILD_DIR" -G Ninja -DCMAKE_BUILD_TYPE=Release -DFETCHCONTENT_UPDATES_DISCONNECTED=ON
echo "Building domscape..."
cmake --build "$BUILD_DIR" --target domscape -j

cmake --install "$BUILD_DIR" --prefix "$PREFIX" --strip
