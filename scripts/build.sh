#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
rm -rf bin
mkdir -p bin
javac -cp "lib/*" -d bin -sourcepath src $(find src -name '*.java')
echo "[build] Compiled Java sources into bin/"
