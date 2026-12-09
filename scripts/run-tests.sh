#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
"$SCRIPT_DIR/build.sh"
cd "$ROOT"
exec java -cp "bin:lib/*" -ea tests.ProtocolTest "$@"
