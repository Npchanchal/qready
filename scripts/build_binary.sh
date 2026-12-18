#!/usr/bin/env bash
# Build a single-file qready executable for the current OS with PyInstaller.
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PYTHON:-python3}"
[ -x .venv/bin/python ] && PY=.venv/bin/python

"$PY" -m PyInstaller --noconfirm --clean --onefile --name qready \
  --collect-data qready \
  --collect-all pqcrypto \
  --hidden-import qready.api \
  --hidden-import uvicorn.logging --hidden-import uvicorn.loops.auto \
  --hidden-import uvicorn.protocols.http.auto --hidden-import uvicorn.lifespan.on \
  scripts/entry.py

./dist/qready version
./dist/qready pqc selftest
echo "Built dist/qready"
