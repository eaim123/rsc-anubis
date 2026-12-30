#!/bin/bash
set -euo pipefail

# Copia el repo (sin artefactos locales) a /src para no tocar el original
mkdir -p /src
tar -C /repo \
    --exclude=./.venv-build \
    --exclude=./build-pyinstaller \
    --exclude=./dist-pyinstaller \
    --exclude=./build-deb \
    --exclude=./dist \
    --exclude=./__pycache__ \
    -cf - . | tar -C /src -xf -

cd /src
ln -sfn /opt/venv .venv-build

./build-deb.sh

cp /src/dist/*.deb /out/
echo "Listo: $(ls /out/*.deb)"
