#!/bin/bash

set -euo pipefail

PROJECT_DIR="$(
    cd "$(dirname "${BASH_SOURCE[0]}")"
    pwd
)"

BUILD_VENV="$PROJECT_DIR/.venv-build"
PYTHON="$BUILD_VENV/bin/python"
PYINSTALLER="$BUILD_VENV/bin/pyinstaller"

VERSION="$(
    "$PYTHON" - "$PROJECT_DIR/rsc_cracklab/version.py" <<'PYVERSION'
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])

text = path.read_text(
    encoding="utf-8"
)

match = re.search(
    r'__version__\s*=\s*["\']([^"\']+)["\']',
    text,
)

if match is None:
    raise SystemExit(
        "No se pudo determinar la versión."
    )

print(
    match.group(1)
)
PYVERSION
)"

ARCH="amd64"
PACKAGE_NAME="rsc-anubis"

BUILD_ROOT="$PROJECT_DIR/build-deb/${PACKAGE_NAME}_${VERSION}_${ARCH}"

PYI_BUILD="$PROJECT_DIR/build-pyinstaller"
PYI_DIST="$PROJECT_DIR/dist-pyinstaller"

DIST_DIR="$PROJECT_DIR/dist"
DEB_FILE="$DIST_DIR/${PACKAGE_NAME}_${VERSION}_${ARCH}.deb"

TMP_DPKG="$HOME/tmp-dpkg-rsc-anubis"


echo
echo "========================================================="
echo " RSC Anubis - Portable Debian Builder"
echo " Version: $VERSION"
echo " Desarrollado por: Eddy Infante M"
echo "========================================================="
echo


# ---------------------------------------------------------
# 1. VALIDAR ENTORNO
# ---------------------------------------------------------

echo "[1/10] Validando entorno..."

if [ ! -x "$PYTHON" ]; then
    echo "ERROR: entorno de build no encontrado:"
    echo "$PYTHON"
    exit 1
fi

if [ ! -x "$PYINSTALLER" ]; then
    echo "ERROR: PyInstaller no encontrado:"
    echo "$PYINSTALLER"
    exit 1
fi

"$PYTHON" --version
"$PYINSTALLER" --version

"$PYTHON" - <<'PY'
import olefile
import PySide6
import PyInstaller

print(
    "PySide6:",
    PySide6.__version__,
)

print(
    "olefile:",
    olefile.__version__,
)

print(
    "PyInstaller:",
    PyInstaller.__version__,
)
PY

echo "      OK: entorno válido"


# ---------------------------------------------------------
# 2. VALIDAR CÓDIGO
# ---------------------------------------------------------

echo "[2/10] Validando Python..."

"$PYTHON" -m py_compile \
    rsc_cracklab_runtime.py \
    rsc_cracklab/cli/main.py \
    rsc_cracklab/gui/main.py \
    rsc_cracklab/core/hash_detector.py \
    rsc_cracklab/core/search_engine.py \
    rsc_cracklab/core/archive_search_engine.py \
    rsc_cracklab/core/pdf_crypto.py \
    rsc_cracklab/core/office_crypto.py \
    rsc_cracklab/core/rar3_crypto.py \
    rsc_cracklab/core/rar5_crypto.py

echo "      OK: código válido"


# ---------------------------------------------------------
# 3. LIMPIEZA
# ---------------------------------------------------------

echo "[3/10] Limpiando builds anteriores..."

rm -rf "$BUILD_ROOT"
rm -rf "$PYI_BUILD"
rm -rf "$PYI_DIST"

mkdir -p "$DIST_DIR"

mkdir -p "$BUILD_ROOT/DEBIAN"
mkdir -p "$BUILD_ROOT/opt/rsc-anubis/app"
mkdir -p "$BUILD_ROOT/usr/bin"

mkdir -p \
    "$BUILD_ROOT/usr/share/applications"

mkdir -p \
    "$BUILD_ROOT/usr/share/icons/hicolor/256x256/apps"


# ---------------------------------------------------------
# 4. PYINSTALLER ONEDIR
# ---------------------------------------------------------

echo "[4/10] Construyendo aplicación autocontenida..."

cd "$PROJECT_DIR"

"$PYINSTALLER" \
    --noconfirm \
    --clean \
    --onedir \
    --name rsc-anubis \
    --distpath "$PYI_DIST" \
    --workpath "$PYI_BUILD" \
    --specpath "$PROJECT_DIR" \
    --paths "$PROJECT_DIR" \
    --add-data "$PROJECT_DIR/rsc_cracklab/assets:rsc_cracklab/assets" \
    --add-data "$PROJECT_DIR/rsc_cracklab/gui/themes:rsc_cracklab/gui/themes" \
    --collect-all rsc_cracklab \
    --collect-all PySide6 \
    --collect-all olefile \
    "$PROJECT_DIR/rsc_cracklab_runtime.py"

APP_BUILD="$PYI_DIST/rsc-anubis/rsc-anubis"

if [ ! -x "$APP_BUILD" ]; then
    echo "ERROR: no se generó la aplicación onedir."
    exit 1
fi

echo "      OK: aplicación generada"


# ---------------------------------------------------------
# 5. COPIAR A PAQUETE
# ---------------------------------------------------------

echo "[5/10] Copiando aplicación..."

cp -a \
    "$PYI_DIST/rsc-anubis/." \
    "$BUILD_ROOT/opt/rsc-anubis/app/"

chmod 755 \
    "$BUILD_ROOT/opt/rsc-anubis/app/rsc-anubis"


# ---------------------------------------------------------
# 6. LAUNCHERS
# ---------------------------------------------------------

echo "[6/10] Creando launchers..."

cat > "$BUILD_ROOT/usr/bin/rsc-anubis" <<'LAUNCHERGUI'
#!/bin/sh

APP="/opt/rsc-anubis/app/rsc-anubis"

if [ ! -x "$APP" ]; then
    echo "ERROR: RSC Anubis no está disponible."
    exit 1
fi

exec "$APP" \
    __rsc_cracklab_gui__ \
    "$@"
LAUNCHERGUI

chmod 755 \
    "$BUILD_ROOT/usr/bin/rsc-anubis"


cat > "$BUILD_ROOT/usr/bin/rsc-anubis-cli" <<'LAUNCHERCLI'
#!/bin/sh

APP="/opt/rsc-anubis/app/rsc-anubis"

if [ ! -x "$APP" ]; then
    echo "ERROR: RSC Anubis no está disponible."
    exit 1
fi

exec "$APP" "$@"
LAUNCHERCLI

chmod 755 \
    "$BUILD_ROOT/usr/bin/rsc-anubis-cli"


# ---------------------------------------------------------
# 7. METADATA DEBIAN
# ---------------------------------------------------------

echo "[7/10] Creando metadata Debian..."

cat > "$BUILD_ROOT/DEBIAN/control" <<EOFCONTROL
Package: rsc-anubis
Version: $VERSION
Section: utils
Priority: optional
Architecture: $ARCH
Maintainer: Eddy Infante M
Depends: 7zip, file, libxcb-cursor0
Description: RSC Anubis
 Herramienta educativa para análisis de hashes y documentos
 protegidos, con soporte para ZIP, RAR, 7Z, PDF y Microsoft Office.
EOFCONTROL


cat > "$BUILD_ROOT/DEBIAN/postinst" <<'EOFPOSTINST'
#!/bin/sh
set -e

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database \
        /usr/share/applications \
        >/dev/null 2>&1 || true
fi

if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache \
        -q \
        -t \
        -f \
        /usr/share/icons/hicolor \
        >/dev/null 2>&1 || true
fi

exit 0
EOFPOSTINST

chmod 755 \
    "$BUILD_ROOT/DEBIAN/postinst"


cat > "$BUILD_ROOT/DEBIAN/postrm" <<'EOFPOSTRM'
#!/bin/sh

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database \
        /usr/share/applications \
        >/dev/null 2>&1 || true
fi

if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache \
        -q \
        -t \
        -f \
        /usr/share/icons/hicolor \
        >/dev/null 2>&1 || true
fi

exit 0
EOFPOSTRM

chmod 755 \
    "$BUILD_ROOT/DEBIAN/postrm"


# ---------------------------------------------------------
# 8. DESKTOP + ICONO
# ---------------------------------------------------------

echo "[8/10] Creando integración gráfica..."

cat > "$BUILD_ROOT/usr/share/applications/rsc-anubis.desktop" <<'EOFDESKTOP'
[Desktop Entry]
Type=Application
Name=RSC Anubis
Comment=Laboratorio educativo de análisis y recuperación de contraseñas
Exec=/usr/bin/rsc-anubis
Icon=rsc-anubis
Terminal=false
Categories=System;Security;
StartupNotify=true
Keywords=RSC;Anubis;Hashes;Password;Security;Cybersecurity;
EOFDESKTOP

chmod 644 \
    "$BUILD_ROOT/usr/share/applications/rsc-anubis.desktop"

cp \
    "$PROJECT_DIR/rsc_cracklab/assets/anubis.png" \
    "$BUILD_ROOT/usr/share/icons/hicolor/256x256/apps/rsc-anubis.png"

chmod 644 \
    "$BUILD_ROOT/usr/share/icons/hicolor/256x256/apps/rsc-anubis.png"


# ---------------------------------------------------------
# 9. CONSTRUIR DEB
# ---------------------------------------------------------

echo "[9/10] Construyendo paquete Debian..."

rm -rf "$TMP_DPKG"
mkdir -p "$TMP_DPKG"

rm -f "$DEB_FILE"

TMPDIR="$TMP_DPKG" \
dpkg-deb \
    --root-owner-group \
    --build \
    "$BUILD_ROOT" \
    "$DEB_FILE"


# ---------------------------------------------------------
# 10. VERIFICAR
# ---------------------------------------------------------

echo "[10/10] Verificando paquete..."

dpkg-deb -I \
    "$DEB_FILE" \
    >/dev/null

dpkg-deb -c \
    "$DEB_FILE" \
    >/dev/null


echo
echo "===== DEPENDENCIA DE PYTHON DEL SISTEMA ====="

if grep -Rqs \
    '/usr/bin/python3' \
    "$BUILD_ROOT/usr/bin"
then
    echo "ERROR: launcher depende de /usr/bin/python3"
    exit 1
else
    echo "OK: launchers independientes de /usr/bin/python3"
fi


echo
echo "===== VENV DENTRO DEL PAQUETE ====="

if [ -e "$BUILD_ROOT/opt/rsc-anubis/.venv" ]; then
    echo "ERROR: existe un .venv dentro del paquete"
    exit 1
else
    echo "OK: no existe .venv instalado"
fi


SHA256="$(
    sha256sum "$DEB_FILE" |
    awk '{print $1}'
)"

SIZE="$(
    du -h "$DEB_FILE" |
    awk '{print $1}'
)"

rm -rf "$TMP_DPKG"


echo
echo "===== PAQUETE ====="
ls -lh "$DEB_FILE"

echo
echo "===== SHA256 ====="
echo "$SHA256  $DEB_FILE"

echo
echo "===== DEPENDENCIAS DEBIAN ====="
dpkg-deb \
    -f "$DEB_FILE" \
    Depends

echo
echo "========================================================="
echo " BUILD PORTABLE COMPLETADO"
echo "========================================================="
echo
echo "$DEB_FILE"
echo
