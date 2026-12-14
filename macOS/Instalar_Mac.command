#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
APP_SRC="$HERE/NetScan Local.app"
APP_DST="/Applications/NetScan Local.app"

echo "=== Instalador de NetScan Local v2.0 (macOS Intel & Apple Silicon) ==="
if [[ ! -d "$APP_SRC" ]]; then
  echo "Error: No se encontró 'NetScan Local.app' junto a este instalador."
  exit 1
fi

# Verificar si Python 3 está disponible (la app no usa librerías externas, solo stdlib)
PYTHON_BIN=""
for candidate in \
  "/opt/homebrew/bin/python3" \
  "/usr/local/bin/python3" \
  "/Library/Frameworks/Python.framework/Versions/Current/bin/python3" \
  "/usr/bin/python3" \
  "$(command -v python3 2>/dev/null || true)"; do
  if [[ -n "$candidate" && -x "$candidate" ]]; then
    if "$candidate" --version >/dev/null 2>&1; then
      PYTHON_BIN="$candidate"
      break
    fi
  fi
done

if [[ -z "$PYTHON_BIN" ]]; then
  echo "No se detectó Python 3 activo en tu Mac."
  if command -v brew >/dev/null 2>&1; then
    echo "Instalando Python 3 con Homebrew..."
    brew install python
  else
    echo "Iniciando instalador oficial de herramientas de Apple (incluye Python 3)..."
    xcode-select --install || true
    echo "Cuando termine la instalación de Apple, vuelve a ejecutar este instalador."
    exit 0
  fi
fi

echo "Copiando NetScan Local.app a /Applications..."
rm -rf "$APP_DST"
cp -R "$APP_SRC" "$APP_DST"

echo "Configurando permisos y quitando cuarentena de macOS..."
chmod +x "$APP_DST/Contents/MacOS/NetScanLocal"
xattr -cr "$APP_DST" 2>/dev/null || true
if command -v codesign >/dev/null 2>&1; then
  echo "Aplicando firma local de macOS..."
  codesign --force --deep --sign - "$APP_DST" 2>/dev/null || true
fi

echo ""
echo "Instalación completada en: $APP_DST"
echo "Abriendo NetScan Local..."
open "$APP_DST"
