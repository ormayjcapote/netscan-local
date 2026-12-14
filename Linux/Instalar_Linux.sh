#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR="$HOME/.local/share/netscan-local"
ICON_DIR="$HOME/.local/share/icons/hicolor/scalable/apps"
ICON_FILE="$ICON_DIR/netscan-local.svg"
DESKTOP_FILE="$HOME/.local/share/applications/netscan-local.desktop"

mkdir -p "$APP_DIR" "$ICON_DIR" "$HOME/.local/share/applications"
cp "$ROOT/netscan_local.py" "$APP_DIR/netscan_local.py"

cat > "$ICON_FILE" << 'SVG'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <rect width="64" height="64" rx="14" fill="#0f172a" stroke="#38bdf8" stroke-opacity="0.45" stroke-width="2"/>
  <circle cx="32" cy="32" r="21" fill="none" stroke="#38bdf8" stroke-opacity="0.6" stroke-width="2"/>
  <circle cx="32" cy="32" r="12" fill="none" stroke="#2dd4bf" stroke-opacity="0.8" stroke-width="2"/>
  <line x1="32" y1="32" x2="46" y2="20" stroke="#94a3b8" stroke-width="2"/>
  <line x1="32" y1="32" x2="18" y2="23" stroke="#94a3b8" stroke-width="2"/>
  <line x1="32" y1="32" x2="42" y2="46" stroke="#94a3b8" stroke-width="2"/>
  <circle cx="32" cy="32" r="4" fill="#38bdf8"/>
  <circle cx="46" cy="20" r="3.5" fill="#34d399"/>
  <circle cx="18" cy="23" r="3.5" fill="#38bdf8"/>
  <circle cx="42" cy="46" r="3.5" fill="#818cf8"/>
</svg>
SVG

cat > "$DESKTOP_FILE" << DESKTOP
[Desktop Entry]
Type=Application
Name=NetScan Local
Comment=Escáner de red local LAN y Wireless v2.0 — Creada por Ormay Jimenez
Exec=python3 "$APP_DIR/netscan_local.py"
Icon=netscan-local
StartupWMClass=NetScanLocal
Terminal=false
Categories=Network;Utility;
DESKTOP

chmod +x "$APP_DIR/netscan_local.py"
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$HOME/.local/share/applications" 2>/dev/null || true
fi
echo "NetScan Local v2.0 instalado en $APP_DIR"
echo "Icono instalado en $ICON_FILE"
echo "Acceso directo creado en el menú de aplicaciones ($DESKTOP_FILE)."
nohup python3 "$APP_DIR/netscan_local.py" >/dev/null 2>&1 &
