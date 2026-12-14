#!/usr/bin/env python3
"""
Script de compilación y empaquetado para NetScan Local.
1. Sincroniza netscan_local.py dentro de macOS/NetScan Local.app/Contents/Resources/
2. Verifica sintaxis Python y ejecuta toda la suite de pruebas unitarias
3. Genera dist/NetScan_Local_Universal.zip comprimido (ZIP_DEFLATED) con permisos Unix correctos
4. Calcula y guarda dist/SHA256SUMS.txt para verificación de integridad
"""

from __future__ import annotations

import hashlib
import py_compile
import shutil
import stat
import subprocess
import sys
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MAIN_SCRIPT = ROOT / "netscan_local.py"
MAC_SCRIPT = ROOT / "macOS" / "NetScan Local.app" / "Contents" / "Resources" / "netscan_local.py"
DIST_DIR = ROOT / "dist"
ZIP_PATH = DIST_DIR / "NetScan_Local_Universal.zip"
SHA_PATH = DIST_DIR / "SHA256SUMS.txt"

INCLUDE_FILES = [
    "LICENSE",
    "LEEME.txt",
    "README.md",
    "netscan_local.py",
    "Linux/Iniciar_NetScan_Linux.sh",
    "Linux/Instalar_Linux.sh",
    "Windows/Iniciar_NetScan_Windows.bat",
    "macOS/Instalar_Mac.command",
    "macOS/NetScan Local.app/Contents/Info.plist",
    "macOS/NetScan Local.app/Contents/MacOS/NetScanLocal",
    "macOS/NetScan Local.app/Contents/Resources/AppIcon.icns",
    "macOS/NetScan Local.app/Contents/Resources/netscan_local.py",
]

EXECUTABLE_FILES = {
    "netscan_local.py",
    "Linux/Iniciar_NetScan_Linux.sh",
    "Linux/Instalar_Linux.sh",
    "macOS/Instalar_Mac.command",
    "macOS/NetScan Local.app/Contents/MacOS/NetScanLocal",
    "macOS/NetScan Local.app/Contents/Resources/netscan_local.py",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    print("1) Sincronizando netscan_local.py en macOS/NetScan Local.app...")
    MAC_SCRIPT.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(MAIN_SCRIPT, MAC_SCRIPT)

    print("2) Validando sintaxis Python...")
    py_compile.compile(str(MAIN_SCRIPT), doraise=True)
    py_compile.compile(str(MAC_SCRIPT), doraise=True)

    print("3) Ejecutando suite de pruebas unitarias...")
    test_cmd = [sys.executable, "-m", "unittest", "discover", "-s", str(ROOT / "tests"), "-v"]
    proc = subprocess.run(test_cmd, check=False)
    if proc.returncode != 0:
        print("Error: Fallaron las pruebas unitarias. Abortando empaquetado.", file=sys.stderr)
        sys.exit(proc.returncode)

    print("4) Empaquetando dist/NetScan_Local_Universal.zip con compresión ZIP_DEFLATED...")
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(ZIP_PATH, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel in INCLUDE_FILES:
            src = ROOT / rel
            if not src.exists():
                raise FileNotFoundError(f"Falta archivo requerido: {rel}")
            info = zipfile.ZipInfo(rel, date_time=time.localtime(src.stat().st_mtime)[:6])
            info.compress_type = zipfile.ZIP_DEFLATED
            mode = 0o755 if rel in EXECUTABLE_FILES else 0o644
            info.external_attr = ((stat.S_IFREG | mode) << 16)
            zf.writestr(info, src.read_bytes())

    digest = sha256_file(ZIP_PATH)
    SHA_PATH.write_text(f"{digest}  {ZIP_PATH.name}\n", encoding="utf-8")

    size_kb = ZIP_PATH.stat().st_size / 1024.0
    print(f"5) SHA256 generado: {digest}")
    print(f"OK! Paquete listo: {ZIP_PATH} ({size_kb:.1f} KB)")
    print(f"    Checksums:     {SHA_PATH}")


if __name__ == "__main__":
    main()
