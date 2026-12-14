#!/usr/bin/env python3
"""
Script para construir el instalador nativo de macOS (.dmg) para NetScan Local.
1. Sincroniza netscan_local.py dentro de macOS/NetScan Local.app/Contents/Resources/
2. Garantiza permisos ejecutables (+x), limpia atributos y aplica firma ad-hoc (codesign)
3. Prepara la carpeta de montaje con NetScan Local.app, acceso directo a /Applications y guía rápida
4. Genera dist/NetScan_Local_v2.0.0_macOS.dmg (UDZO comprimido) y verifica integridad con hdiutil
5. Actualiza dist/SHA256SUMS.txt con el hash SHA-256 del .dmg
"""

from __future__ import annotations

import hashlib
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MAIN_SCRIPT = ROOT / "netscan_local.py"
APP_SRC = ROOT / "macOS" / "NetScan Local.app"
DIST_DIR = ROOT / "dist"
SHA_PATH = DIST_DIR / "SHA256SUMS.txt"

README_MACOS = """NetScan Local — Instalador macOS (Intel & Apple Silicon)
========================================================

ESPAÑOL
-------
1. Arrastra "NetScan Local.app" hacia la carpeta "Applications".
2. Abre "NetScan Local" desde Aplicaciones o Launchpad.
3. Primer inicio (aviso de Gatekeeper): al ser software gratuito de código abierto sin certificado comercial de Apple, si macOS muestra un aviso de seguridad:
   - Haz clic derecho sobre "NetScan Local.app" -> Abrir -> Abrir.
   - O ejecuta una sola vez en Terminal:
     xattr -cr "/Applications/NetScan Local.app"
4. Requiere Python 3 (incluido con Homebrew, python.org o `xcode-select --install`).

ENGLISH
-------
1. Drag "NetScan Local.app" into the "Applications" folder.
2. Launch "NetScan Local" from Applications or Launchpad.
3. First launch (Gatekeeper notice): because this is free MIT open-source software without a paid Apple Developer certificate, if macOS shows a warning:
   - Right-click "NetScan Local.app" -> Open -> Open.
   - Or run once in Terminal:
     xattr -cr "/Applications/NetScan Local.app"
4. Requires Python 3 (Homebrew, python.org, or `xcode-select --install`).

Web / Releases: https://ormayjcapote.github.io/netscan-local/
GitHub:         https://github.com/ormayjcapote/netscan-local
"""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def read_app_version() -> str:
    plist_path = APP_SRC / "Contents" / "Info.plist"
    with plist_path.open("rb") as f:
        data = plistlib.load(f)
    return str(data.get("CFBundleShortVersionString", "2.0.0"))


def run(cmd: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=check, text=True, capture_output=True)


def update_sha256sums(dmg_path: Path) -> str:
    digest = sha256_file(dmg_path)
    entries: dict[str, str] = {}
    if SHA_PATH.exists():
        for line in SHA_PATH.read_text(encoding="utf-8").splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2:
                entries[parts[1].strip()] = parts[0].strip()
    entries[dmg_path.name] = digest
    lines = [f"{entries[name]}  {name}" for name in sorted(entries)]
    SHA_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return digest


def main() -> None:
    if sys.platform != "darwin":
        print("Error: build_dmg.py debe ejecutarse en macOS (requiere hdiutil).", file=sys.stderr)
        sys.exit(1)

    if not APP_SRC.is_dir():
        raise FileNotFoundError(f"No se encontró el paquete de app: {APP_SRC}")

    version = read_app_version()
    dmg_name = f"NetScan_Local_v{version}_macOS.dmg"
    dmg_path = DIST_DIR / dmg_name
    vol_name = f"NetScan Local {version}"

    print(f"1) Sincronizando netscan_local.py en {APP_SRC.name}...")
    mac_script = APP_SRC / "Contents" / "Resources" / "netscan_local.py"
    mac_script.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(MAIN_SCRIPT, mac_script)

    DIST_DIR.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="netscan_dmg_") as tmp_dir:
        stage_dir = Path(tmp_dir) / "stage"
        stage_dir.mkdir(parents=True, exist_ok=True)

        staged_app = stage_dir / APP_SRC.name
        print("2) Preparando bundle NetScan Local.app con permisos y firma ad-hoc...")
        shutil.copytree(APP_SRC, staged_app)

        os.chmod(staged_app / "Contents" / "MacOS" / "NetScanLocal", 0o755)
        os.chmod(staged_app / "Contents" / "Resources" / "netscan_local.py", 0o755)

        run(["xattr", "-cr", str(staged_app)], check=False)

        if shutil.which("codesign"):
            cs = run(["codesign", "--force", "--deep", "--sign", "-", str(staged_app)], check=False)
            if cs.returncode != 0:
                print(f"Error en codesign: {cs.stderr}", file=sys.stderr)
                sys.exit(cs.returncode)
            verify = run(["codesign", "--verify", "--deep", "--strict", str(staged_app)], check=False)
            if verify.returncode != 0:
                print(f"Error verificando firma: {verify.stderr}", file=sys.stderr)
                sys.exit(verify.returncode)
            print("   Firma ad-hoc verificada correctamente.")

        print("3) Agregando acceso directo a /Applications y guía de instalación...")
        os.symlink("/Applications", stage_dir / "Applications")
        (stage_dir / "LEEME_MACOS.txt").write_text(README_MACOS, encoding="utf-8")

        icns = staged_app / "Contents" / "Resources" / "AppIcon.icns"
        if icns.exists():
            vol_icon = stage_dir / ".VolumeIcon.icns"
            shutil.copy2(icns, vol_icon)
            if shutil.which("SetFile"):
                run(["SetFile", "-a", "C", str(stage_dir)], check=False)

        if dmg_path.exists():
            dmg_path.unlink()

        print(f"4) Creando imagen de disco comprimida {dmg_path.name}...")
        create_cmd = [
            "hdiutil",
            "create",
            "-volname",
            vol_name,
            "-srcfolder",
            str(stage_dir),
            "-ov",
            "-format",
            "UDZO",
            "-imagekey",
            "zlib-level=9",
            str(dmg_path),
        ]
        res = run(create_cmd, check=False)
        if res.returncode != 0:
            print(res.stdout)
            print(res.stderr, file=sys.stderr)
            sys.exit(res.returncode)

    print("5) Verificando integridad del .dmg con hdiutil verify...")
    ver = run(["hdiutil", "verify", str(dmg_path)], check=False)
    if ver.returncode != 0:
        print(ver.stdout)
        print(ver.stderr, file=sys.stderr)
        sys.exit(ver.returncode)

    digest = update_sha256sums(dmg_path)
    size_kb = dmg_path.stat().st_size / 1024.0
    print(f"6) SHA256 generado: {digest}")
    print(f"OK! Instalador DMG listo: {dmg_path} ({size_kb:.1f} KB)")
    print(f"    Checksums actualizados: {SHA_PATH}")


if __name__ == "__main__":
    main()
