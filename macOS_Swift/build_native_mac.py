#!/usr/bin/env python3
"""
Compila NetScan Local como aplicación nativa universal de macOS (Swift + SwiftUI,
arm64 + x86_64, sin Python ni Xcode completo — funciona solo con Command Line Tools)
y genera:
  - dist/NetScan Local.app  (app bundle nativa universal firmada ad-hoc)
  - dist/NetScan_Local_v2.0.0_macOS_Swift.dmg  (instalador DMG verificado)

Uso:
  python3 build_native_mac.py             # Compila, testea, empaqueta .app y .dmg
  python3 build_native_mac.py --no-dmg    # Compila, testea y empaqueta .app (sin hdiutil)
  python3 build_native_mac.py --dmg-only  # Solo crea y verifica el .dmg desde dist/NetScan Local.app
"""

from __future__ import annotations

import argparse
import hashlib
import os
import platform
import plistlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SWIFT_DIR = Path(__file__).resolve().parent
ROOT = SWIFT_DIR.parent
DIST_DIR = ROOT / "dist"
BUILD_DIR = SWIFT_DIR / ".swiftc_build"
ICON_SRC = ROOT / "macOS" / "NetScan Local.app" / "Contents" / "Resources" / "AppIcon.icns"
APP_VERSION = "2.0.0"

README_MACOS = """NetScan Local v2.0 (Native Swift) — macOS Universal (Apple Silicon & Intel)
===========================================================================

ESPAÑOL
-------
Aplicación 100% nativa de macOS escrita en Swift y SwiftUI (sin Python ni dependencias).
1. Arrastra "NetScan Local.app" a la carpeta "Applications".
2. Abre "NetScan Local" desde Aplicaciones o Launchpad.
3. Si macOS Gatekeeper muestra un aviso la primera vez (app open-source sin certificado comercial):
   - Haz clic derecho sobre "NetScan Local.app" -> Abrir -> Abrir.
   - O ejecuta una sola vez en Terminal:
     xattr -cr "/Applications/NetScan Local.app"

ENGLISH
-------
100% native macOS application written in Swift and SwiftUI (no Python, zero dependencies).
1. Drag "NetScan Local.app" into the "Applications" folder.
2. Launch "NetScan Local" from Applications or Launchpad.
3. If macOS Gatekeeper shows a notice on first launch (open-source app without a paid Apple cert):
   - Right-click "NetScan Local.app" -> Open -> Open.
   - Or run once in Terminal:
     xattr -cr "/Applications/NetScan Local.app"

Website: https://ormayjcapote.github.io/netscan-local/
GitHub:  https://github.com/ormayjcapote/netscan-local
"""


def run(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
    )
    if proc.returncode != 0:
        print("Command failed:", " ".join(cmd), file=sys.stderr)
        if proc.stdout:
            print(proc.stdout)
        if proc.stderr:
            print(proc.stderr, file=sys.stderr)
        sys.exit(proc.returncode)
    return proc


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_info_plist() -> bytes:
    plist = {
        "CFBundleDevelopmentRegion": "es",
        "CFBundleDisplayName": "NetScan Local",
        "CFBundleExecutable": "NetScanLocal",
        "CFBundleGetInfoString": f"NetScan Local {APP_VERSION} (Native Swift) — Creada por Ormay Jimenez",
        "CFBundleIconFile": "AppIcon",
        "CFBundleIdentifier": "com.ormayjimenez.netscanlocal",
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": "NetScan Local",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": APP_VERSION,
        "CFBundleVersion": "20",
        "LSArchitecturePriority": ["arm64", "x86_64"],
        "LSMinimumSystemVersion": "12.0",
        "NSHighResolutionCapable": True,
        "NSHumanReadableCopyright": "© 2026 Ormay Jimenez. MIT License.",
        "NSLocalNetworkUsageDescription": "NetScan Local escanea tu red local (LAN/Wi-Fi) para descubrir dispositivos conectados, resolver nombres mDNS/NetBIOS/SSDP y enviar Wake-on-LAN.",
    }
    return plistlib.dumps(plist, fmt=plistlib.FMT_XML)


def compile_and_package_app() -> Path:
    sdk_path = run(["xcrun", "--sdk", "macosx", "--show-sdk-path"]).stdout.strip()
    core_sources = sorted(str(p) for p in (SWIFT_DIR / "Sources" / "NetScanCore").glob("*.swift"))
    app_sources = sorted(str(p) for p in (SWIFT_DIR / "Sources" / "NetScanLocal").glob("*.swift"))
    test_source = str(SWIFT_DIR / "Tests" / "run_core_tests.swift")

    if BUILD_DIR.exists():
        shutil.rmtree(BUILD_DIR)
    BUILD_DIR.mkdir(parents=True, exist_ok=True)

    host_arch = platform.machine()  # x86_64 or arm64
    arches = ["x86_64", "arm64"]
    built_bins: list[Path] = []

    for arch in arches:
        arch_dir = BUILD_DIR / arch
        arch_dir.mkdir(parents=True, exist_ok=True)
        target = f"{arch}-apple-macos12.0"

        core_obj = arch_dir / "NetScanCore.o"
        core_lib = arch_dir / "libNetScanCore.a"
        core_mod = arch_dir / "NetScanCore.swiftmodule"
        app_bin = arch_dir / "NetScanLocal"

        print(f"1) Compilando NetScanCore ({arch})...")
        run([
            "swiftc", "-O", "-whole-module-optimization", "-parse-as-library",
            "-emit-object", "-emit-module",
            "-module-name", "NetScanCore",
            "-target", target, "-sdk", sdk_path,
            "-o", str(core_obj),
            "-emit-module-path", str(core_mod),
            *core_sources,
        ])
        run(["ar", "rcs", str(core_lib), str(core_obj)])

        if arch == host_arch:
            print(f"2) Compilando y ejecutando pruebas unitarias Swift ({arch})...")
            test_bin = arch_dir / "NetScanCoreTests"
            run([
                "swiftc", "-parse-as-library",
                "-target", target, "-sdk", sdk_path,
                "-I", str(arch_dir), "-L", str(arch_dir),
                test_source, "-lNetScanCore",
                "-framework", "CoreWLAN", "-framework", "Foundation",
                "-o", str(test_bin),
            ])
            test_res = run([str(test_bin)])
            print(test_res.stdout.strip())

        print(f"3) Compilando NetScanLocal SwiftUI ({arch})...")
        run([
            "swiftc", "-O", "-whole-module-optimization", "-parse-as-library",
            "-module-name", "NetScanLocal",
            "-target", target, "-sdk", sdk_path,
            "-I", str(arch_dir), "-L", str(arch_dir),
            *app_sources, "-lNetScanCore",
            "-framework", "SwiftUI",
            "-framework", "AppKit",
            "-framework", "CoreWLAN",
            "-framework", "Foundation",
            "-o", str(app_bin),
        ])
        built_bins.append(app_bin)

    universal_bin = BUILD_DIR / "NetScanLocal-universal"
    print("4) Uniendo binario universal (x86_64 + arm64) con lipo...")
    run(["lipo", "-create", *[str(b) for b in built_bins], "-output", str(universal_bin)])
    lipo_info = run(["lipo", "-info", str(universal_bin)]).stdout.strip()
    print(f"   {lipo_info}")

    print("5) Ensamblando dist/NetScan Local.app...")
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    app_out = DIST_DIR / "NetScan Local.app"
    if app_out.exists():
        shutil.rmtree(app_out)

    macos_dir = app_out / "Contents" / "MacOS"
    res_dir = app_out / "Contents" / "Resources"
    macos_dir.mkdir(parents=True, exist_ok=True)
    res_dir.mkdir(parents=True, exist_ok=True)

    target_bin = macos_dir / "NetScanLocal"
    shutil.copy2(universal_bin, target_bin)
    os.chmod(target_bin, 0o755)

    (app_out / "Contents" / "Info.plist").write_bytes(build_info_plist())
    if ICON_SRC.exists():
        shutil.copy2(ICON_SRC, res_dir / "AppIcon.icns")

    run(["xattr", "-cr", str(app_out)])
    run(["codesign", "--force", "--deep", "--sign", "-", str(app_out)])
    run(["codesign", "--verify", "--deep", "--strict", str(app_out)])
    print(f"   App nativa firmada y verificada: {app_out}")
    return app_out


def package_dmg(app_out: Path) -> Path:
    if not app_out.is_dir():
        raise FileNotFoundError(f"No se encontró {app_out}")
    dmg_path = DIST_DIR / f"NetScan_Local_v{APP_VERSION}_macOS_Swift.dmg"
    print(f"6) Creando instalador nativo {dmg_path.name}...")
    with tempfile.TemporaryDirectory(prefix="netscan_swift_dmg_") as td:
        stage = Path(td) / "stage"
        stage.mkdir(parents=True, exist_ok=True)
        shutil.copytree(app_out, stage / "NetScan Local.app")
        os.symlink("/Applications", stage / "Applications")
        (stage / "LEEME_MACOS.txt").write_text(README_MACOS, encoding="utf-8")
        if ICON_SRC.exists():
            shutil.copy2(ICON_SRC, stage / ".VolumeIcon.icns")
            if shutil.which("SetFile"):
                subprocess.run(["SetFile", "-a", "C", str(stage)], check=False)

        if dmg_path.exists():
            dmg_path.unlink()

        run([
            "hdiutil", "create",
            "-volname", f"NetScan Local {APP_VERSION}",
            "-srcfolder", str(stage),
            "-ov", "-format", "UDZO", "-imagekey", "zlib-level=9",
            str(dmg_path),
        ])

    print("7) Verificando integridad con hdiutil verify...")
    run(["hdiutil", "verify", str(dmg_path)])

    digest = sha256_file(dmg_path)
    size_kb = dmg_path.stat().st_size / 1024.0
    print(f"OK! Instalador DMG nativo listo: {dmg_path} ({size_kb:.1f} KB)")
    print(f"    SHA256:                      {digest}")
    return dmg_path


def main() -> None:
    if sys.platform != "darwin":
        print("Error: este script debe ejecutarse en macOS.", file=sys.stderr)
        sys.exit(1)

    parser = argparse.ArgumentParser()
    parser.add_argument("--no-dmg", action="store_true", help="Compila y empaqueta .app sin crear .dmg")
    parser.add_argument("--dmg-only", action="store_true", help="Solo crea el .dmg desde dist/NetScan Local.app")
    args = parser.parse_args()

    app_out = DIST_DIR / "NetScan Local.app"
    if not args.dmg_only:
        app_out = compile_and_package_app()
    if not args.no_dmg:
        package_dmg(app_out)


if __name__ == "__main__":
    main()
