<p align="center">
  <a href="https://ormayjcapote.github.io/netscan-local/">
    <img src="docs/og-preview.png" alt="NetScan Local v2.0 — LAN & Wi-Fi Network Scanner" width="100%" />
  </a>
</p>

<h1 align="center">NetScan Local v2.0</h1>

<p align="center">
  <strong>Escáner de red local (LAN Ethernet y Wireless Wi-Fi) multiplataforma sin dependencias externas</strong><br />
  <strong>Cross-platform Local Network Scanner (LAN Ethernet &amp; Wireless Wi-Fi) — Zero external dependencies</strong>
</p>

<p align="center">
  <a href="https://github.com/ormayjcapote/netscan-local/releases/latest">
    <img src="https://img.shields.io/github/v/release/ormayjcapote/netscan-local?style=flat-square&color=38bdf8&label=Release" alt="Latest Release" />
  </a>
  <a href="https://github.com/ormayjcapote/netscan-local/releases/latest">
    <img src="https://img.shields.io/github/downloads/ormayjcapote/netscan-local/total?style=flat-square&color=2dd4bf&label=Downloads" alt="Total Downloads" />
  </a>
  <a href="https://github.com/ormayjcapote/netscan-local/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/ormayjcapote/netscan-local/ci.yml?branch=main&style=flat-square&label=CI%20Tests" alt="CI Tests" />
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/License-MIT-34d399?style=flat-square" alt="MIT License" />
  </a>
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-6366f1?style=flat-square" alt="Platforms" />
  <img src="https://img.shields.io/badge/Python-3.9%2B%20(Zero%20Deps)-f59e0b?style=flat-square" alt="Python 3.9+" />
</p>

<p align="center">
  <a href="https://github.com/ormayjcapote/netscan-local/releases/latest/download/NetScan_Local_v2.0.0_macOS.dmg"><strong> Descargar macOS Nativa Swift (.dmg)</strong></a>
  &nbsp;•&nbsp;
  <a href="https://github.com/ormayjcapote/netscan-local/releases/latest/download/NetScan_Local_Universal.zip"><strong>⬇ Descargar v2.0 (ZIP Universal)</strong></a>
  &nbsp;•&nbsp;
  <a href="https://ormayjcapote.github.io/netscan-local/"><strong>🌐 Sitio Web Oficial</strong></a>
  &nbsp;•&nbsp;
  <a href="https://github.com/ormayjcapote/netscan-local/releases"><strong>📦 Releases &amp; SHA256</strong></a>
  &nbsp;•&nbsp;
  <a href="https://www.paypal.com/donate/?business=ormayjcapote%40gmail.com&no_recurring=0&item_name=NetScan+Local&currency_code=USD"><strong>♥ Donar con PayPal</strong></a>
</p>

Creada por / Created by **Ormay Jimenez** — [ormayjcapote@gmail.com](mailto:ormayjcapote@gmail.com)

---

## Capturas de pantalla / Screenshots

<p align="center">
  <img src="docs/screenshots/macos-dark.png" alt="NetScan Local v2.0 — Native macOS SwiftUI (Dark Mode)" width="100%" />
</p>

<table>
  <tr>
    <td width="60%" align="center">
      <img src="docs/screenshots/macos-light.png" alt="NetScan Local v2.0 — Light Mode (EN)" width="100%" /><br />
      <sub><strong>Modo Claro (EN/ES) / Light Mode</strong> — Interfaces LAN &amp; Wi-Fi, filtros y exportación CSV/JSON</sub>
    </td>
    <td width="40%" align="center">
      <img src="docs/screenshots/deep-scan.png" alt="NetScan Local v2.0 — Deep Port Scan" width="100%" /><br />
      <sub><strong>Escaneo profundo de puertos / Deep Port Scan</strong> — Top 76 puertos o rangos propios con acceso web directo</sub>
    </td>
  </tr>
</table>

---

## Español

### Características principales (v2.0)
- **Detección automática de redes LAN y Wireless (Wi-Fi):** muestra tu IP, MAC local, subred real, gateway predeterminado, SSID Wi-Fi y filtro opcional para interfaces virtuales (Docker, VPN, bridges).
- **Escaneo rápido en tiempo real y cancelable:** muestra los dispositivos en la tabla conforme se descubren, permite cancelar en curso y admite **rango CIDR manual** (hasta `/22`).
- **Descubrimiento enriquecido (100% Python stdlib):** combina ICMP multilingüe, sondas TCP, tabla ARP, **mDNS/Bonjour (`.local`)**, **NetBIOS (Windows/Samba)** y **SSDP/UPnP**, junto a una base ampliada de fabricantes MAC (OUI) y estimación de SO/tipo de dispositivo.
- **Historial y control de dispositivos:** detecta automáticamente dispositivos **NUEVOS** en escaneos posteriores, permite asignar **alias personalizados** persistentes, realizar **escaneo profundo de puertos** (Top 65 o personalizados), abrir servicios web con un clic (`http`/`https`) y enviar paquetes **Wake-on-LAN (WoL)**.
- **Privacidad y seguridad:** servidor local protegido con token de sesión CSRF y validación de `Host`/`Origin`, consultas ISP solo por **HTTPS** y **Modo 100% local** para operar sin tráfico externo.
- **Interfaz personalizable:** ventana independiente con preferencias persistentes, tema **Claro / Oscuro**, idioma **ES / EN**, ordenación por columnas, chips de filtro rápido, exportación **CSV / JSON** y modo consola (`--cli`).

### Instalación y uso por sistema operativo

#### Windows (10 / 11)
1. Descomprime `NetScan_Local_Universal.zip`.
2. Abre la carpeta `Windows` y haz doble clic en **`Iniciar_NetScan_Windows.bat`** (usa `pyw`/`pythonw` sin dejar consola abierta).
3. Si Python 3 no está instalado, el lanzador intentará instalarlo automáticamente con `winget`.

#### macOS (Intel `x86_64` y Apple Silicon `arm64`)
1. **App nativa en Swift + SwiftUI (recomendada, sin Python):** descarga **`NetScan_Local_v2.0.0_macOS.dmg`** (binario universal `arm64` + `x86_64`), ábrelo y arrastra **`NetScan Local.app`** a **`Applications`**. *(Si macOS Gatekeeper muestra un aviso la primera vez, clic derecho > Abrir o ejecuta `xattr -cr "/Applications/NetScan Local.app"`.)* Código fuente Swift disponible en `macOS_Swift/`.
2. **Alternativa Python ZIP:** descomprime `NetScan_Local_Universal.zip`, abre la carpeta `macOS` y haz doble clic en **`Instalar_Mac.command`**.

#### Linux (Arch Linux, Ubuntu, Debian, Fedora)
1. Descomprime `NetScan_Local_Universal.zip`.
2. Ejecuta `./Linux/Iniciar_NetScan_Linux.sh` para abrirla al instante, o `./Linux/Instalar_Linux.sh` para instalarla con icono SVG en tu menú de aplicaciones.

#### Modo terminal (cualquier sistema)
```bash
python3 netscan_local.py --cli
python3 netscan_local.py --cli --cidr 192.168.1.0/24 --offline
python3 netscan_local.py --wol AA:BB:CC:DD:EE:FF
```

---

## English

### Key Features (v2.0)
- **Automatic LAN & Wireless (Wi-Fi) detection:** displays local IP, MAC address, real subnet CIDR, default gateway, Wi-Fi SSID, and an optional toggle for virtual interfaces (Docker, VPN, bridges).
- **Fast live streaming & cancellable scans:** streams discovered devices directly into the table, supports mid-scan cancellation, and allows **manual CIDR ranges** (up to `/22`).
- **Rich zero-dependency discovery:** combines multilingual ICMP ping, TCP probes, ARP table, **mDNS/Bonjour (`.local`)**, **NetBIOS (Windows/Samba)**, and **SSDP/UPnP**, backed by an expanded MAC OUI vendor table and OS/device classification.
- **Device tracking & quick actions:** highlights **NEW** devices across scans, supports persistent custom **aliases**, on-demand **deep port scans** (Top 65 or custom ranges), clickable `http`/`https` service links, and **Wake-on-LAN (WoL)**.
- **Privacy & security:** local API hardened with per-session CSRF tokens and `Host`/`Origin` checks, **HTTPS-only** ISP detection, and a **100% Local mode** toggle to disable external requests.
- **Customizable UI:** standalone window with persistent preferences, **Light / Dark** theme, **ES / EN** switcher, sortable columns, quick filter chips, **CSV / JSON** export, and enhanced CLI mode.

### CLI Mode (any OS)
```bash
python3 netscan_local.py --cli
python3 netscan_local.py --cli --cidr 192.168.1.0/24 --offline
python3 netscan_local.py --wol AA:BB:CC:DD:EE:FF
```
