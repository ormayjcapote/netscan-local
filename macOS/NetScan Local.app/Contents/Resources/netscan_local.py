#!/usr/bin/env python3
"""
NetScan Local 2.0 — Escáner de Red Local (LAN y Wireless/Wi-Fi)
Aplicación multiplataforma (Linux, macOS y Windows) sin dependencias externas.
Incluye interfaz web local moderna, descubrimiento mDNS/NetBIOS/SSDP,
historial de dispositivos nuevos, alias, Wake-on-LAN y modo CLI.

Uso:
  python3 netscan_local.py                # Inicia la interfaz en ventana independiente
  python3 netscan_local.py --cli          # Escaneo rápido en terminal
  python3 netscan_local.py --cidr 192.168.1.0/24 --cli
  python3 netscan_local.py --wol AA:BB:CC:DD:EE:FF
  python3 netscan_local.py --port 8765    # Especificar puerto HTTP local
"""

from __future__ import annotations

__author__ = "Ormay Jimenez"
__author_email__ = "ormayjcapote@gmail.com"
__version__ = "2.0.0"
PAYPAL_DONATE_URL = (
    "https://www.paypal.com/donate/?business=ormayjcapote%40gmail.com"
    "&no_recurring=0&item_name=NetScan+Local&currency_code=USD"
)

import argparse
import concurrent.futures
import csv
import http.server
import io
import ipaddress
import json
import os
import platform
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import uuid
import webbrowser
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

MAX_SCAN_HOSTS = 1024
MAX_REQUEST_BODY = 65536
SESSION_TOKEN = secrets.token_urlsafe(24)

# Puertos comunes para escaneo rápido
COMMON_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    53: "DNS",
    80: "HTTP",
    139: "NetBIOS",
    443: "HTTPS",
    445: "SMB",
    548: "AFP",
    554: "RTSP",
    631: "IPP/Impresora",
    1883: "MQTT",
    3306: "MySQL",
    3389: "RDP",
    5000: "UPnP/Web",
    5357: "WSDAPI",
    5900: "VNC",
    8000: "HTTP-Alt",
    8008: "Chromecast",
    8080: "HTTP-Proxy",
    8123: "Home Assistant",
    8443: "HTTPS-Alt",
    9100: "Impresora-RAW",
    62078: "Apple iOS",
}

# Puertos extendidos para escaneo profundo bajo demanda por host
DEEP_PORTS: dict[int, str] = {
    **COMMON_PORTS,
    25: "SMTP",
    67: "DHCP",
    69: "TFTP",
    81: "HTTP-Alt",
    88: "Kerberos",
    110: "POP3",
    111: "RPCbind",
    123: "NTP",
    135: "MSRPC",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    515: "LPD/Impresora",
    587: "SMTP-TLS",
    636: "LDAPS",
    873: "Rsync",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle DB",
    1723: "PPTP",
    2049: "NFS",
    2222: "SSH-Alt",
    2375: "Docker",
    2376: "Docker-TLS",
    3000: "Web/Dev",
    3128: "Squid Proxy",
    3268: "LDAP-GC",
    4443: "HTTPS-Alt",
    5001: "Synology HTTPS",
    5060: "SIP",
    5432: "PostgreSQL",
    5672: "RabbitMQ",
    5985: "WinRM",
    5986: "WinRM-SSL",
    6379: "Redis",
    6443: "Kubernetes API",
    7000: "AirPlay",
    7070: "RTSP/Web",
    8006: "Proxmox",
    8009: "Chromecast-Cast",
    8081: "Web-Alt",
    8096: "Jellyfin/Emby",
    8200: "DLNA/MiniDLNA",
    8291: "MikroTik Winbox",
    8888: "HTTP-Alt",
    9000: "Portainer/Web",
    9090: "Cockpit/Prometheus",
    9200: "Elasticsearch",
    10000: "Webmin",
    27017: "MongoDB",
    32400: "Plex",
}

WEB_PORTS = {80, 81, 443, 3000, 4443, 5000, 5001, 8000, 8006, 8008, 8080, 8081, 8096, 8123, 8443, 8888, 9000, 9090, 10000, 32400}
HTTPS_PORTS = {443, 4443, 5001, 8006, 8443}

# Prefijos MAC (OUI) ampliados para identificación local sin conexión a internet
OUI_VENDORS: dict[str, str] = {
    # Virtualización / Contenedores
    "00:0C:29": "VMware",
    "00:50:56": "VMware",
    "00:05:69": "VMware",
    "00:1C:14": "VMware",
    "08:00:27": "Oracle VirtualBox",
    "52:54:00": "QEMU/KVM",
    "00:15:5D": "Microsoft Hyper-V",
    "00:16:3E": "Xen / Virtual",
    "00:1C:42": "Parallels",
    "02:42:AC": "Docker",
    "BC:24:11": "Proxmox",
    # Raspberry Pi / SBC
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "D8:3A:DD": "Raspberry Pi",
    "2C:CF:67": "Raspberry Pi",
    "28:CD:C1": "Raspberry Pi",
    # Apple
    "00:03:93": "Apple",
    "00:0A:95": "Apple",
    "00:17:F2": "Apple",
    "00:1A:79": "Apple",
    "00:1B:63": "Apple",
    "00:1C:B3": "Apple",
    "00:1E:C2": "Apple",
    "00:23:DF": "Apple",
    "00:25:00": "Apple",
    "00:26:BB": "Apple",
    "00:50:E4": "Apple",
    "14:7D:DA": "Apple",
    "18:AF:61": "Apple",
    "20:C9:D0": "Apple",
    "28:CF:E9": "Apple",
    "34:36:3B": "Apple",
    "38:F9:D3": "Apple",
    "3C:15:C2": "Apple",
    "3C:22:FB": "Apple",
    "40:6C:8F": "Apple",
    "4C:32:75": "Apple",
    "5C:F9:38": "Apple",
    "60:F8:1D": "Apple",
    "64:76:BA": "Apple",
    "68:96:7B": "Apple",
    "70:56:81": "Apple",
    "78:31:C1": "Apple",
    "7C:D1:C3": "Apple",
    "80:E6:50": "Apple",
    "84:38:35": "Apple",
    "88:66:5A": "Apple",
    "8C:85:90": "Apple",
    "90:72:40": "Apple",
    "98:01:A7": "Apple",
    "A4:83:E7": "Apple",
    "A8:60:B6": "Apple",
    "AC:BC:32": "Apple",
    "B8:E8:56": "Apple",
    "BC:D0:74": "Apple",
    "C8:2A:14": "Apple",
    "D0:03:4B": "Apple",
    "DC:A9:04": "Apple",
    "E0:AC:CB": "Apple",
    "F0:18:98": "Apple",
    "F4:5C:89": "Apple",
    "F8:FF:C2": "Apple",
    # Routers / Redes: TP-Link, Mercusys, Tenda, D-Link, Linksys, Netgear, Ubiquiti, MikroTik, Cisco, Aruba, ZTE
    "00:1D:0F": "TP-Link",
    "14:CC:20": "TP-Link",
    "18:A6:F7": "TP-Link",
    "30:B5:C2": "TP-Link",
    "50:C7:BF": "TP-Link",
    "60:E3:27": "TP-Link",
    "74:DA:88": "TP-Link",
    "98:DA:C4": "TP-Link",
    "AC:84:C6": "TP-Link",
    "B0:BE:76": "TP-Link",
    "C0:25:E9": "TP-Link",
    "D8:07:B6": "TP-Link",
    "E8:DE:27": "TP-Link",
    "F4:F2:6D": "TP-Link",
    "54:AF:97": "TP-Link",
    "3C:84:6A": "TP-Link",
    "C4:E9:84": "TP-Link",
    "00:18:E7": "D-Link",
    "00:1B:11": "D-Link",
    "00:1E:58": "D-Link",
    "1C:7E:E5": "D-Link",
    "28:10:7B": "D-Link",
    "B8:A3:86": "D-Link",
    "C8:BE:19": "D-Link",
    "00:14:BF": "Linksys",
    "00:18:39": "Cisco-Linksys",
    "C0:56:27": "Linksys",
    "68:7F:74": "Linksys",
    "00:1B:2F": "Netgear",
    "00:1F:33": "Netgear",
    "00:24:B2": "Netgear",
    "04:A1:51": "Netgear",
    "20:4E:7F": "Netgear",
    "28:C6:8E": "Netgear",
    "44:94:FC": "Netgear",
    "A0:40:A0": "Netgear",
    "C0:3F:0E": "Netgear",
    "E4:F4:C6": "Netgear",
    "04:18:D6": "Ubiquiti",
    "18:E8:29": "Ubiquiti",
    "24:A4:3C": "Ubiquiti",
    "68:D7:9A": "Ubiquiti",
    "74:5C:AA": "Ubiquiti",
    "74:83:C2": "Ubiquiti",
    "78:8A:20": "Ubiquiti",
    "80:2A:A8": "Ubiquiti",
    "E0:63:DA": "Ubiquiti",
    "F0:9F:C2": "Ubiquiti",
    "FC:EC:DA": "Ubiquiti",
    "00:0C:42": "MikroTik",
    "4C:5E:0C": "MikroTik",
    "64:D1:54": "MikroTik",
    "74:4D:28": "MikroTik",
    "B8:69:F4": "MikroTik",
    "CC:2D:E0": "MikroTik",
    "D4:01:C3": "MikroTik",
    "DC:2C:6E": "MikroTik",
    "E4:8D:8C": "MikroTik",
    "00:18:0A": "Cisco Meraki",
    "0C:8D:DB": "Cisco Meraki",
    "00:1E:BD": "Cisco",
    "00:26:0B": "Cisco",
    "00:0B:86": "Aruba Networks",
    "24:DE:C6": "Aruba Networks",
    "9C:1C:12": "Aruba Networks",
    "C8:3A:35": "Tenda",
    "CC:2D:21": "Tenda",
    "D8:32:14": "Tenda",
    "00:19:C6": "ZTE",
    "2C:95:7F": "ZTE",
    "34:E0:CF": "ZTE",
    "54:22:F8": "ZTE",
    "74:A7:8E": "ZTE",
    "C8:64:C7": "ZTE",
    "00:E0:FC": "Huawei",
    "04:BD:70": "Huawei",
    "14:B9:68": "Huawei",
    "20:F3:A3": "Huawei",
    "28:31:52": "Huawei",
    "48:46:FB": "Huawei",
    "5C:C3:07": "Huawei",
    "70:72:3C": "Huawei",
    "88:E3:AB": "Huawei",
    "AC:E2:15": "Huawei",
    "D4:6A:A8": "Huawei",
    "E0:24:7F": "Huawei",
    "F4:E3:FB": "Huawei",
    "74:23:44": "Xiaomi",
    # IoT / Smart Home / Audio / Streaming
    "00:17:88": "Philips Hue",
    "EC:B5:FA": "Philips Hue",
    "24:0A:C4": "Espressif (ESP32/IoT)",
    "30:AE:A4": "Espressif (ESP32/IoT)",
    "A4:CF:12": "Espressif (ESP32/IoT)",
    "CC:50:E3": "Espressif (ESP32/IoT)",
    "84:F3:EB": "Espressif (ESP8266/IoT)",
    "DC:4F:22": "Espressif (ESP/IoT)",
    "5C:CF:7F": "Espressif (ESP/IoT)",
    "B4:E6:2D": "Espressif (ESP/IoT)",
    "48:3F:DA": "Espressif (ESP/IoT)",
    "7C:9E:BD": "Espressif (ESP32/IoT)",
    "C8:C9:A3": "Espressif (ESP32/IoT)",
    "E8:DB:84": "Espressif (ESP/IoT)",
    "10:D5:61": "Tuya Smart IoT",
    "50:8A:06": "Tuya Smart IoT",
    "D8:1F:12": "Tuya Smart IoT",
    "E8:68:E7": "Shelly IoT",
    "3C:61:05": "Shelly / Espressif IoT",
    "00:0E:58": "Sonos",
    "5C:AA:FD": "Sonos",
    "94:9F:3E": "Sonos",
    "B8:E9:37": "Sonos",
    "48:A6:B8": "Sonos",
    "00:09:B0": "Onkyo",
    "00:05:CD": "Denon",
    "00:11:D9": "TiVo",
    "00:FC:8B": "Amazon (Echo/Fire)",
    "18:74:2E": "Amazon (Echo/Fire)",
    "34:D2:70": "Amazon (Echo/Fire)",
    "40:B4:CD": "Amazon (Echo/Fire)",
    "44:65:0D": "Amazon (Echo/Fire)",
    "50:DC:E7": "Amazon (Echo/Fire)",
    "68:37:E9": "Amazon (Echo/Fire)",
    "74:C2:46": "Amazon (Echo/Fire)",
    "84:D6:D0": "Amazon (Echo/Fire)",
    "A0:02:DC": "Amazon (Echo/Fire)",
    "F0:27:2D": "Amazon (Echo/Fire)",
    "F0:D2:F1": "Amazon (Echo/Fire)",
    "B0:A7:37": "Roku",
    "AC:3A:7A": "Roku",
    "B8:3E:59": "Roku",
    "C8:3A:6B": "Roku",
    "D8:31:34": "Roku",
    "DC:3A:5E": "Roku",
    "34:3E:A4": "Ring (Smart Home)",
    "50:14:79": "Ring (Smart Home)",
    # Google / Chromecast / Nest
    "00:1A:11": "Google",
    "1C:F2:9A": "Google",
    "3C:5A:B4": "Google",
    "48:D6:D5": "Google",
    "54:60:09": "Google",
    "94:EB:2C": "Google",
    "A4:77:33": "Google",
    "D4:F5:47": "Google",
    "F4:F5:D8": "Google",
    "18:B4:30": "Google Nest",
    "64:16:66": "Google Nest",
    # Microsoft / Consolas
    "00:50:F2": "Microsoft",
    "28:18:78": "Microsoft",
    "7C:1E:52": "Microsoft",
    "00:22:48": "Microsoft Xbox",
    "7C:ED:8D": "Microsoft Xbox",
    "00:04:1F": "Sony PlayStation",
    "00:19:C5": "Sony PlayStation",
    "28:0D:FC": "Sony PlayStation",
    "70:9E:29": "Sony PlayStation",
    "F8:46:1C": "Sony PlayStation",
    "00:17:AB": "Nintendo",
    "00:1F:32": "Nintendo",
    "34:AF:2C": "Nintendo",
    "58:BD:A3": "Nintendo",
    "7C:BB:8A": "Nintendo",
    "98:B6:E9": "Nintendo",
    "E8:4E:CE": "Nintendo",
    # TVs / Electrónica: LG, Sony
    "00:1C:62": "LG Electronics",
    "00:E0:91": "LG Electronics",
    "10:F9:6F": "LG Electronics",
    "20:3D:BD": "LG Electronics",
    "34:4D:F7": "LG Electronics",
    "58:A2:B5": "LG Electronics",
    "64:99:5D": "LG Electronics",
    "78:5D:C8": "LG Electronics",
    "A8:23:FE": "LG Electronics",
    "C4:36:6C": "LG Electronics",
    "00:13:A9": "Sony",
    "00:1A:80": "Sony",
    "30:17:C8": "Sony",
    "54:42:49": "Sony",
    "AC:9B:0A": "Sony",
    "FC:F1:52": "Sony",
    # PC / Placas / NICs: Intel, Realtek, Broadcom, Gigabyte, ASUS, Dell, Lenovo, HP, Acer, MSI, NVIDIA
    "00:1E:67": "Intel",
    "00:1F:3B": "Intel",
    "00:21:6A": "Intel",
    "00:24:D7": "Intel",
    "10:02:B5": "Intel",
    "34:13:E8": "Intel",
    "3C:97:0E": "Intel",
    "48:51:B7": "Intel",
    "68:05:CA": "Intel",
    "80:86:F2": "Intel",
    "8C:8D:28": "Intel",
    "94:65:9C": "Intel",
    "A4:4C:C8": "Intel",
    "B4:B6:76": "Intel",
    "D8:FC:93": "Intel",
    "E4:B3:18": "Intel",
    "F4:8C:50": "Intel",
    "00:E0:4C": "Realtek",
    "52:54:0A": "Realtek",
    "00:0A:CD": "Realtek",
    "00:10:18": "Broadcom",
    "00:0A:F7": "Broadcom",
    "1C:1B:0D": "Gigabyte",
    "40:8D:5C": "Gigabyte",
    "74:D4:35": "Gigabyte",
    "E0:D5:5E": "Gigabyte",
    "00:1D:60": "ASUS",
    "04:D4:C4": "ASUS",
    "1C:87:2C": "ASUS",
    "2C:56:DC": "ASUS",
    "38:D5:47": "ASUS",
    "50:46:5D": "ASUS",
    "AC:9E:17": "ASUS",
    "F4:6D:04": "ASUS",
    "4C:ED:FB": "ASUS",
    "00:14:22": "Dell",
    "18:03:73": "Dell",
    "24:B6:FD": "Dell",
    "54:9F:35": "Dell",
    "B8:CA:3A": "Dell",
    "D4:BE:D9": "Dell",
    "F8:B1:56": "Dell",
    "00:21:CC": "Lenovo",
    "28:D2:44": "Lenovo",
    "54:EE:75": "Lenovo",
    "98:FA:9B": "Lenovo",
    "C8:5B:76": "Lenovo",
    "00:23:5A": "Acer",
    "20:6A:8A": "Acer",
    "C0:98:79": "Acer",
    "4C:CC:6A": "MSI",
    "D8:CB:8A": "MSI",
    "00:04:4B": "NVIDIA",
    "48:B0:2D": "NVIDIA",
    # Móviles: Samsung, Xiaomi, Motorola, OnePlus, OPPO
    "00:12:FB": "Samsung",
    "00:16:32": "Samsung",
    "00:21:19": "Samsung",
    "38:AA:3C": "Samsung",
    "50:CC:F8": "Samsung",
    "84:25:DB": "Samsung",
    "94:35:0A": "Samsung",
    "BC:14:85": "Samsung",
    "CC:07:AB": "Samsung",
    "E4:7C:F9": "Samsung",
    "24:4B:81": "Samsung",
    "78:47:1D": "Samsung",
    "A0:82:1F": "Samsung",
    "28:6C:07": "Xiaomi",
    "34:CE:00": "Xiaomi",
    "64:09:80": "Xiaomi",
    "78:11:DC": "Xiaomi",
    "9C:99:A0": "Xiaomi",
    "F8:A4:5F": "Xiaomi",
    "50:EC:50": "Xiaomi",
    "B0:E2:35": "Xiaomi",
    "00:1B:52": "Motorola",
    "14:30:C6": "Motorola",
    "40:78:6A": "Motorola",
    "90:68:C3": "Motorola",
    "CC:C3:EA": "Motorola",
    "C0:EE:FB": "OnePlus",
    "94:65:2D": "OnePlus",
    "AC:37:43": "HTC / Android",
    # NAS / Servidores
    "00:08:9B": "ICP / QNAP NAS",
    "24:5E:BE": "QNAP NAS",
    "00:11:32": "Synology NAS",
    "90:09:D0": "Synology NAS",
    # Impresoras: HP, Canon, Epson, Brother, Xerox
    "00:01:E6": "HP",
    "00:10:83": "HP",
    "00:14:38": "HP",
    "00:1B:78": "HP",
    "00:21:5A": "HP",
    "00:23:7D": "HP",
    "00:25:B3": "HP",
    "00:30:6E": "HP",
    "3C:D9:2B": "HP",
    "64:51:06": "HP",
    "94:57:A5": "HP",
    "A0:D3:C1": "HP",
    "D4:6A:6A": "HP",
    "EC:B1:D7": "HP",
    "00:00:85": "Canon",
    "00:1E:8F": "Canon",
    "18:0C:AC": "Canon",
    "88:87:17": "Canon",
    "F4:81:39": "Canon",
    "00:00:48": "Epson",
    "00:26:AB": "Epson",
    "44:D2:44": "Epson",
    "64:EB:8C": "Epson",
    "A4:D7:3C": "Epson",
    "00:1B:A9": "Brother",
    "00:80:77": "Brother",
    "30:05:5C": "Brother",
    "B4:22:00": "Brother",
    "00:00:AA": "Xerox",
    "9C:93:4E": "Xerox",
}

VIRTUAL_IFACE_PREFIXES_LINUX = (
    "lo", "docker", "veth", "br-", "virbr", "tailscale", "tun", "tap", "wg", "cni", "flannel", "podman", "lxc", "vboxnet", "vmnet",
)


@dataclass
class NetworkInterface:
    name: str
    conn_type: str  # "LAN" o "Wireless"
    ip: str
    prefix: int
    cidr: str
    gateway: str = ""
    ssid: str = ""
    mac: str = ""
    is_default: bool = False
    is_virtual: bool = False
    state: str = "UP"


@dataclass
class HostResult:
    ip: str
    hostname: str = ""
    alias: str = ""
    mac: str = ""
    vendor: str = "Desconocido"
    latency_ms: float | None = None
    ttl: int | None = None
    os_name: str = "Desconocido"
    open_ports: list[int] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
    device_type: str = "Dispositivo"
    discovery_note: str = ""
    is_gateway: bool = False
    is_self: bool = False
    is_new: bool = False


# =============================================================================
# Persistencia local (configuración, alias de dispositivos e historial)
# =============================================================================
STORAGE_LOCK = threading.Lock()


def get_app_data_dir() -> Path:
    custom = os.environ.get("NETSCAN_DATA_DIR")
    if custom:
        base = Path(custom)
    else:
        system = platform.system()
        if system == "Darwin":
            base = Path.home() / "Library" / "Application Support" / "NetScan Local"
        elif system == "Windows":
            appdata = os.environ.get("APPDATA") or str(Path.home())
            base = Path(appdata) / "NetScan Local"
        else:
            xdg = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
            base = Path(xdg) / "netscan-local"
    try:
        base.mkdir(parents=True, exist_ok=True)
    except Exception:
        base = Path.cwd() / ".netscan_data"
        base.mkdir(parents=True, exist_ok=True)
    return base


def _read_json_file(path: Path, default: dict[str, Any]) -> dict[str, Any]:
    try:
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return dict(default)


def _write_json_file(path: Path, data: dict[str, Any]) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(path)
    except Exception:
        pass


def load_settings() -> dict[str, Any]:
    defaults = {
        "theme": "dark",
        "lang": "es",
        "offline_mode": False,
        "show_virtual_ifaces": False,
        "scan_ports": True,
    }
    with STORAGE_LOCK:
        stored = _read_json_file(get_app_data_dir() / "settings.json", {})
        return {**defaults, **stored}


def save_settings(updates: dict[str, Any]) -> dict[str, Any]:
    allowed = {"theme", "lang", "offline_mode", "show_virtual_ifaces", "scan_ports"}
    with STORAGE_LOCK:
        path = get_app_data_dir() / "settings.json"
        cur = _read_json_file(path, {
            "theme": "dark",
            "lang": "es",
            "offline_mode": False,
            "show_virtual_ifaces": False,
            "scan_ports": True,
        })
        for k, v in updates.items():
            if k in allowed:
                cur[k] = v
        _write_json_file(path, cur)
        return cur


def load_device_store() -> dict[str, Any]:
    with STORAGE_LOCK:
        return _read_json_file(get_app_data_dir() / "devices.json", {"scan_count": 0, "devices": {}})


def update_device_alias(mac: str, alias: str) -> dict[str, Any]:
    norm = normalize_mac(mac)
    if not norm:
        raise ValueError("MAC inválida")
    clean_alias = alias.strip()[:80]
    with STORAGE_LOCK:
        path = get_app_data_dir() / "devices.json"
        store = _read_json_file(path, {"scan_count": 0, "devices": {}})
        devs = store.setdefault("devices", {})
        entry = devs.get(norm, {})
        entry["alias"] = clean_alias
        entry["updated_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
        devs[norm] = entry
        _write_json_file(path, store)
        return {"mac": norm, "alias": clean_alias}


def sync_scanned_devices(hosts: list[HostResult]) -> None:
    """Marca dispositivos nuevos (si ya hubo al menos un escaneo previo) y aplica alias guardados."""
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    with STORAGE_LOCK:
        path = get_app_data_dir() / "devices.json"
        store = _read_json_file(path, {"scan_count": 0, "devices": {}})
        scan_count = int(store.get("scan_count", 0))
        devs: dict[str, Any] = store.setdefault("devices", {})
        for h in hosts:
            key = normalize_mac(h.mac)
            if not key:
                continue
            existing = devs.get(key)
            if existing is None:
                h.is_new = scan_count > 0 and not h.is_self
                devs[key] = {
                    "alias": "",
                    "first_seen": now,
                    "last_seen": now,
                    "last_ip": h.ip,
                    "hostname": h.hostname,
                    "vendor": h.vendor,
                }
            else:
                h.alias = existing.get("alias", "")
                h.is_new = False
                existing["last_seen"] = now
                existing["last_ip"] = h.ip
                if h.hostname:
                    existing["hostname"] = h.hostname
                if h.vendor and h.vendor != "Desconocido":
                    existing["vendor"] = h.vendor
        store["scan_count"] = scan_count + 1
        _write_json_file(path, store)


# =============================================================================
# Utilidades multiplataforma, MAC, OUI y Wake-on-LAN
# =============================================================================
def _subprocess_kwargs() -> dict[str, Any]:
    kw: dict[str, Any] = {}
    if platform.system() == "Windows":
        kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return kw


def _decode_cmd_output(raw: bytes) -> str:
    if not raw:
        return ""
    if platform.system() == "Windows":
        for enc in ("utf-8", "oem", "cp850", "cp1252", "latin-1"):
            try:
                return raw.decode(enc).strip()
            except Exception:
                continue
    return raw.decode("utf-8", errors="replace").strip()


def run_cmd(cmd: list[str], timeout: float = 3.0) -> str:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout,
            check=False,
            **_subprocess_kwargs(),
        )
        return _decode_cmd_output(proc.stdout)
    except Exception:
        return ""


def normalize_mac(mac: str) -> str:
    if not mac:
        return ""
    cleaned = mac.strip().upper().replace("-", ":")
    parts = cleaned.split(":")
    if len(parts) != 6:
        return ""
    out: list[str] = []
    for p in parts:
        if not re.match(r"^[0-9A-F]{1,2}$", p):
            return ""
        out.append(p.zfill(2))
    norm = ":".join(out)
    if norm in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
        return ""
    return norm


def build_wol_packet(mac: str) -> bytes:
    norm = normalize_mac(mac)
    if not norm:
        raise ValueError("Dirección MAC inválida para Wake-on-LAN")
    mac_bytes = bytes(int(b, 16) for b in norm.split(":"))
    return b"\xff" * 6 + mac_bytes * 16


def send_wol(mac: str, broadcast_ip: str = "255.255.255.255", port: int = 9) -> str:
    norm = normalize_mac(mac)
    packet = build_wol_packet(norm)
    targets = {broadcast_ip, "255.255.255.255"}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for target in targets:
            try:
                s.sendto(packet, (target, port))
            except Exception:
                pass
    return norm


def lookup_vendor(mac: str) -> str:
    norm = normalize_mac(mac)
    if not norm:
        return "Desconocido"
    parts = norm.split(":")
    prefix = ":".join(parts[:3])
    if prefix in OUI_VENDORS:
        return OUI_VENDORS[prefix]
    try:
        first_byte = int(parts[0], 16)
        if first_byte & 0x02:
            return "MAC Privada / Aleatoria"
    except ValueError:
        pass
    return "Desconocido"


def get_fallback_local_mac() -> str:
    try:
        node = uuid.getnode()
        if (node >> 40) % 2 == 0:
            raw = ":".join(f"{(node >> shift) & 0xFF:02X}" for shift in range(40, -1, -8))
            return normalize_mac(raw)
    except Exception:
        pass
    return ""


# =============================================================================
# Detección de interfaces (Linux, macOS, Windows)
# =============================================================================
def get_wifi_ssid_linux(iface: str) -> str:
    ssid = run_cmd(["iwgetid", iface, "-r"], timeout=1.5)
    if ssid:
        return ssid
    out = run_cmd(["nmcli", "-t", "-f", "DEVICE,CONNECTION", "dev", "status"], timeout=2.0)
    for line in out.splitlines():
        parts = line.split(":", 1)
        if len(parts) == 2 and parts[0] == iface and parts[1] not in ("--", ""):
            return parts[1]
    return ""


def parse_linux_interfaces(addr_json: str, route_json: str, all_routes_json: str, wifi_check: Any = None, ssid_fn: Any = None) -> list[NetworkInterface]:
    interfaces: list[NetworkInterface] = []
    default_iface = ""
    default_gw = ""
    if route_json:
        try:
            routes = json.loads(route_json)
            if routes:
                default_iface = routes[0].get("dev", "")
                default_gw = routes[0].get("gateway", "")
        except Exception:
            pass

    iface_gws: dict[str, str] = {}
    if all_routes_json:
        try:
            for r in json.loads(all_routes_json):
                if r.get("dst") == "default" and r.get("dev") and r.get("gateway"):
                    iface_gws[r["dev"]] = r["gateway"]
        except Exception:
            pass

    if not addr_json:
        return interfaces

    try:
        data = json.loads(addr_json)
    except Exception:
        return interfaces

    for item in data:
        name = item.get("ifname", "")
        if not name or name == "lo":
            continue
        operstate = item.get("operstate", "UNKNOWN").upper()
        local_mac = normalize_mac(item.get("address", ""))
        is_virtual = name.startswith(VIRTUAL_IFACE_PREFIXES_LINUX)
        for a in item.get("addr_info", []):
            if a.get("family") != "inet":
                continue
            ip = a.get("local", "")
            prefix = int(a.get("prefixlen", 24))
            if not ip or ip.startswith("127."):
                continue
            net = ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False)
            if wifi_check is not None:
                is_wifi = bool(wifi_check(name))
            else:
                is_wifi = Path(f"/sys/class/net/{name}/wireless").exists() or name.startswith(("wl", "wlan", "wifi"))
            conn_type = "Wireless" if is_wifi else "LAN"
            ssid = (ssid_fn(name) if ssid_fn else get_wifi_ssid_linux(name)) if is_wifi else ""
            gw = iface_gws.get(name, default_gw if name == default_iface else "")
            interfaces.append(
                NetworkInterface(
                    name=name,
                    conn_type=conn_type,
                    ip=ip,
                    prefix=prefix,
                    cidr=str(net),
                    gateway=gw,
                    ssid=ssid,
                    mac=local_mac,
                    is_default=(name == default_iface),
                    is_virtual=is_virtual,
                    state=operstate,
                )
            )
    return interfaces


def parse_macos_netstat_gateways(netstat_out: str) -> dict[str, str]:
    gws: dict[str, str] = {}
    for line in netstat_out.splitlines():
        cols = line.split()
        if len(cols) >= 4 and cols[0] == "default":
            gw = cols[1]
            iface = cols[-1]
            if re.match(r"^\d+\.\d+\.\d+\.\d+$", gw) and iface not in gws:
                gws[iface] = gw
    return gws


def parse_windows_ipconfig(ipconfig_out: str, wifi_ssid: str = "") -> list[NetworkInterface]:
    interfaces: list[NetworkInterface] = []
    current_iface = ""
    conn_type = "LAN"
    cur_ip = ""
    cur_mask = "255.255.255.0"
    cur_gw = ""
    cur_mac = ""
    is_virtual = False

    def _flush() -> None:
        if not cur_ip or cur_ip.startswith("127.") or cur_ip.startswith("169.254."):
            return
        try:
            net = ipaddress.IPv4Network(f"{cur_ip}/{cur_mask}", strict=False)
            prefix = net.prefixlen
        except Exception:
            net = ipaddress.IPv4Network(f"{cur_ip}/24", strict=False)
            prefix = 24
        interfaces.append(
            NetworkInterface(
                name=current_iface or "Red",
                conn_type=conn_type,
                ip=cur_ip,
                prefix=prefix,
                cidr=str(net),
                gateway=cur_gw,
                ssid=wifi_ssid if conn_type == "Wireless" else "",
                mac=cur_mac,
                is_default=bool(cur_gw) and not is_virtual,
                is_virtual=is_virtual,
            )
        )

    for line in ipconfig_out.splitlines():
        stripped = line.strip()
        if line and not line.startswith(" ") and not line.startswith("\t") and ":" in line:
            _flush()
            current_iface = line.rstrip(":").strip()
            low = current_iface.lower()
            conn_type = (
                "Wireless"
                if any(k in low for k in ("wi-fi", "wifi", "wireless", "wlan")) or re.search(r"inal.mb", low)
                else "LAN"
            )
            is_virtual = any(k in low for k in ("vethernet", "wsl", "hyper-v", "vmware", "virtualbox", "docker", "loopback", "tailscale", "wireguard"))
            cur_ip = ""
            cur_mask = "255.255.255.0"
            cur_gw = ""
            cur_mac = ""
        elif ":" in stripped:
            label, val = stripped.split(":", 1)
            ll = label.lower()
            if "ipv4" in ll or re.search(r"direcci.n ip", ll):
                m_ip = re.search(r"(\d+\.\d+\.\d+\.\d+)", val)
                if m_ip:
                    cur_ip = m_ip.group(1)
            elif "subnet mask" in ll or re.search(r"m.scara de subred", ll):
                m_mask = re.search(r"(\d+\.\d+\.\d+\.\d+)", val)
                if m_mask:
                    cur_mask = m_mask.group(1)
            elif "default gateway" in ll or re.search(r"puerta de enlace", ll):
                m_gw = re.search(r"(\d+\.\d+\.\d+\.\d+)", val)
                if m_gw:
                    cur_gw = m_gw.group(1)
            elif "physical address" in ll or re.search(r"direcci.n f.sica", ll):
                m_mac = re.search(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}", val)
                if m_mac:
                    cur_mac = normalize_mac(m_mac.group(0))
    _flush()
    if interfaces and not any(i.is_default for i in interfaces):
        interfaces[0].is_default = True
    return interfaces


def detect_interfaces(include_virtual: bool = True) -> list[NetworkInterface]:
    system = platform.system()
    interfaces: list[NetworkInterface] = []

    if system == "Linux":
        route_json = run_cmd(["ip", "-j", "route", "show", "default"])
        all_routes_json = run_cmd(["ip", "-j", "route", "show"])
        addr_json = run_cmd(["ip", "-j", "-4", "addr", "show"])
        interfaces = parse_linux_interfaces(addr_json, route_json, all_routes_json)

    elif system == "Darwin":
        hw_ports: dict[str, str] = {}
        ports_out = run_cmd(["networksetup", "-listallhardwareports"])
        cur_port = ""
        for line in ports_out.splitlines():
            line_s = line.strip()
            if line_s.startswith("Hardware Port:"):
                cur_port = line_s.split(":", 1)[1].strip()
            elif line_s.startswith("Device:") and cur_port:
                dev = line_s.split(":", 1)[1].strip()
                hw_ports[dev] = cur_port

        default_iface = ""
        default_gw = ""
        route_out = run_cmd(["route", "-n", "get", "default"])
        for line in route_out.splitlines():
            line_s = line.strip()
            if line_s.startswith("interface:"):
                default_iface = line_s.split(":", 1)[1].strip()
            elif line_s.startswith("gateway:"):
                default_gw = line_s.split(":", 1)[1].strip()

        iface_gws = parse_macos_netstat_gateways(run_cmd(["netstat", "-rn", "-f", "inet"]))
        if default_iface and default_gw:
            iface_gws.setdefault(default_iface, default_gw)

        out = run_cmd(["ifconfig"])
        current_iface = ""
        current_mac = ""
        ignored_prefixes = ("lo", "awdl", "llw", "gif", "stf", "anpi")
        virtual_prefixes = ("utun", "bridge", "vmnet", "vboxnet", "feth")
        for line in out.splitlines():
            if not line.startswith("\t") and not line.startswith(" ") and ":" in line:
                current_iface = line.split(":", 1)[0].strip()
                current_mac = ""
            elif "ether " in line and current_iface:
                m_mac = re.search(r"ether\s+([0-9a-fA-F:]+)", line)
                if m_mac:
                    current_mac = normalize_mac(m_mac.group(1))
            elif "inet " in line and current_iface and not current_iface.startswith(ignored_prefixes):
                m = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\s+0x([0-9a-fA-F]+)", line)
                if m:
                    ip = m.group(1)
                    if ip.startswith("127.") or ip.startswith("169.254."):
                        continue
                    mask_int = int(m.group(2), 16)
                    prefix = bin(mask_int).count("1")
                    net = ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False)
                    port_label = hw_ports.get(current_iface, "")
                    is_wifi = "wi-fi" in port_label.lower() or "airport" in port_label.lower()
                    is_virtual = current_iface.startswith(virtual_prefixes)
                    ssid = ""
                    if is_wifi:
                        ssid_out = run_cmd(["networksetup", "-getairportnetwork", current_iface], timeout=2.0)
                        if "Current Wi-Fi Network:" in ssid_out:
                            ssid = ssid_out.split(":", 1)[1].strip()
                        else:
                            sum_out = run_cmd(["ipconfig", "getsummary", current_iface], timeout=2.0)
                            m_ssid = re.search(r"\bSSID\s*:\s*(.+)", sum_out)
                            if m_ssid:
                                ssid = m_ssid.group(1).strip()
                    interfaces.append(
                        NetworkInterface(
                            name=current_iface,
                            conn_type="Wireless" if is_wifi else "LAN",
                            ip=ip,
                            prefix=prefix,
                            cidr=str(net),
                            gateway=iface_gws.get(current_iface, default_gw if current_iface == default_iface else ""),
                            ssid=ssid,
                            mac=current_mac,
                            is_default=(current_iface == default_iface),
                            is_virtual=is_virtual,
                        )
                    )
        if interfaces and not any(i.is_default for i in interfaces):
            non_virt = [i for i in interfaces if not i.is_virtual]
            (non_virt[0] if non_virt else interfaces[0]).is_default = True

    elif system == "Windows":
        wifi_ssid = ""
        wlan_out = run_cmd(["netsh", "wlan", "show", "interfaces"], timeout=2.0)
        for wline in wlan_out.splitlines():
            ws = wline.strip()
            if ws.startswith("SSID") and not ws.startswith("SSIDs") and ":" in ws:
                val = ws.split(":", 1)[1].strip()
                if val:
                    wifi_ssid = val
                    break
        out = run_cmd(["ipconfig", "/all"])
        interfaces = parse_windows_ipconfig(out, wifi_ssid=wifi_ssid)

    # Fallback genérico si no se detectó ninguna interfaz
    if not interfaces:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("8.8.8.8", 80))
                ip = s.getsockname()[0]
            net = ipaddress.IPv4Network(f"{ip}/24", strict=False)
            interfaces.append(
                NetworkInterface(
                    name="default",
                    conn_type="LAN/Wireless",
                    ip=ip,
                    prefix=24,
                    cidr=str(net),
                    mac=get_fallback_local_mac(),
                    is_default=True,
                )
            )
        except Exception:
            pass

    if not include_virtual:
        physical = [i for i in interfaces if not i.is_virtual]
        if physical:
            interfaces = physical

    interfaces.sort(key=lambda x: (not x.is_default, x.is_virtual, x.conn_type != "Wireless", x.name))
    return interfaces


# =============================================================================
# Descubrimiento de red: ARP, Ping multilingüe, NetBIOS, mDNS, SSDP, Puertos
# =============================================================================
def parse_arp_output(out: str) -> dict[str, str]:
    arp_map: dict[str, str] = {}
    for line in out.splitlines():
        ip_m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
        mac_m = re.search(r"([0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2}", line)
        if ip_m and mac_m:
            mac = normalize_mac(mac_m.group(0))
            if mac:
                arp_map[ip_m.group(1)] = mac
    return arp_map


def read_arp_table() -> dict[str, str]:
    arp_map: dict[str, str] = {}
    system = platform.system()

    if system == "Linux":
        proc_arp = Path("/proc/net/arp")
        if proc_arp.exists():
            try:
                lines = proc_arp.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]
                for line in lines:
                    cols = line.split()
                    if len(cols) >= 4:
                        mac = normalize_mac(cols[3])
                        if mac:
                            arp_map[cols[0]] = mac
            except Exception:
                pass
        neigh_json = run_cmd(["ip", "-j", "neigh", "show"])
        if neigh_json:
            try:
                for entry in json.loads(neigh_json):
                    ip = entry.get("dst", "")
                    mac = normalize_mac(entry.get("lladdr", ""))
                    if ip and mac:
                        arp_map[ip] = mac
            except Exception:
                pass
    else:
        out = run_cmd(["arp", "-an"] if system == "Darwin" else ["arp", "-a"])
        arp_map.update(parse_arp_output(out))

    return arp_map


def parse_ping_output(stdout: str, fallback_ms: float) -> tuple[float, int | None]:
    # Soporta inglés (time=), español (tiempo= / tiempo<1m), francés (temps=), alemán (Zeit=), portugués/italiano (tempo=)
    m_lat = re.search(r"(?:time|tiempo|temps|zeit|tempo)\s*[=<]\s*([\d.,]+)\s*(?:ms|m)\b", stdout, re.IGNORECASE)
    m_ttl = re.search(r"\bttl\s*[=:]\s*(\d+)", stdout, re.IGNORECASE)
    if m_lat:
        lat_str = m_lat.group(1).replace(",", ".")
        try:
            lat = round(float(lat_str), 2)
        except ValueError:
            lat = round(fallback_ms, 2)
    else:
        lat = round(fallback_ms, 2)
    ttl = int(m_ttl.group(1)) if m_ttl else None
    return lat, ttl


def ping_host(ip: str, cancel_event: threading.Event | None = None) -> tuple[float | None, int | None]:
    if cancel_event and cancel_event.is_set():
        return None, None
    system = platform.system()
    if system == "Windows":
        cmd = ["ping", "-n", "1", "-w", "450", ip]
    elif system == "Darwin":
        cmd = ["ping", "-c", "1", "-W", "450", ip]
    else:
        cmd = ["ping", "-c", "1", "-W", "1", ip]

    start = time.perf_counter()
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=1.3, check=False, **_subprocess_kwargs())
        elapsed = (time.perf_counter() - start) * 1000.0
        if proc.returncode == 0:
            stdout = _decode_cmd_output(proc.stdout)
            return parse_ping_output(stdout, elapsed)
    except Exception:
        pass

    if cancel_event and cancel_event.is_set():
        return None, None

    # Sonda TCP ultra-rápida (timeout corto) para hosts con firewall ICMP (iPhones, Windows con ICMP bloqueado)
    for port in (80, 443, 445, 62078):
        if cancel_event and cancel_event.is_set():
            return None, None
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.14)
        try:
            t0 = time.perf_counter()
            rc = s.connect_ex((ip, port))
            if rc == 0:
                return round((time.perf_counter() - t0) * 1000.0, 2), None
        except Exception:
            pass
        finally:
            s.close()
    return None, None


def _decode_dns_name(data: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    orig_next = offset
    hops = 0
    length = len(data)
    while offset < length and hops < 24:
        hops += 1
        ln = data[offset]
        if ln == 0:
            offset += 1
            if not jumped:
                orig_next = offset
            break
        if (ln & 0xC0) == 0xC0:
            if offset + 1 >= length:
                break
            ptr = ((ln & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                orig_next = offset + 2
                jumped = True
            offset = ptr
            continue
        offset += 1
        if offset + ln > length:
            break
        labels.append(data[offset : offset + ln].decode("utf-8", errors="ignore"))
        offset += ln
        if not jumped:
            orig_next = offset
    return ".".join(labels), orig_next


def build_mdns_ptr_query(ip: str) -> bytes:
    rev_labels = ip.split(".")[::-1] + ["in-addr", "arpa"]
    qname = b"".join(bytes([len(lbl)]) + lbl.encode("ascii") for lbl in rev_labels) + b"\x00"
    header = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0)
    # QTYPE=PTR(12), QCLASS=IN + QU(0x8001) para respuesta unicast directa
    return header + qname + struct.pack("!HH", 12, 0x8001)


def parse_mdns_ptr_response(data: bytes) -> str:
    if len(data) < 12:
        return ""
    try:
        _, _, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", data[:12])
        offset = 12
        for _ in range(qdcount):
            _, offset = _decode_dns_name(data, offset)
            offset += 4
        for _ in range(ancount):
            if offset >= len(data):
                break
            _, offset = _decode_dns_name(data, offset)
            if offset + 10 > len(data):
                break
            rtype, _, _, rdlen = struct.unpack("!HHIH", data[offset : offset + 10])
            offset += 10
            if rtype == 12 and offset + rdlen <= len(data):
                name, _ = _decode_dns_name(data, offset)
                name = name.rstrip(".")
                if name:
                    return name
            offset += rdlen
    except Exception:
        pass
    return ""


def query_mdns_ptr(ip: str, timeout: float = 0.28) -> str:
    try:
        pkt = build_mdns_ptr_query(ip)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(pkt, (ip, 5353))
            resp, _ = s.recvfrom(1024)
            return parse_mdns_ptr_response(resp)
    except Exception:
        return ""


def build_netbios_stat_query() -> bytes:
    # RFC 1002 NBSTAT query for "*"
    return b"\xab\xcd\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20CK" + (b"A" * 30) + b"\x00\x00\x21\x00\x01"


def parse_netbios_stat_response(data: bytes) -> str:
    if len(data) < 57:
        return ""
    try:
        offset = 12
        # Saltar nombre de respuesta
        while offset < len(data):
            ln = data[offset]
            if ln == 0:
                offset += 1
                break
            if (ln & 0xC0) == 0xC0:
                offset += 2
                break
            offset += ln + 1
        offset += 10  # TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2)
        if offset >= len(data):
            return ""
        num_names = data[offset]
        offset += 1
        candidates: list[str] = []
        for _ in range(num_names):
            if offset + 18 > len(data):
                break
            raw_name = data[offset : offset + 15].decode("ascii", errors="ignore").strip()
            suffix = data[offset + 15]
            flags = struct.unpack("!H", data[offset + 16 : offset + 18])[0]
            offset += 18
            is_group = bool(flags & 0x8000)
            if not is_group and suffix in (0x00, 0x20) and raw_name and not raw_name.startswith("__"):
                candidates.append(raw_name)
        return candidates[0] if candidates else ""
    except Exception:
        return ""


def query_netbios_name(ip: str, timeout: float = 0.25) -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(build_netbios_stat_query(), (ip, 137))
            resp, _ = s.recvfrom(1024)
            return parse_netbios_stat_response(resp)
    except Exception:
        return ""


def discover_ssdp(timeout: float = 0.55) -> dict[str, str]:
    """Envía una consulta SSDP/UPnP multicast para capturar pistas de Smart TVs, routers, NAS y altavoces."""
    hints: dict[str, str] = {}
    msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        "ST: ssdp:all\r\n\r\n"
    ).encode("ascii")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as s:
            s.settimeout(0.18)
            s.sendto(msg, ("239.255.255.250", 1900))
            deadline = time.perf_counter() + timeout
            while time.perf_counter() < deadline:
                try:
                    data, addr = s.recvfrom(2048)
                except socket.timeout:
                    break
                text = data.decode("utf-8", errors="ignore")
                server_m = re.search(r"^SERVER:\s*(.+)$", text, re.IGNORECASE | re.MULTILINE)
                if server_m:
                    srv = server_m.group(1).strip()[:120]
                    if addr[0] not in hints or len(srv) > len(hints[addr[0]]):
                        hints[addr[0]] = srv
    except Exception:
        pass
    return hints


def scan_ports_parallel(
    ip: str,
    ports: list[int],
    timeout: float = 0.22,
    max_workers: int = 16,
    cancel_event: threading.Event | None = None,
) -> list[int]:
    if not ports:
        return []

    def _check(port: int) -> int | None:
        if cancel_event and cancel_event.is_set():
            return None
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            if s.connect_ex((ip, port)) == 0:
                return port
        except Exception:
            pass
        finally:
            s.close()
        return None

    workers = min(max_workers, len(ports))
    open_ports: list[int] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for res in pool.map(_check, ports):
            if res is not None:
                open_ports.append(res)
    return sorted(open_ports)


def resolve_hostname(ip: str, is_self: bool = False) -> str:
    if is_self:
        try:
            return socket.gethostname()
        except Exception:
            pass
    # 1. mDNS (.local) suele ser instantáneo en Apple/Linux/Impresoras
    mdns = query_mdns_ptr(ip)
    if mdns:
        return mdns
    # 2. NetBIOS (UDP 137) suele ser instantáneo en Windows/NAS/Samba
    nb = query_netbios_name(ip)
    if nb:
        return nb
    # 3. DNS inverso estándar
    try:
        name, _, _ = socket.gethostbyaddr(ip)
        return name
    except Exception:
        return ""


def infer_device_type(host: HostResult) -> str:
    if host.is_gateway:
        return "Router / Gateway"
    if host.is_self:
        return "Este equipo"
    ports = set(host.open_ports)
    vendor = host.vendor.lower()
    hname = host.hostname.lower()
    note = host.discovery_note.lower()

    if 631 in ports or 9100 in ports or any(k in vendor for k in ("canon", "epson", "brother", "xerox")):
        return "Impresora"
    if any(k in vendor for k in ("vmware", "virtualbox", "qemu", "hyper-v", "xen", "parallels", "docker", "proxmox")):
        return "Máquina Virtual"
    if any(k in vendor for k in ("synology", "qnap")) or (445 in ports and 22 in ports) or 8006 in ports:
        return "Servidor / NAS"
    if any(k in vendor for k in ("espressif", "philips hue", "sonos", "tuya", "shelly", "amazon", "roku", "ring", "nest")) or 1883 in ports or 8123 in ports or 8008 in ports:
        return "IoT / Smart Home"
    if any(k in vendor for k in ("nintendo", "playstation", "xbox")) or any(k in note for k in ("dlna", "smarttv", "webos", "roku", "bravia")):
        return "TV / Consola"
    if 62078 in ports or any(k in hname for k in ("iphone", "ipad")):
        return "Móvil / Tablet"
    if 3389 in ports or 5357 in ports:
        return "PC Windows"
    if "apple" in vendor or 548 in ports or any(k in hname for k in ("macbook", "imac", "mac-mini", "macmini", "macstudio")):
        return "Dispositivo Apple"
    if any(k in vendor for k in ("google", "samsung", "xiaomi", "huawei", "motorola", "oneplus", "htc")):
        return "Móvil / Tablet"
    if any(k in vendor for k in ("ubiquiti", "mikrotik", "tp-link", "netgear", "d-link", "linksys", "cisco", "aruba", "tenda", "zte")):
        return "Router / Red"
    if 22 in ports or 80 in ports or 443 in ports:
        return "Servidor / Red"
    return "Dispositivo"


def infer_os(host: HostResult) -> str:
    if host.is_self:
        sys_name = platform.system()
        if sys_name == "Darwin":
            ver = platform.mac_ver()[0]
            return f"macOS {ver}".strip()
        if sys_name == "Windows":
            return f"Windows {platform.release()}"
        return f"Linux ({platform.release().split('-')[0]})"

    ports = set(host.open_ports)
    vendor = host.vendor.lower()
    hname = host.hostname.lower()
    note = host.discovery_note.lower()
    ttl = host.ttl

    if host.is_gateway or (ttl is not None and ttl >= 240):
        return "Firmware Router / Embebido"
    if "synology" in vendor or 5001 in ports:
        return "Synology DSM (Linux)"
    if "qnap" in vendor:
        return "QNAP QTS (Linux)"
    if "proxmox" in vendor or 8006 in ports:
        return "Proxmox VE (Linux)"
    if "mikrotik" in vendor or 8291 in ports:
        return "MikroTik RouterOS"
    if "raspberry pi" in vendor:
        return "Raspberry Pi OS (Linux)"
    if any(k in vendor for k in ("espressif", "philips hue", "sonos", "tuya", "shelly", "roku", "ring")) or 1883 in ports:
        return "Firmware IoT / Embebido"
    if "webos" in note:
        return "LG webOS"
    if 62078 in ports or any(k in hname for k in ("iphone", "ipad")):
        return "iOS / iPadOS"
    if 3389 in ports or 5357 in ports or (ttl is not None and 100 <= ttl <= 135):
        return "Windows"
    if 548 in ports or any(k in hname for k in ("macbook", "imac", "mac-mini", "macmini", "macstudio")):
        return "macOS"
    if "apple" in vendor:
        if 22 in ports or 5000 in ports or 5900 in ports:
            return "macOS"
        return "iOS / macOS (Apple)"
    if any(k in vendor for k in ("google", "samsung", "xiaomi", "huawei", "motorola", "oneplus", "htc")) or 8008 in ports:
        return "Android"
    if 631 in ports or 9100 in ports or any(k in vendor for k in ("canon", "epson", "brother", "xerox")):
        return "Firmware Impresora"
    if 22 in ports or 8123 in ports or (ttl is not None and 40 <= ttl <= 70):
        return "Linux / Unix"
    if 139 in ports or 445 in ports:
        return "Windows / Samba"
    return "Desconocido"


def detect_isp(timeout: float = 3.0) -> dict[str, str]:
    """Consulta únicamente endpoints HTTPS para detectar ISP, IP pública, ASN y ubicación."""
    headers = {"User-Agent": f"NetScanLocal/{__version__}"}
    # Intento 1: ipwho.is (HTTPS)
    try:
        req = urllib.request.Request("https://ipwho.is/", headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if data.get("success", True) and (data.get("connection") or data.get("ip")):
                conn = data.get("connection") or {}
                isp = conn.get("isp") or conn.get("org") or ""
                asn = f"AS{conn['asn']}" if conn.get("asn") else ""
                loc = ", ".join(x for x in (data.get("city"), data.get("country")) if x)
                if isp:
                    return {
                        "ok": "true",
                        "isp": isp,
                        "asn": asn,
                        "public_ip": data.get("ip", ""),
                        "location": loc,
                    }
    except Exception:
        pass

    # Intento 2: ipapi.co (HTTPS)
    try:
        req = urllib.request.Request("https://ipapi.co/json/", headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if data.get("org") or data.get("ip"):
                loc = ", ".join(x for x in (data.get("city"), data.get("country_name")) if x)
                return {
                    "ok": "true",
                    "isp": data.get("org", "Desconocido"),
                    "asn": data.get("asn", ""),
                    "public_ip": data.get("ip", ""),
                    "location": loc,
                }
    except Exception:
        pass

    # Intento 3: ifconfig.co (HTTPS)
    try:
        req = urllib.request.Request("https://ifconfig.co/json", headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if data.get("asn_org") or data.get("ip"):
                loc = ", ".join(x for x in (data.get("city"), data.get("country")) if x)
                return {
                    "ok": "true",
                    "isp": data.get("asn_org") or "Desconocido",
                    "asn": data.get("asn", ""),
                    "public_ip": data.get("ip", ""),
                    "location": loc,
                }
    except Exception:
        pass

    return {"ok": "false", "isp": "", "asn": "", "public_ip": "", "location": ""}


def validate_and_prepare_network(cidr: str, self_ip: str = "") -> tuple[ipaddress.IPv4Network, str]:
    """Valida el CIDR y garantiza que no supere MAX_SCAN_HOSTS direcciones."""
    if not cidr or not isinstance(cidr, str):
        raise ValueError("CIDR inválido o vacío")
    net = ipaddress.IPv4Network(cidr.strip(), strict=False)
    truncated_from = ""
    if net.num_addresses > MAX_SCAN_HOSTS:
        if self_ip:
            try:
                self_addr = ipaddress.IPv4Address(self_ip)
                if self_addr in net:
                    truncated_from = str(net)
                    net = ipaddress.IPv4Network(f"{self_ip}/24", strict=False)
                    return net, truncated_from
            except ValueError:
                pass
        raise ValueError(f"Subred demasiado grande ({net.num_addresses} IPs). El máximo permitido es /22 ({MAX_SCAN_HOSTS} direcciones).")
    return net, truncated_from


def scan_network(
    cidr: str,
    self_ip: str = "",
    gateway_ip: str = "",
    self_mac: str = "",
    scan_common_ports: bool = True,
    progress_cb: Any = None,
    partial_cb: Any = None,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    t_start = time.perf_counter()
    net, truncated_from = validate_and_prepare_network(cidr, self_ip=self_ip)

    hosts = [str(ip) for ip in net.hosts()]
    if not hosts and net.num_addresses == 1:
        hosts = [str(net.network_address)]
    total = len(hosts)
    live_probes: dict[str, tuple[float, int | None]] = {}
    completed = 0
    lock = threading.Lock()

    if progress_cb:
        progress_cb("discovering", 0, total, 0)

    # Descubrimiento SSDP en paralelo durante el ping sweep
    ssdp_hints: dict[str, str] = {}
    ssdp_thread = threading.Thread(target=lambda: ssdp_hints.update(discover_ssdp(0.65)), daemon=True)
    ssdp_thread.start()

    def _probe(ip: str) -> tuple[str, float | None, int | None]:
        if cancel_event and cancel_event.is_set():
            return ip, None, None
        if ip == self_ip:
            return ip, 0.1, 64
        lat, ttl = ping_host(ip, cancel_event=cancel_event)
        return ip, lat, ttl

    with concurrent.futures.ThreadPoolExecutor(max_workers=96) as pool:
        futures = [pool.submit(_probe, ip) for ip in hosts]
        for fut in concurrent.futures.as_completed(futures):
            ip, lat, ttl = fut.result()
            if lat is not None:
                live_probes[ip] = (lat, ttl)
            with lock:
                completed += 1
                if progress_cb and (completed % 6 == 0 or completed == total):
                    progress_cb("scanning", completed, total, len(live_probes))

    ssdp_thread.join(timeout=0.3)

    if cancel_event and cancel_event.is_set():
        return {
            "cidr": str(net),
            "truncated_from": truncated_from,
            "scanned_ips": completed,
            "duration_sec": round(time.perf_counter() - t_start, 2),
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "cancelled": True,
            "hosts": [],
        }

    # Leer tabla ARP después del sweep para capturar MACs recién resueltas
    arp_table = read_arp_table()
    if self_ip:
        local_mac = normalize_mac(self_mac) or get_fallback_local_mac()
        if local_mac and self_ip not in arp_table:
            arp_table[self_ip] = local_mac

    # Añadir IPs presentes en ARP o SSDP dentro de la subred que no respondieron a ping
    for extra_ip in set(arp_table.keys()) | set(ssdp_hints.keys()):
        try:
            addr = ipaddress.IPv4Address(extra_ip)
            if addr in net and addr != net.network_address and addr != net.broadcast_address and extra_ip not in live_probes:
                live_probes[extra_ip] = (-1.0, None)
        except ValueError:
            pass

    active_ips = sorted(live_probes.keys(), key=lambda x: ipaddress.IPv4Address(x))
    ports_to_check = list(COMMON_PORTS.keys()) if scan_common_ports else []

    if progress_cb:
        progress_cb("enriching", 0, len(active_ips) or 1, len(active_ips))

    # Cargar alias conocidos para vista en tiempo real
    known_store = load_device_store()
    known_devs = known_store.get("devices", {})
    prior_scans = int(known_store.get("scan_count", 0))

    results: list[HostResult] = []
    enriched_count = 0

    def _enrich(ip: str) -> HostResult | None:
        if cancel_event and cancel_event.is_set():
            return None
        lat, ttl = live_probes[ip]
        is_self = ip == self_ip
        mac = arp_table.get(ip, "")
        vendor = lookup_vendor(mac)
        hostname = resolve_hostname(ip, is_self=is_self)
        open_p = scan_ports_parallel(ip, ports_to_check, timeout=0.22, max_workers=12, cancel_event=cancel_event) if ports_to_check else []
        services = [f"{p} ({COMMON_PORTS.get(p, '')})" for p in open_p]
        norm_mac = normalize_mac(mac)
        known_entry = known_devs.get(norm_mac) if norm_mac else None
        hr = HostResult(
            ip=ip,
            hostname=hostname,
            alias=(known_entry.get("alias", "") if known_entry else ""),
            mac=mac,
            vendor=vendor,
            latency_ms=None if lat < 0 else lat,
            ttl=ttl,
            open_ports=open_p,
            services=services,
            discovery_note=ssdp_hints.get(ip, ""),
            is_gateway=(ip == gateway_ip),
            is_self=is_self,
            is_new=(bool(norm_mac) and known_entry is None and prior_scans > 0 and not is_self),
        )
        hr.device_type = infer_device_type(hr)
        hr.os_name = infer_os(hr)
        return hr

    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
        futures = [pool.submit(_enrich, ip) for ip in active_ips]
        for fut in concurrent.futures.as_completed(futures):
            hr = fut.result()
            if hr is None:
                continue
            with lock:
                results.append(hr)
                enriched_count += 1
                results.sort(key=lambda r: ipaddress.IPv4Address(r.ip))
                if partial_cb:
                    partial_cb([asdict(r) for r in results])
                if progress_cb:
                    progress_cb("enriching", enriched_count, len(active_ips) or 1, len(active_ips))

    cancelled = bool(cancel_event and cancel_event.is_set())
    if not cancelled:
        sync_scanned_devices(results)

    duration = round(time.perf_counter() - t_start, 2)
    return {
        "cidr": str(net),
        "truncated_from": truncated_from,
        "scanned_ips": total,
        "duration_sec": duration,
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "cancelled": cancelled,
        "hosts": [asdict(r) for r in results],
    }


def deep_scan_host(ip: str, custom_ports: list[int] | None = None) -> dict[str, Any]:
    addr = ipaddress.IPv4Address(ip.strip())
    if not (addr.is_private or addr.is_link_local or addr.is_loopback):
        raise ValueError("Por seguridad, el escaneo profundo solo permite direcciones IP locales/privadas.")
    if custom_ports:
        ports = sorted({p for p in custom_ports if 1 <= p <= 65535})[:200]
    else:
        ports = sorted(DEEP_PORTS.keys())
    t0 = time.perf_counter()
    open_p = scan_ports_parallel(str(addr), ports, timeout=0.25, max_workers=32)
    services = [f"{p} ({DEEP_PORTS.get(p, 'TCP')})" for p in open_p]
    return {
        "ip": str(addr),
        "checked_ports": len(ports),
        "open_ports": open_p,
        "services": services,
        "duration_sec": round(time.perf_counter() - t0, 2),
    }


# Estado global para la interfaz web
SCAN_STATE: dict[str, Any] = {
    "running": False,
    "phase": "idle",
    "progress": 0,
    "total": 0,
    "found": 0,
    "error": "",
    "partial_hosts": [],
    "last_result": None,
}
STATE_LOCK = threading.Lock()
CANCEL_EVENT = threading.Event()
ACTIVE_SHUTDOWN_HOOK: Any = None

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 viewBox=%270 0 64 64%27%3E%3Crect width=%2764%27 height=%2764%27 rx=%2714%27 fill=%27%230b1120%27/%3E%3Ccircle cx=%2732%27 cy=%2732%27 r=%2720%27 fill=%27none%27 stroke=%27%2338bdf8%27 stroke-width=%272.5%27/%3E%3Ccircle cx=%2732%27 cy=%2732%27 r=%2711%27 fill=%27none%27 stroke=%27%232dd4bf%27 stroke-width=%272%27/%3E%3Ccircle cx=%2732%27 cy=%2732%27 r=%274%27 fill=%27%2338bdf8%27/%3E%3Ccircle cx=%2746%27 cy=%2720%27 r=%273.5%27 fill=%27%2334d399%27/%3E%3C/svg%3E" />
<title>NetScan Local __APP_VERSION__ — Escáner LAN & Wireless</title>
<style>
  :root {
    --bg: #0b1120;
    --surface: #111827;
    --surface-2: #1e293b;
    --border: #334155;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --accent-2: #818cf8;
    --green: #34d399;
    --amber: #fbbf24;
    --red: #f87171;
    --lan: #60a5fa;
    --wifi: #2dd4bf;
    --th-bg: rgba(30, 41, 59, 0.55);
    --row-hover: rgba(56, 189, 248, 0.06);
    --btn-text: #0b1120;
  }
  [data-theme="light"] {
    --bg: #f1f5f9;
    --surface: #ffffff;
    --surface-2: #e2e8f0;
    --border: #cbd5e1;
    --text: #0f172a;
    --muted: #475569;
    --accent: #0284c7;
    --accent-2: #4f46e5;
    --green: #059669;
    --amber: #d97706;
    --red: #dc2626;
    --lan: #2563eb;
    --wifi: #0d9488;
    --th-bg: #f8fafc;
    --row-hover: rgba(2, 132, 199, 0.06);
    --btn-text: #ffffff;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: Inter, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
    padding: 20px 24px 36px;
  }
  .container { max-width: 1360px; margin: 0 auto; }
  header {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 14px; margin-bottom: 18px; padding-bottom: 16px; border-bottom: 1px solid var(--border);
  }
  .brand h1 { font-size: 1.5rem; font-weight: 700; letter-spacing: -0.02em; display: inline-flex; align-items: center; gap: 8px; }
  .ver-pill {
    font-size: 0.72rem; font-weight: 700; padding: 2px 8px; border-radius: 999px;
    background: rgba(56, 189, 248, 0.16); color: var(--accent); border: 1px solid rgba(56, 189, 248, 0.35);
  }
  .brand p { color: var(--muted); font-size: 0.88rem; }
  .controls { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  select, input[type="text"] {
    background: var(--surface-2); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 8px 11px; font-size: 0.88rem; outline: none;
  }
  select:focus, input:focus { border-color: var(--accent); }
  label.check {
    display: inline-flex; align-items: center; gap: 6px; font-size: 0.84rem; color: var(--muted);
    background: var(--surface); padding: 7px 11px; border-radius: 8px; border: 1px solid var(--border);
    cursor: pointer;
  }
  header, .controls, .iface-card, .kpis, button, .chip, th { user-select: none; -webkit-user-select: none; }
  button {
    background: linear-gradient(135deg, var(--accent), var(--accent-2));
    color: var(--btn-text); font-weight: 700; border: none; border-radius: 8px;
    padding: 9px 15px; font-size: 0.88rem; cursor: pointer; transition: opacity 0.15s, transform 0.08s;
  }
  button:hover { opacity: 0.92; }
  button:active { transform: translateY(1px); }
  button:disabled { opacity: 0.45; cursor: not-allowed; }
  button.secondary {
    background: var(--surface-2); color: var(--text); border: 1px solid var(--border); font-weight: 600;
  }
  button.danger {
    background: rgba(248, 113, 113, 0.16); color: var(--red); border: 1px solid rgba(248, 113, 113, 0.4); font-weight: 700;
  }
  button.icon-btn {
    background: var(--surface-2); color: var(--muted); border: 1px solid var(--border);
    padding: 3px 7px; font-size: 0.76rem; border-radius: 6px; font-weight: 600;
  }
  button.icon-btn:hover { color: var(--text); border-color: var(--accent); }
  .section-bar {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 10px; margin-bottom: 10px;
  }
  .cidr-bar {
    display: flex; flex-wrap: wrap; align-items: center; gap: 8px;
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    padding: 8px 12px; margin-bottom: 16px;
  }
  .cidr-bar label { font-size: 0.82rem; color: var(--muted); font-weight: 600; }
  .cidr-bar input { width: 190px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; padding: 6px 10px; }
  .notice-banner {
    display: none; background: rgba(251, 191, 36, 0.12); border: 1px solid rgba(251, 191, 36, 0.4);
    color: var(--amber); border-radius: 10px; padding: 9px 14px; font-size: 0.85rem; margin-bottom: 14px;
  }
  .iface-grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: 10px; margin-bottom: 12px;
  }
  .iface-card {
    background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
    padding: 12px 15px; cursor: pointer; transition: border-color 0.15s, transform 0.1s;
  }
  .iface-card.active { border-color: var(--accent); box-shadow: 0 0 0 1px var(--accent); }
  .iface-top { display: flex; justify-content: space-between; align-items: center; gap: 6px; margin-bottom: 5px; }
  .badge {
    font-size: 0.72rem; font-weight: 700; padding: 2px 8px; border-radius: 999px; text-transform: uppercase;
  }
  .badge.wifi { background: rgba(45, 212, 191, 0.16); color: var(--wifi); }
  .badge.lan { background: rgba(96, 165, 250, 0.16); color: var(--lan); }
  .badge.virt { background: rgba(148, 163, 184, 0.16); color: var(--muted); }
  .iface-meta { font-size: 0.82rem; color: var(--muted); }
  .kpis {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 10px; margin-bottom: 16px;
  }
  .kpi {
    background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 12px 15px;
    min-width: 0; overflow: hidden;
  }
  .kpi .label { font-size: 0.75rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
  .kpi .value {
    font-size: 1.4rem; font-weight: 700; margin-top: 3px;
    display: flex; align-items: center; gap: 8px; flex-wrap: wrap;
    min-width: 0; max-width: 100%; overflow-wrap: anywhere; word-break: break-word;
  }
  .kpi-isp .kpi-isp-val {
    display: block; font-size: 0.96rem; line-height: 1.3;
    max-width: 100%; overflow-wrap: anywhere; word-break: break-word;
  }
  .kpi-isp .kpi-isp-meta {
    font-size: 0.74rem; line-height: 1.35; color: var(--muted); margin-top: 4px;
    max-width: 100%; overflow-wrap: anywhere; word-break: break-word; white-space: normal;
  }
  .progress-wrap {
    background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
    padding: 11px 15px; margin-bottom: 14px; display: none;
  }
  .progress-bar-bg {
    height: 8px; background: var(--surface-2); border-radius: 999px; overflow: hidden; margin-top: 8px;
  }
  .progress-bar-fill {
    height: 100%; width: 0%; background: linear-gradient(90deg, var(--accent), var(--green)); transition: width 0.2s;
  }
  .toolbar {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 10px; margin-bottom: 10px;
  }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; }
  .chip {
    background: var(--surface); color: var(--muted); border: 1px solid var(--border);
    border-radius: 999px; padding: 4px 11px; font-size: 0.79rem; font-weight: 600; cursor: pointer;
    transition: all 0.12s;
  }
  .chip:hover { border-color: var(--accent); color: var(--text); }
  .chip.active { background: rgba(56, 189, 248, 0.16); border-color: var(--accent); color: var(--accent); }
  .table-wrap {
    background: var(--surface); border: 1px solid var(--border); border-radius: 12px; overflow-x: auto;
  }
  table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
  th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid var(--border); vertical-align: middle; }
  th {
    color: var(--muted); font-weight: 600; font-size: 0.75rem; text-transform: uppercase;
    background: var(--th-bg); white-space: nowrap;
  }
  th.sortable { cursor: pointer; }
  th.sortable:hover { color: var(--accent); }
  th .sort-ind { margin-left: 4px; font-size: 0.7rem; opacity: 0.85; }
  tr:hover td { background: var(--row-hover); }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  .tag {
    display: inline-block; background: var(--surface-2); border: 1px solid var(--border);
    border-radius: 6px; padding: 2px 6px; font-size: 0.74rem; margin: 2px 3px 2px 0; text-decoration: none; color: var(--text);
  }
  a.tag:hover { border-color: var(--accent); color: var(--accent); }
  .tag.gw { border-color: var(--amber); color: var(--amber); }
  .tag.self { border-color: var(--green); color: var(--green); }
  .tag.new-dev {
    background: rgba(52, 211, 153, 0.16); border-color: var(--green); color: var(--green); font-weight: 700;
  }
  .lat-good { color: var(--green); }
  .lat-slow { color: var(--amber); }
  .copy-mini {
    background: none; border: none; color: var(--muted); padding: 1px 4px; font-size: 0.75rem;
    cursor: pointer; opacity: 0.65; vertical-align: middle;
  }
  .copy-mini:hover { opacity: 1; color: var(--accent); }
  .alias-main { font-weight: 700; color: var(--text); }
  .alias-sub { font-size: 0.76rem; color: var(--muted); display: block; }
  .row-actions { display: inline-flex; gap: 5px; flex-wrap: nowrap; }
  .empty { text-align: center; padding: 38px 16px; color: var(--muted); }
  .author-btn {
    background: none; border: none; padding: 0; font: inherit; color: var(--accent);
    cursor: pointer; text-decoration: underline dotted; text-underline-offset: 3px; font-weight: 600;
  }
  .author-btn:hover { opacity: 0.85; }
  .modal-backdrop {
    position: fixed; inset: 0; background: rgba(2, 6, 23, 0.65); display: none;
    align-items: center; justify-content: center; z-index: 50; padding: 16px;
  }
  .modal-backdrop.open { display: flex; }
  .modal-card {
    background: var(--surface); border: 1px solid var(--border); border-radius: 14px;
    padding: 20px 22px; max-width: 520px; width: 100%; box-shadow: 0 20px 40px rgba(0,0,0,0.4);
  }
  .modal-card h3 { font-size: 1.05rem; margin-bottom: 6px; }
  .modal-card p { font-size: 0.86rem; color: var(--muted); margin-bottom: 12px; }
  .modal-actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 14px; }
  .modal-actions a {
    display: inline-block; text-decoration: none;
    background: linear-gradient(135deg, var(--accent), var(--accent-2));
    color: var(--btn-text); font-weight: 700; border-radius: 8px; padding: 9px 14px; font-size: 0.86rem;
  }
  button.paypal-btn, .modal-actions a.paypal-link {
    background: linear-gradient(135deg, #ffc439, #f59e0b);
    color: #003087;
    border: 1px solid rgba(245, 158, 11, 0.55);
    font-weight: 700;
  }
  button.paypal-btn:hover, .modal-actions a.paypal-link:hover {
    opacity: 0.94;
  }
  .toast {
    position: fixed; right: 20px; bottom: 20px; z-index: 80;
    background: var(--surface); color: var(--text); border: 1px solid var(--accent);
    border-radius: 10px; padding: 10px 15px; font-size: 0.86rem; box-shadow: 0 10px 28px rgba(0,0,0,0.35);
    opacity: 0; transform: translateY(12px); pointer-events: none; transition: all 0.2s ease;
  }
  .toast.show { opacity: 1; transform: translateY(0); }
</style>
</head>
<body>
<div class="container">
  <header>
    <div class="brand" style="display:flex;align-items:center;gap:14px;">
      <svg width="44" height="44" viewBox="0 0 64 64" style="flex-shrink:0;">
        <rect width="64" height="64" rx="14" fill="#0f172a" stroke="#38bdf8" stroke-opacity="0.4" stroke-width="2"/>
        <circle cx="32" cy="32" r="21" fill="none" stroke="#38bdf8" stroke-opacity="0.55" stroke-width="2"/>
        <circle cx="32" cy="32" r="12" fill="none" stroke="#2dd4bf" stroke-opacity="0.75" stroke-width="2"/>
        <line x1="32" y1="32" x2="46" y2="20" stroke="#94a3b8" stroke-width="2"/>
        <line x1="32" y1="32" x2="18" y2="23" stroke="#94a3b8" stroke-width="2"/>
        <line x1="32" y1="32" x2="42" y2="46" stroke="#94a3b8" stroke-width="2"/>
        <circle cx="32" cy="32" r="4" fill="#38bdf8"/>
        <circle cx="46" cy="20" r="3.5" fill="#34d399"/>
        <circle cx="18" cy="23" r="3.5" fill="#38bdf8"/>
        <circle cx="42" cy="46" r="3.5" fill="#818cf8"/>
      </svg>
      <div>
        <h1>NetScan Local <span class="ver-pill">v__APP_VERSION__</span></h1>
        <p id="brandSub"></p>
      </div>
    </div>
    <div class="controls">
      <select id="langSelect" aria-label="Idioma / Language">
        <option value="es">ES</option>
        <option value="en">EN</option>
      </select>
      <button id="btnTheme" class="secondary" type="button">☀️ Claro</button>
      <label class="check" title="No realiza consultas externas de ISP">
        <input type="checkbox" id="chkOffline" /> <span id="lblOffline">Modo 100% local</span>
      </label>
      <label class="check">
        <input type="checkbox" id="chkPorts" checked /> <span id="lblPorts">Puertos comunes</span>
      </label>
      <button id="btnRefreshIfaces" class="secondary" type="button">Actualizar</button>
      <button id="btnScan" type="button">Escanear Red</button>
      <button id="btnCancel" class="danger" type="button" style="display:none;">Cancelar</button>
      <button id="btnDonate" class="paypal-btn" type="button" title="Apoyar al creador vía PayPal">♥ Donar</button>
      <button id="btnQuit" class="secondary" type="button" title="Detener servidor local">Cerrar App</button>
    </div>
  </header>

  <div class="section-bar">
    <span style="font-size:0.82rem;color:var(--muted);font-weight:600;" id="lblIfacesTitle">Interfaces de red detectadas</span>
    <label class="check" id="wrapVirtualToggle" style="display:none;padding:4px 10px;font-size:0.8rem;">
      <input type="checkbox" id="chkVirtual" /> <span id="lblVirtual">Mostrar virtuales (Docker/VPN)</span>
    </label>
  </div>
  <div id="ifaceGrid" class="iface-grid"></div>

  <div class="cidr-bar">
    <label for="cidrInput" id="lblCidrInput">Rango CIDR a escanear:</label>
    <input type="text" id="cidrInput" placeholder="192.168.1.0/24" />
    <span id="lblCidrHint" style="font-size:0.8rem;color:var(--muted);">Puedes editar el rango manualmente (máx. /22 = 1022 hosts).</span>
  </div>

  <div id="noticeBanner" class="notice-banner"></div>

  <div id="progressWrap" class="progress-wrap">
    <div style="display:flex;justify-content:space-between;font-size:0.86rem;">
      <span id="progressText">Iniciando escaneo...</span>
      <span id="progressPct" class="mono">0%</span>
    </div>
    <div class="progress-bar-bg"><div id="progressFill" class="progress-bar-fill"></div></div>
  </div>

  <div class="kpis">
    <div class="kpi"><div class="label" id="lblKpiHosts">Dispositivos activos</div><div class="value" id="kpiHosts">—</div></div>
    <div class="kpi"><div class="label" id="lblKpiCidr">Subred escaneada</div><div class="value mono" style="font-size:1.1rem;" id="kpiCidr">—</div></div>
    <div class="kpi"><div class="label" id="lblKpiPorts">Puertos abiertos</div><div class="value" id="kpiPorts">—</div></div>
    <div class="kpi"><div class="label" id="lblKpiTime">Tiempo</div><div class="value" id="kpiTime">—</div></div>
    <div class="kpi kpi-isp">
      <div class="label" id="lblKpiIsp">Proveedor de Internet (ISP)</div>
      <div class="value kpi-isp-val" id="kpiIsp">—</div>
      <div class="mono kpi-isp-meta" id="kpiIspMeta"></div>
    </div>
  </div>

  <div class="toolbar">
    <input type="text" id="searchBox" placeholder="Filtrar por IP, nombre, alias, SO, tipo, MAC, fabricante o puerto..." style="min-width:280px;flex:1;max-width:500px;" />
    <div style="display:flex;gap:8px;">
      <button id="btnCsv" class="secondary" type="button" disabled>Exportar CSV</button>
      <button id="btnJson" class="secondary" type="button" disabled>Exportar JSON</button>
    </div>
  </div>

  <div id="filterChips" class="chips"></div>

  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th class="sortable" data-sort="ip"><span id="thIp">IP</span><span class="sort-ind"></span></th>
          <th class="sortable" data-sort="name"><span id="thHost">Nombre / Alias</span><span class="sort-ind"></span></th>
          <th class="sortable" data-sort="type"><span id="thType">Tipo</span><span class="sort-ind"></span></th>
          <th class="sortable" data-sort="os"><span id="thOs">Sistema Operativo</span><span class="sort-ind"></span></th>
          <th class="sortable" data-sort="mac"><span id="thMac">MAC</span><span class="sort-ind"></span></th>
          <th class="sortable" data-sort="vendor"><span id="thVendor">Fabricante</span><span class="sort-ind"></span></th>
          <th class="sortable" data-sort="latency"><span id="thLatency">Latencia</span><span class="sort-ind"></span></th>
          <th class="sortable" data-sort="ports"><span id="thPorts">Puertos / Servicios</span><span class="sort-ind"></span></th>
          <th id="thActions">Acciones</th>
        </tr>
      </thead>
      <tbody id="tbodyHosts">
        <tr><td colspan="9" class="empty">Selecciona una interfaz (LAN o Wireless) y pulsa <strong>Escanear Red</strong>.</td></tr>
      </tbody>
    </table>
  </div>
</div>

<!-- Modal Autor -->
<div id="authorModal" class="modal-backdrop">
  <div class="modal-card">
    <h3 id="modalTitle">Contactar al creador</h3>
    <p id="modalDesc">Ormay Jimenez — <span class="mono">ormayjcapote@gmail.com</span></p>
    <div class="modal-actions">
      <a id="btnSendMail" href="mailto:ormayjcapote@gmail.com?subject=NetScan%20Local">Enviar correo</a>
      <a id="btnAuthorPaypal" class="paypal-link" href="__PAYPAL_DONATE_URL__" target="_blank" rel="noopener noreferrer">Donar con PayPal ↗</a>
      <button id="btnCopyMail" class="secondary" type="button">Copiar correo</button>
      <button id="btnCloseModal" class="secondary" type="button" data-close-modal="authorModal">Cerrar</button>
    </div>
  </div>
</div>

<!-- Modal Donación PayPal -->
<div id="donateModal" class="modal-backdrop">
  <div class="modal-card">
    <h3 id="donateModalTitle">Apoyar a NetScan Local</h3>
    <p id="donateModalDesc">Si NetScan Local te resulta útil, puedes apoyar su desarrollo continuo con una donación voluntaria por PayPal a <strong>Ormay Jimenez</strong> (<span class="mono">ormayjcapote@gmail.com</span>).</p>
    <div class="modal-actions">
      <a id="btnPaypalDonate" class="paypal-link" href="__PAYPAL_DONATE_URL__" target="_blank" rel="noopener noreferrer">Donar con PayPal ↗</a>
      <button id="btnCopyPaypal" class="secondary" type="button">Copiar correo PayPal</button>
      <button id="btnCloseDonate" class="secondary" type="button" data-close-modal="donateModal">Cerrar</button>
    </div>
  </div>
</div>

<!-- Modal Alias -->
<div id="aliasModal" class="modal-backdrop">
  <div class="modal-card">
    <h3 id="aliasModalTitle">Nombre personalizado (Alias)</h3>
    <p id="aliasModalMeta" class="mono"></p>
    <input type="text" id="aliasInput" style="width:100%;" maxlength="80" placeholder="Ej: TV Sala, iPhone, Servidor NAS..." />
    <div class="modal-actions">
      <button id="btnSaveAlias" type="button">Guardar</button>
      <button id="btnClearAlias" class="secondary" type="button">Limpiar</button>
      <button id="btnCloseAlias" class="secondary" type="button" data-close-modal="aliasModal">Cancelar</button>
    </div>
  </div>
</div>

<!-- Modal Escaneo Profundo de Puertos -->
<div id="deepModal" class="modal-backdrop">
  <div class="modal-card">
    <h3 id="deepModalTitle">Escaneo profundo de puertos</h3>
    <p id="deepModalMeta" class="mono"></p>
    <div style="display:flex;gap:8px;margin-bottom:12px;">
      <input type="text" id="deepPortsInput" style="flex:1;" placeholder="Opcional: 22,80,443,8000-8020 (vacío = Top 65)" />
      <button id="btnRunDeep" type="button">Escanear</button>
    </div>
    <div id="deepModalResults" style="font-size:0.86rem;min-height:48px;"></div>
    <div class="modal-actions">
      <button id="btnCloseDeep" class="secondary" type="button" data-close-modal="deepModal">Cerrar</button>
    </div>
  </div>
</div>

<div id="toast" class="toast"></div>

<script>
const API_TOKEN = "__NETSCAN_TOKEN__";
const WEB_PORTS = new Set([80, 81, 443, 3000, 4443, 5000, 5001, 8000, 8006, 8008, 8080, 8081, 8096, 8123, 8443, 8888, 9000, 9090, 10000, 32400]);
const HTTPS_PORTS = new Set([443, 4443, 5001, 8006, 8443]);

const I18N = {
  es: {
    brandSub: 'Escáner de dispositivos en red local (LAN Ethernet y Wireless Wi-Fi) • <button type="button" class="author-btn" id="openAuthorBtn">Creada por Ormay Jimenez</button>',
    modalTitle: 'Contactar al creador',
    sendMail: 'Enviar correo',
    copyMail: 'Copiar correo',
    copiedMail: '¡Correo copiado!',
    closeModal: 'Cerrar',
    offlineMode: 'Modo 100% local',
    scanPorts: 'Puertos comunes',
    refreshIfaces: 'Actualizar',
    scanBtn: 'Escanear Red',
    cancelBtn: 'Cancelar',
    donateBtn: '♥ Donar',
    donateTitle: 'Apoyar a NetScan Local',
    donateDesc: 'Si NetScan Local te resulta útil, puedes apoyar su desarrollo continuo con una donación voluntaria por PayPal a <strong>Ormay Jimenez</strong> (<span class="mono">ormayjcapote@gmail.com</span>).',
    paypalBtn: 'Donar con PayPal ↗',
    copyPaypal: 'Copiar correo PayPal',
    quitBtn: 'Cerrar App',
    ifacesTitle: 'Interfaces de red detectadas',
    showVirtual: 'Mostrar virtuales (Docker/VPN)',
    cidrInput: 'Rango CIDR a escanear:',
    cidrHint: 'Puedes editar el rango manualmente (máx. /22 = 1022 hosts).',
    truncatedNotice: 'Subred grande ({from}) acotada automáticamente a {to} para un escaneo rápido.',
    kpiHosts: 'Dispositivos activos',
    kpiCidr: 'Subred escaneada',
    kpiPorts: 'Puertos abiertos',
    kpiTime: 'Tiempo',
    kpiIsp: 'Proveedor de Internet (ISP)',
    ispDetecting: 'Detectando...',
    ispOffline: 'Sin conexión a internet',
    ispPrivacy: 'Desactivado (Modo local)',
    searchPh: 'Filtrar por IP, nombre, alias, SO, tipo, MAC, fabricante o puerto...',
    exportCsv: 'Exportar CSV',
    exportJson: 'Exportar JSON',
    thIp: 'IP',
    thHost: 'Nombre / Alias',
    thType: 'Tipo',
    thOs: 'Sistema Operativo',
    thMac: 'MAC',
    thVendor: 'Fabricante',
    thLatency: 'Latencia',
    thPorts: 'Puertos / Servicios',
    thActions: 'Acciones',
    emptyInitial: 'Selecciona una interfaz (LAN o Wireless) y pulsa <strong>Escanear Red</strong>.',
    emptyFilter: 'No se encontraron dispositivos con ese filtro.',
    noIfaces: 'No se detectaron interfaces de red activas.',
    invalidCidr: 'Ingresa un rango CIDR válido (ej. 192.168.1.0/24).',
    subnet: 'Subred',
    virtualBadge: 'Virtual',
    you: 'Tú',
    gateway: 'Gateway',
    newBadge: 'NUEVO',
    newCount: '{n} nuevo(s)',
    phaseDiscovering: 'Descubriendo dispositivos activos...',
    phaseScanning: 'Escaneando hosts ({done}/{total}) • {found} encontrados...',
    phaseEnriching: 'Analizando dispositivos ({done}/{total})...',
    phaseCompleted: 'Completado: {found} dispositivos en {sec}s',
    phaseCancelled: 'Escaneo cancelado ({found} dispositivos parciales).',
    phaseError: 'Error: {err}',
    starting: 'Iniciando escaneo...',
    stoppedTitle: 'NetScan Local detenido',
    stoppedSub: 'Ya puedes cerrar esta ventana.',
    themeToLight: '☀️ Claro',
    themeToDark: '🌙 Oscuro',
    copied: 'Copiado: {val}',
    actPorts: 'Puertos',
    actWol: 'WoL',
    actAlias: 'Alias',
    wolSent: 'Paquete Wake-on-LAN enviado a {mac}',
    wolErr: 'No se pudo enviar Wake-on-LAN',
    aliasTitle: 'Nombre personalizado (Alias)',
    aliasPh: 'Ej: TV Sala, iPhone, Servidor NAS...',
    save: 'Guardar',
    clear: 'Limpiar',
    aliasSaved: 'Alias guardado correctamente',
    deepTitle: 'Escaneo profundo de puertos',
    deepPh: 'Opcional: 22,80,443,8000-8020 (vacío = Top 65)',
    deepRun: 'Escanear',
    deepRunning: 'Escaneando puertos en {ip}...',
    deepNone: 'No se detectaron puertos abiertos entre los {n} probados ({sec}s).',
    deepFound: '{open} puerto(s) abiertos de {n} probados en {sec}s:',
    chips: {
      all: 'Todos',
      new: 'Nuevos',
      router: 'Routers',
      pc: 'PC / Apple',
      mobile: 'Móviles',
      server: 'Servidores / NAS',
      printer: 'Impresoras',
      iot: 'IoT / TV',
      ports: 'Con puertos'
    },
    types: {
      'Router / Gateway': 'Router / Gateway',
      'Router / Red': 'Router / Red',
      'Este equipo': 'Este equipo',
      'Impresora': 'Impresora',
      'Máquina Virtual': 'Máquina Virtual',
      'Servidor / NAS': 'Servidor / NAS',
      'IoT / Smart Home': 'IoT / Smart Home',
      'TV / Consola': 'TV / Consola',
      'PC Windows': 'PC Windows',
      'Dispositivo Apple': 'Dispositivo Apple',
      'Móvil / Tablet': 'Móvil / Tablet',
      'Servidor / Red': 'Servidor / Red',
      'Dispositivo': 'Dispositivo'
    },
    osMap: {
      'Desconocido': 'Desconocido',
      'Firmware Router / Embebido': 'Firmware Router / Embebido',
      'Firmware IoT / Embebido': 'Firmware IoT / Embebido',
      'Firmware Impresora': 'Firmware Impresora'
    },
    vendors: {
      'Desconocido': 'Desconocido',
      'MAC Privada / Aleatoria': 'MAC Privada / Aleatoria'
    }
  },
  en: {
    brandSub: 'Local network device scanner (LAN Ethernet & Wireless Wi-Fi) • <button type="button" class="author-btn" id="openAuthorBtn">Created by Ormay Jimenez</button>',
    modalTitle: 'Contact the creator',
    sendMail: 'Send email',
    copyMail: 'Copy email',
    copiedMail: 'Email copied!',
    closeModal: 'Close',
    offlineMode: '100% Local mode',
    scanPorts: 'Common ports',
    refreshIfaces: 'Refresh',
    scanBtn: 'Scan Network',
    cancelBtn: 'Cancel',
    donateBtn: '♥ Donate',
    donateTitle: 'Support NetScan Local',
    donateDesc: 'If you find NetScan Local useful, you can support its ongoing development with a voluntary PayPal donation to <strong>Ormay Jimenez</strong> (<span class="mono">ormayjcapote@gmail.com</span>).',
    paypalBtn: 'Donate with PayPal ↗',
    copyPaypal: 'Copy PayPal email',
    quitBtn: 'Quit App',
    ifacesTitle: 'Detected network interfaces',
    showVirtual: 'Show virtual (Docker/VPN)',
    cidrInput: 'CIDR range to scan:',
    cidrHint: 'You can edit the range manually (max /22 = 1022 hosts).',
    truncatedNotice: 'Large subnet ({from}) automatically narrowed to {to} for fast scanning.',
    kpiHosts: 'Active devices',
    kpiCidr: 'Scanned subnet',
    kpiPorts: 'Open ports',
    kpiTime: 'Duration',
    kpiIsp: 'Internet Provider (ISP)',
    ispDetecting: 'Detecting...',
    ispOffline: 'No internet connection',
    ispPrivacy: 'Disabled (Local mode)',
    searchPh: 'Filter by IP, hostname, alias, OS, type, MAC, vendor or port...',
    exportCsv: 'Export CSV',
    exportJson: 'Export JSON',
    thIp: 'IP',
    thHost: 'Hostname / Alias',
    thType: 'Type',
    thOs: 'Operating System',
    thMac: 'MAC',
    thVendor: 'Vendor',
    thLatency: 'Latency',
    thPorts: 'Ports / Services',
    thActions: 'Actions',
    emptyInitial: 'Select an interface (LAN or Wireless) and click <strong>Scan Network</strong>.',
    emptyFilter: 'No devices matched your filter.',
    noIfaces: 'No active network interfaces detected.',
    invalidCidr: 'Enter a valid CIDR range (e.g. 192.168.1.0/24).',
    subnet: 'Subnet',
    virtualBadge: 'Virtual',
    you: 'You',
    gateway: 'Gateway',
    newBadge: 'NEW',
    newCount: '{n} new',
    phaseDiscovering: 'Discovering active devices...',
    phaseScanning: 'Scanning hosts ({done}/{total}) • {found} found...',
    phaseEnriching: 'Analyzing devices ({done}/{total})...',
    phaseCompleted: 'Completed: {found} devices in {sec}s',
    phaseCancelled: 'Scan cancelled ({found} partial devices).',
    phaseError: 'Error: {err}',
    starting: 'Starting scan...',
    stoppedTitle: 'NetScan Local stopped',
    stoppedSub: 'You can close this window now.',
    themeToLight: '☀️ Light',
    themeToDark: '🌙 Dark',
    copied: 'Copied: {val}',
    actPorts: 'Ports',
    actWol: 'WoL',
    actAlias: 'Alias',
    wolSent: 'Wake-on-LAN magic packet sent to {mac}',
    wolErr: 'Could not send Wake-on-LAN',
    aliasTitle: 'Custom device name (Alias)',
    aliasPh: 'e.g. Living Room TV, iPhone, NAS Server...',
    save: 'Save',
    clear: 'Clear',
    aliasSaved: 'Alias saved successfully',
    deepTitle: 'Deep port scan',
    deepPh: 'Optional: 22,80,443,8000-8020 (empty = Top 65)',
    deepRun: 'Scan',
    deepRunning: 'Scanning ports on {ip}...',
    deepNone: 'No open ports found among {n} checked ({sec}s).',
    deepFound: '{open} open port(s) out of {n} checked in {sec}s:',
    chips: {
      all: 'All',
      new: 'New',
      router: 'Routers',
      pc: 'PC / Apple',
      mobile: 'Mobile',
      server: 'Servers / NAS',
      printer: 'Printers',
      iot: 'IoT / TV',
      ports: 'Open ports'
    },
    types: {
      'Router / Gateway': 'Router / Gateway',
      'Router / Red': 'Router / Network',
      'Este equipo': 'This device',
      'Impresora': 'Printer',
      'Máquina Virtual': 'Virtual Machine',
      'Servidor / NAS': 'Server / NAS',
      'IoT / Smart Home': 'IoT / Smart Home',
      'TV / Consola': 'TV / Console',
      'PC Windows': 'Windows PC',
      'Dispositivo Apple': 'Apple Device',
      'Móvil / Tablet': 'Mobile / Tablet',
      'Servidor / Red': 'Server / Network',
      'Dispositivo': 'Device'
    },
    osMap: {
      'Desconocido': 'Unknown',
      'Firmware Router / Embebido': 'Router / Embedded Firmware',
      'Firmware IoT / Embebido': 'IoT / Embedded Firmware',
      'Firmware Impresora': 'Printer Firmware'
    },
    vendors: {
      'Desconocido': 'Unknown',
      'MAC Privada / Aleatoria': 'Private / Randomized MAC'
    }
  }
};

let currentLang = 'es';
let currentTheme = 'dark';
let offlineMode = false;
let showVirtualIfaces = false;
let interfaces = [];
let selectedIface = null;
let lastData = null;
let liveHosts = [];
let isScanning = false;
let pollTimer = null;
let ispData = null;
let activeChip = 'all';
let sortKey = 'ip';
let sortDir = 1;
let aliasTargetMac = '';
let deepTargetIp = '';
let toastTimer = null;

function t(key, vars) {
  let val = (I18N[currentLang] && I18N[currentLang][key]) || I18N.es[key] || key;
  if (vars && typeof val === 'string') {
    for (const [k, v] of Object.entries(vars)) val = val.replaceAll(`{${k}}`, String(v));
  }
  return val;
}
function trType(val) { return (I18N[currentLang].types && I18N[currentLang].types[val]) || val; }
function trOs(val) { return (I18N[currentLang].osMap && I18N[currentLang].osMap[val]) || val || t('osMap')['Desconocido']; }
function trVendor(val) { return (I18N[currentLang].vendors && I18N[currentLang].vendors[val]) || val; }
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function showToast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.add('show');
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), 2600);
}

async function apiPost(url, payload) {
  const res = await fetch(url, {
    method: 'POST',
    headers: {'Content-Type': 'application/json', 'X-NetScan-Token': API_TOKEN},
    body: JSON.stringify(payload || {})
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function persistSettings(patch) {
  apiPost('/api/settings', patch).catch(() => {});
}

function applyTheme(theme, save = true) {
  currentTheme = theme === 'light' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', currentTheme);
  document.getElementById('btnTheme').textContent = currentTheme === 'dark' ? t('themeToLight') : t('themeToDark');
  if (save) persistSettings({theme: currentTheme});
}

function applyLanguage(lang, save = true) {
  currentLang = lang === 'en' ? 'en' : 'es';
  document.documentElement.lang = currentLang;
  document.getElementById('langSelect').value = currentLang;
  document.getElementById('brandSub').innerHTML = t('brandSub');
  const authorBtn = document.getElementById('openAuthorBtn');
  if (authorBtn) authorBtn.addEventListener('click', () => openModal('authorModal'));
  document.getElementById('lblOffline').textContent = t('offlineMode');
  document.getElementById('lblPorts').textContent = t('scanPorts');
  document.getElementById('btnRefreshIfaces').textContent = t('refreshIfaces');
  document.getElementById('btnScan').textContent = t('scanBtn');
  document.getElementById('btnCancel').textContent = t('cancelBtn');
  document.getElementById('btnDonate').textContent = t('donateBtn');
  document.getElementById('btnQuit').textContent = t('quitBtn');
  document.getElementById('lblIfacesTitle').textContent = t('ifacesTitle');
  document.getElementById('lblVirtual').textContent = t('showVirtual');
  document.getElementById('lblCidrInput').textContent = t('cidrInput');
  document.getElementById('lblCidrHint').textContent = t('cidrHint');
  document.getElementById('lblKpiHosts').textContent = t('kpiHosts');
  document.getElementById('lblKpiCidr').textContent = t('kpiCidr');
  document.getElementById('lblKpiPorts').textContent = t('kpiPorts');
  document.getElementById('lblKpiTime').textContent = t('kpiTime');
  document.getElementById('lblKpiIsp').textContent = t('kpiIsp');
  document.getElementById('searchBox').placeholder = t('searchPh');
  document.getElementById('btnCsv').textContent = t('exportCsv');
  document.getElementById('btnJson').textContent = t('exportJson');
  document.getElementById('thIp').textContent = t('thIp');
  document.getElementById('thHost').textContent = t('thHost');
  document.getElementById('thType').textContent = t('thType');
  document.getElementById('thOs').textContent = t('thOs');
  document.getElementById('thMac').textContent = t('thMac');
  document.getElementById('thVendor').textContent = t('thVendor');
  document.getElementById('thLatency').textContent = t('thLatency');
  document.getElementById('thPorts').textContent = t('thPorts');
  document.getElementById('thActions').textContent = t('thActions');
  document.getElementById('btnTheme').textContent = currentTheme === 'dark' ? t('themeToLight') : t('themeToDark');
  document.getElementById('modalTitle').textContent = t('modalTitle');
  document.getElementById('btnSendMail').textContent = t('sendMail');
  document.getElementById('btnAuthorPaypal').textContent = t('paypalBtn');
  document.getElementById('btnCopyMail').textContent = t('copyMail');
  document.getElementById('btnCloseModal').textContent = t('closeModal');
  document.getElementById('donateModalTitle').textContent = t('donateTitle');
  document.getElementById('donateModalDesc').innerHTML = t('donateDesc');
  document.getElementById('btnPaypalDonate').textContent = t('paypalBtn');
  document.getElementById('btnCopyPaypal').textContent = t('copyPaypal');
  document.getElementById('btnCloseDonate').textContent = t('closeModal');
  document.getElementById('aliasModalTitle').textContent = t('aliasTitle');
  document.getElementById('aliasInput').placeholder = t('aliasPh');
  document.getElementById('btnSaveAlias').textContent = t('save');
  document.getElementById('btnClearAlias').textContent = t('clear');
  document.getElementById('btnCloseAlias').textContent = t('cancelBtn');
  document.getElementById('deepModalTitle').textContent = t('deepTitle');
  document.getElementById('deepPortsInput').placeholder = t('deepPh');
  document.getElementById('btnRunDeep').textContent = t('deepRun');
  document.getElementById('btnCloseDeep').textContent = t('closeModal');
  renderIsp();
  renderChips();
  renderInterfaces();
  renderTable();
  if (save) persistSettings({lang: currentLang});
}

async function loadIsp() {
  if (offlineMode) {
    ispData = { offline_mode: true };
    renderIsp();
    return;
  }
  document.getElementById('kpiIsp').textContent = t('ispDetecting');
  document.getElementById('kpiIspMeta').textContent = '';
  try {
    const res = await fetch('/api/isp');
    ispData = await res.json();
  } catch (e) {
    ispData = { ok: 'false' };
  }
  renderIsp();
}

function renderIsp() {
  const el = document.getElementById('kpiIsp');
  const meta = document.getElementById('kpiIspMeta');
  if (offlineMode || (ispData && ispData.offline_mode)) {
    el.textContent = t('ispPrivacy');
    el.title = '';
    meta.textContent = '';
    meta.title = '';
    return;
  }
  if (!ispData) return;
  if (ispData.ok === 'true' && ispData.isp) {
    const metaText = [ispData.public_ip, ispData.asn, ispData.location].filter(Boolean).join(' • ');
    el.textContent = ispData.isp;
    el.title = ispData.isp;
    meta.textContent = metaText;
    meta.title = metaText;
  } else {
    el.textContent = t('ispOffline');
    el.title = '';
    meta.textContent = '';
    meta.title = '';
  }
}

async function loadInterfaces() {
  const res = await fetch('/api/interfaces');
  interfaces = await res.json();
  const hasVirt = interfaces.some(i => i.is_virtual);
  document.getElementById('wrapVirtualToggle').style.display = hasVirt ? 'inline-flex' : 'none';
  const visible = getVisibleInterfaces();
  if (!selectedIface && visible.length > 0) {
    selectedIface = visible.find(i => i.is_default) || visible[0];
  } else if (selectedIface) {
    selectedIface = visible.find(i => i.name === selectedIface.name) || visible[0] || null;
  }
  if (selectedIface) {
    document.getElementById('cidrInput').value = selectedIface.cidr;
  }
  renderInterfaces();
}

function getVisibleInterfaces() {
  if (showVirtualIfaces) return interfaces;
  const phys = interfaces.filter(i => !i.is_virtual);
  return phys.length ? phys : interfaces;
}

function renderInterfaces() {
  const grid = document.getElementById('ifaceGrid');
  const visible = getVisibleInterfaces();
  if (!visible.length) {
    grid.innerHTML = `<div class="iface-card">${t('noIfaces')}</div>`;
    return;
  }
  grid.innerHTML = visible.map((i, idx) => {
    const active = selectedIface && selectedIface.name === i.name && selectedIface.ip === i.ip ? 'active' : '';
    const isWifi = i.conn_type === 'Wireless';
    const badgeCls = isWifi ? 'wifi' : 'lan';
    const extra = isWifi && i.ssid ? ` • SSID: <strong>${esc(i.ssid)}</strong>` : '';
    const gw = i.gateway ? ` • GW: <span class="mono">${esc(i.gateway)}</span>` : '';
    const virt = i.is_virtual ? `<span class="badge virt">${t('virtualBadge')}</span>` : '';
    return `
      <div class="iface-card ${active}" data-iface-idx="${idx}">
        <div class="iface-top">
          <strong class="mono">${esc(i.name)}</strong>
          <span style="display:inline-flex;gap:5px;">${virt}<span class="badge ${badgeCls}">${esc(i.conn_type)}</span></span>
        </div>
        <div class="iface-meta">
          IP: <span class="mono">${esc(i.ip)}/${i.prefix}</span>${extra}<br/>
          ${t('subnet')}: <span class="mono">${esc(i.cidr)}</span>${gw}
        </div>
      </div>
    `;
  }).join('');
}

document.getElementById('ifaceGrid').addEventListener('click', (e) => {
  const card = e.target.closest('.iface-card[data-iface-idx]');
  if (!card) return;
  const visible = getVisibleInterfaces();
  const item = visible[Number(card.dataset.ifaceIdx)];
  if (!item) return;
  selectedIface = item;
  document.getElementById('cidrInput').value = item.cidr;
  renderInterfaces();
});

async function startScan() {
  const cidrVal = document.getElementById('cidrInput').value.trim() || (selectedIface ? selectedIface.cidr : '');
  if (!cidrVal) return showToast(t('invalidCidr'));
  const scanPorts = document.getElementById('chkPorts').checked;
  const sameNet = selectedIface && selectedIface.cidr === cidrVal;
  try {
    await apiPost('/api/scan', {
      cidr: cidrVal,
      self_ip: sameNet ? selectedIface.ip : (selectedIface ? selectedIface.ip : ''),
      self_mac: sameNet ? (selectedIface.mac || '') : '',
      gateway_ip: sameNet ? (selectedIface.gateway || '') : '',
      scan_ports: scanPorts
    });
  } catch (err) {
    showToast(err.message);
    return;
  }
  isScanning = true;
  liveHosts = [];
  document.getElementById('btnScan').disabled = true;
  document.getElementById('btnCancel').style.display = 'inline-block';
  document.getElementById('progressWrap').style.display = 'block';
  document.getElementById('noticeBanner').style.display = 'none';
  document.getElementById('progressText').textContent = t('starting');
  pollStatus();
}

async function cancelScan() {
  document.getElementById('btnCancel').disabled = true;
  await apiPost('/api/scan/cancel', {}).catch(() => {});
}

function formatProgressMessage(st) {
  if (st.phase === 'discovering') return t('phaseDiscovering');
  if (st.phase === 'scanning') return t('phaseScanning', {done: st.progress, total: st.total, found: st.found || 0});
  if (st.phase === 'enriching') return t('phaseEnriching', {done: st.progress, total: st.total});
  if (st.phase === 'completed' && st.last_result) {
    return t('phaseCompleted', {found: st.last_result.hosts.length, sec: st.last_result.duration_sec});
  }
  if (st.phase === 'cancelled') {
    const cnt = st.last_result ? st.last_result.hosts.length : (st.partial_hosts || []).length;
    return t('phaseCancelled', {found: cnt});
  }
  if (st.phase === 'error') return t('phaseError', {err: st.error || 'Unknown'});
  return t('starting');
}

async function pollStatus() {
  if (pollTimer) clearTimeout(pollTimer);
  try {
    const res = await fetch('/api/status');
    const st = await res.json();
    const pct = st.total > 0 ? Math.min(100, Math.round((st.progress / st.total) * 100)) : 0;
    document.getElementById('progressText').textContent = formatProgressMessage(st);
    document.getElementById('progressPct').textContent = pct + '%';
    document.getElementById('progressFill').style.width = pct + '%';

    if (st.running) {
      if (Array.isArray(st.partial_hosts) && st.partial_hosts.length) {
        liveHosts = st.partial_hosts;
        renderTable();
      }
      pollTimer = setTimeout(pollStatus, 300);
    } else {
      isScanning = false;
      document.getElementById('btnScan').disabled = false;
      document.getElementById('btnCancel').style.display = 'none';
      document.getElementById('btnCancel').disabled = false;
      if (st.last_result) {
        lastData = st.last_result;
        liveHosts = st.last_result.hosts || [];
        renderTable();
      }
    }
  } catch (e) {
    isScanning = false;
    document.getElementById('btnScan').disabled = false;
    document.getElementById('btnCancel').style.display = 'none';
  }
}

function ipToNum(ip) {
  return ip.split('.').reduce((acc, oct) => (acc * 256) + (parseInt(oct, 10) || 0), 0);
}

function matchesChip(h, chip) {
  if (chip === 'all') return true;
  if (chip === 'new') return Boolean(h.is_new);
  if (chip === 'ports') return Array.isArray(h.open_ports) && h.open_ports.length > 0;
  const dt = (h.device_type || '').toLowerCase();
  if (chip === 'router') return h.is_gateway || dt.includes('router') || dt.includes('gateway');
  if (chip === 'pc') return dt.includes('pc') || dt.includes('apple') || dt.includes('este equipo') || dt.includes('máquina virtual');
  if (chip === 'mobile') return dt.includes('móvil') || dt.includes('tablet');
  if (chip === 'server') return dt.includes('servidor') || dt.includes('nas');
  if (chip === 'printer') return dt.includes('impresora');
  if (chip === 'iot') return dt.includes('iot') || dt.includes('tv') || dt.includes('consola');
  return true;
}

function renderChips() {
  const wrap = document.getElementById('filterChips');
  const source = isScanning ? liveHosts : (lastData ? lastData.hosts : []);
  const keys = ['all', 'new', 'router', 'pc', 'mobile', 'server', 'printer', 'iot', 'ports'];
  wrap.innerHTML = keys.map(k => {
    const count = source.length ? source.filter(h => matchesChip(h, k)).length : 0;
    const lbl = I18N[currentLang].chips[k] || k;
    const badge = source.length ? ` (${count})` : '';
    return `<button type="button" class="chip ${activeChip === k ? 'active' : ''}" data-chip="${k}">${esc(lbl)}${badge}</button>`;
  }).join('');
}

document.getElementById('filterChips').addEventListener('click', (e) => {
  const btn = e.target.closest('.chip[data-chip]');
  if (!btn) return;
  activeChip = btn.dataset.chip;
  renderChips();
  renderTable();
});

function sortHosts(list) {
  return [...list].sort((a, b) => {
    let va, vb;
    switch (sortKey) {
      case 'ip': va = ipToNum(a.ip); vb = ipToNum(b.ip); break;
      case 'name': va = (a.alias || a.hostname || '').toLowerCase(); vb = (b.alias || b.hostname || '').toLowerCase(); break;
      case 'type': va = trType(a.device_type).toLowerCase(); vb = trType(b.device_type).toLowerCase(); break;
      case 'os': va = trOs(a.os_name).toLowerCase(); vb = trOs(b.os_name).toLowerCase(); break;
      case 'mac': va = a.mac || ''; vb = b.mac || ''; break;
      case 'vendor': va = trVendor(a.vendor).toLowerCase(); vb = trVendor(b.vendor).toLowerCase(); break;
      case 'latency': va = a.latency_ms === null ? 999999 : a.latency_ms; vb = b.latency_ms === null ? 999999 : b.latency_ms; break;
      case 'ports': va = (a.open_ports || []).length; vb = (b.open_ports || []).length; break;
      default: va = ipToNum(a.ip); vb = ipToNum(b.ip);
    }
    if (va < vb) return -1 * sortDir;
    if (va > vb) return 1 * sortDir;
    return 0;
  });
}

function updateSortIndicators() {
  document.querySelectorAll('th.sortable').forEach(th => {
    const ind = th.querySelector('.sort-ind');
    if (th.dataset.sort === sortKey) ind.textContent = sortDir === 1 ? '▲' : '▼';
    else ind.textContent = '';
  });
}

document.querySelectorAll('th.sortable').forEach(th => {
  th.addEventListener('click', () => {
    const key = th.dataset.sort;
    if (sortKey === key) sortDir *= -1;
    else { sortKey = key; sortDir = 1; }
    updateSortIndicators();
    renderTable();
  });
});

function renderPortsCell(h) {
  if (!h.open_ports || !h.open_ports.length) return '<span style="color:var(--muted)">—</span>';
  return h.open_ports.map((p, idx) => {
    const label = (h.services && h.services[idx]) || String(p);
    if (WEB_PORTS.has(p)) {
      const proto = HTTPS_PORTS.has(p) ? 'https' : 'http';
      const url = `${proto}://${h.ip}:${p}`;
      return `<a class="tag mono" href="${esc(url)}" target="_blank" rel="noopener noreferrer" title="Abrir ${esc(url)}">${esc(label)} ↗</a>`;
    }
    return `<span class="tag mono">${esc(label)}</span>`;
  }).join('');
}

function renderTable() {
  updateSortIndicators();
  renderChips();
  const source = isScanning ? liveHosts : (lastData ? lastData.hosts : null);
  const tbody = document.getElementById('tbodyHosts');

  if (!source) {
    tbody.innerHTML = `<tr><td colspan="9" class="empty">${t('emptyInitial')}</td></tr>`;
    return;
  }

  const totalPorts = source.reduce((acc, h) => acc + (h.open_ports ? h.open_ports.length : 0), 0);
  const newCount = source.filter(h => h.is_new).length;
  const newTag = newCount > 0 ? `<span class="tag new-dev" style="font-size:0.72rem;">${t('newCount', {n: newCount})}</span>` : '';
  document.getElementById('kpiHosts').innerHTML = `${source.length} ${newTag}`;
  document.getElementById('kpiPorts').textContent = totalPorts;

  if (lastData && !isScanning) {
    document.getElementById('kpiCidr').textContent = lastData.cidr;
    document.getElementById('kpiTime').textContent = lastData.duration_sec + ' s';
    document.getElementById('btnCsv').disabled = false;
    document.getElementById('btnJson').disabled = false;
    const banner = document.getElementById('noticeBanner');
    if (lastData.truncated_from) {
      banner.textContent = t('truncatedNotice', {from: lastData.truncated_from, to: lastData.cidr});
      banner.style.display = 'block';
    } else {
      banner.style.display = 'none';
    }
  }

  const q = document.getElementById('searchBox').value.trim().toLowerCase();
  const filtered = sortHosts(source.filter(h => {
    if (!matchesChip(h, activeChip)) return false;
    if (!q) return true;
    return [h.ip, h.hostname, h.alias, h.mac, trVendor(h.vendor), trType(h.device_type), trOs(h.os_name), h.discovery_note, ...(h.services || [])]
      .join(' ').toLowerCase().includes(q);
  }));

  if (!filtered.length) {
    tbody.innerHTML = `<tr><td colspan="9" class="empty">${t('emptyFilter')}</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered.map(h => {
    const badges = [];
    if (h.is_gateway) badges.push(`<span class="tag gw">${t('gateway')}</span>`);
    if (h.is_self) badges.push(`<span class="tag self">${t('you')}</span>`);
    if (h.is_new) badges.push(`<span class="tag new-dev">${t('newBadge')}</span>`);

    const nameHtml = h.alias
      ? `<span class="alias-main">${esc(h.alias)}</span>${h.hostname ? `<span class="alias-sub">${esc(h.hostname)}</span>` : ''}`
      : `<span>${esc(h.hostname || '—')}</span>`;

    let latHtml = 'ARP';
    if (h.latency_ms !== null) {
      const cls = h.latency_ms < 15 ? 'lat-good' : (h.latency_ms > 60 ? 'lat-slow' : '');
      latHtml = `<span class="${cls}">${h.latency_ms} ms</span>`;
    }
    const ttlHint = h.ttl ? ` <span style="color:var(--muted);font-size:0.74rem;" class="mono">(TTL ${h.ttl})</span>` : '';
    const noteAttr = h.discovery_note ? ` title="${esc(h.discovery_note)}"` : '';
    const macCell = h.mac
      ? `${esc(h.mac)} <button type="button" class="copy-mini" data-copy="${esc(h.mac)}" title="Copiar MAC">⧉</button>`
      : '—';

    const aliasBtn = h.mac ? `<button type="button" class="icon-btn" data-action="alias" data-mac="${esc(h.mac)}" data-alias="${esc(h.alias || '')}" data-ip="${esc(h.ip)}" title="${t('actAlias')}">✎</button>` : '';
    const wolBtn = (h.mac && !h.is_self) ? `<button type="button" class="icon-btn" data-action="wol" data-mac="${esc(h.mac)}" title="Wake-on-LAN">⚡</button>` : '';
    const deepBtn = `<button type="button" class="icon-btn" data-action="deep" data-ip="${esc(h.ip)}" title="${t('deepTitle')}">🔍</button>`;

    return `
      <tr>
        <td class="mono" style="white-space:nowrap;">
          <strong>${esc(h.ip)}</strong>
          <button type="button" class="copy-mini" data-copy="${esc(h.ip)}" title="Copiar IP">⧉</button>
          <div>${badges.join('')}</div>
        </td>
        <td>${nameHtml}</td>
        <td><span style="display:inline-flex;align-items:center;gap:7px;">${deviceIcon(h.device_type)}<span>${esc(trType(h.device_type))}</span></span></td>
        <td${noteAttr}><span style="display:inline-flex;align-items:center;gap:6px;">${osIcon(h.os_name)}<span>${esc(trOs(h.os_name))}</span></span>${ttlHint}</td>
        <td class="mono" style="white-space:nowrap;">${macCell}</td>
        <td>${esc(trVendor(h.vendor))}</td>
        <td class="mono" style="white-space:nowrap;">${latHtml}</td>
        <td>${renderPortsCell(h)}</td>
        <td><div class="row-actions">${deepBtn}${aliasBtn}${wolBtn}</div></td>
      </tr>
    `;
  }).join('');
}

document.getElementById('tbodyHosts').addEventListener('click', async (e) => {
  const copyBtn = e.target.closest('[data-copy]');
  if (copyBtn) {
    const val = copyBtn.dataset.copy;
    try {
      await navigator.clipboard.writeText(val);
      showToast(t('copied', {val}));
    } catch (err) {}
    return;
  }
  const actBtn = e.target.closest('[data-action]');
  if (!actBtn) return;
  const action = actBtn.dataset.action;
  if (action === 'alias') {
    aliasTargetMac = actBtn.dataset.mac;
    document.getElementById('aliasModalMeta').textContent = `${actBtn.dataset.ip} • ${aliasTargetMac}`;
    document.getElementById('aliasInput').value = actBtn.dataset.alias || '';
    openModal('aliasModal');
    setTimeout(() => document.getElementById('aliasInput').focus(), 40);
  } else if (action === 'wol') {
    try {
      const res = await apiPost('/api/wol', {mac: actBtn.dataset.mac});
      showToast(t('wolSent', {mac: res.mac || actBtn.dataset.mac}));
    } catch (err) {
      showToast(err.message || t('wolErr'));
    }
  } else if (action === 'deep') {
    deepTargetIp = actBtn.dataset.ip;
    document.getElementById('deepModalMeta').textContent = `Host: ${deepTargetIp}`;
    document.getElementById('deepPortsInput').value = '';
    document.getElementById('deepModalResults').innerHTML = '';
    openModal('deepModal');
    runDeepScan();
  }
});

async function saveAlias(val) {
  if (!aliasTargetMac) return;
  try {
    await apiPost('/api/device/alias', {mac: aliasTargetMac, alias: val});
    const updateList = (arr) => {
      if (!Array.isArray(arr)) return;
      for (const h of arr) {
        if ((h.mac || '').toUpperCase() === aliasTargetMac.toUpperCase()) h.alias = val.trim();
      }
    };
    if (lastData) updateList(lastData.hosts);
    updateList(liveHosts);
    closeModal('aliasModal');
    renderTable();
    showToast(t('aliasSaved'));
  } catch (err) {
    showToast(err.message);
  }
}

async function runDeepScan() {
  if (!deepTargetIp) return;
  const out = document.getElementById('deepModalResults');
  const btn = document.getElementById('btnRunDeep');
  btn.disabled = true;
  out.innerHTML = `<span style="color:var(--muted)">${t('deepRunning', {ip: deepTargetIp})}</span>`;
  try {
    const customSpec = document.getElementById('deepPortsInput').value.trim();
    const res = await apiPost('/api/device/portscan', {ip: deepTargetIp, ports: customSpec});
    if (!res.open_ports || !res.open_ports.length) {
      out.innerHTML = `<p style="color:var(--muted);margin:0;">${t('deepNone', {n: res.checked_ports, sec: res.duration_sec})}</p>`;
    } else {
      const tags = res.open_ports.map((p, idx) => {
        const lbl = res.services[idx] || String(p);
        if (WEB_PORTS.has(p)) {
          const proto = HTTPS_PORTS.has(p) ? 'https' : 'http';
          return `<a class="tag mono" href="${proto}://${esc(deepTargetIp)}:${p}" target="_blank" rel="noopener noreferrer">${esc(lbl)} ↗</a>`;
        }
        return `<span class="tag mono">${esc(lbl)}</span>`;
      }).join('');
      out.innerHTML = `<p style="margin-bottom:8px;">${t('deepFound', {open: res.open_ports.length, n: res.checked_ports, sec: res.duration_sec})}</p><div>${tags}</div>`;
    }
  } catch (err) {
    out.innerHTML = `<span style="color:var(--red)">${esc(err.message)}</span>`;
  } finally {
    btn.disabled = false;
  }
}

function deviceIcon(type) {
  const s = 'width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"';
  const low = (type || '').toLowerCase();
  if (low.includes('router') || low.includes('gateway')) {
    return `<svg ${s} style="color:var(--amber);flex-shrink:0;"><rect x="2" y="14" width="20" height="6" rx="2"/><path d="M6 14V8"/><path d="M18 14V8"/><circle cx="6" cy="6" r="1"/><circle cx="18" cy="6" r="1"/><path d="M10 17h4"/></svg>`;
  }
  if (low.includes('impresora')) {
    return `<svg ${s} style="color:#a855f7;flex-shrink:0;"><polyline points="6 9 6 2 18 2 18 9"/><path d="M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2"/><rect x="6" y="14" width="12" height="8"/></svg>`;
  }
  if (low.includes('móvil') || low.includes('tablet')) {
    return `<svg ${s} style="color:var(--wifi);flex-shrink:0;"><rect x="6" y="2" width="12" height="20" rx="2"/><line x1="12" y1="18" x2="12.01" y2="18"/></svg>`;
  }
  if (low.includes('tv') || low.includes('consola')) {
    return `<svg ${s} style="color:#ec4899;flex-shrink:0;"><rect x="2" y="5" width="20" height="13" rx="2"/><path d="M8 21h8"/></svg>`;
  }
  if (low.includes('servidor') || low.includes('nas')) {
    return `<svg ${s} style="color:var(--lan);flex-shrink:0;"><rect x="2" y="3" width="20" height="7" rx="1"/><rect x="2" y="14" width="20" height="7" rx="1"/><line x1="6" y1="6.5" x2="6.01" y2="6.5"/><line x1="6" y1="17.5" x2="6.01" y2="17.5"/></svg>`;
  }
  if (low.includes('iot') || low.includes('smart')) {
    return `<svg ${s} style="color:#ea580c;flex-shrink:0;"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><line x1="12" y1="20" x2="12.01" y2="20"/></svg>`;
  }
  if (low.includes('máquina virtual')) {
    return `<svg ${s} style="color:#7c3aed;flex-shrink:0;"><rect x="3" y="3" width="18" height="18" rx="2"/><rect x="7" y="7" width="10" height="10" rx="1"/></svg>`;
  }
  if (low.includes('este equipo') || low.includes('apple') || low.includes('pc')) {
    return `<svg ${s} style="color:var(--green);flex-shrink:0;"><rect x="2" y="4" width="20" height="13" rx="2"/><path d="M8 21h8"/><path d="M12 17v4"/></svg>`;
  }
  return `<svg ${s} style="color:var(--muted);flex-shrink:0;"><circle cx="12" cy="12" r="9"/><path d="M12 8v4l3 2"/></svg>`;
}

function osIcon(osName) {
  const o = (osName || '').toLowerCase();
  if (o.includes('macos') || o.includes('ios')) return '';
  if (o.includes('windows')) return '⊞';
  if (o.includes('android')) return '🤖';
  if (o.includes('linux') || o.includes('dsm') || o.includes('qts') || o.includes('proxmox')) return '🐧';
  if (o.includes('router') || o.includes('iot') || o.includes('impresora') || o.includes('webos')) return '⚙';
  return '•';
}

function openModal(id) { document.getElementById(id).classList.add('open'); }
function closeModal(id) { document.getElementById(id).classList.remove('open'); }

document.querySelectorAll('.modal-backdrop').forEach(el => {
  el.addEventListener('click', (e) => { if (e.target === el) el.classList.remove('open'); });
});
document.querySelectorAll('[data-close-modal]').forEach(btn => {
  btn.addEventListener('click', () => closeModal(btn.dataset.closeModal));
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    document.querySelectorAll('.modal-backdrop.open').forEach(m => m.classList.remove('open'));
  }
});

document.getElementById('btnTheme').addEventListener('click', () => applyTheme(currentTheme === 'dark' ? 'light' : 'dark'));
document.getElementById('langSelect').addEventListener('change', (e) => applyLanguage(e.target.value));
document.getElementById('chkOffline').addEventListener('change', (e) => {
  offlineMode = e.target.checked;
  persistSettings({offline_mode: offlineMode});
  if (offlineMode) renderIsp();
  else loadIsp();
});
document.getElementById('chkPorts').addEventListener('change', (e) => {
  persistSettings({scan_ports: e.target.checked});
});
document.getElementById('chkVirtual').addEventListener('change', (e) => {
  showVirtualIfaces = e.target.checked;
  persistSettings({show_virtual_ifaces: showVirtualIfaces});
  renderInterfaces();
});
document.getElementById('btnRefreshIfaces').addEventListener('click', () => {
  loadInterfaces();
  loadIsp();
});
document.getElementById('btnScan').addEventListener('click', startScan);
document.getElementById('btnCancel').addEventListener('click', cancelScan);
document.getElementById('cidrInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') startScan(); });
document.getElementById('searchBox').addEventListener('input', renderTable);
document.getElementById('btnCsv').addEventListener('click', () => window.location.href = '/api/export?fmt=csv');
document.getElementById('btnJson').addEventListener('click', () => window.location.href = '/api/export?fmt=json');
document.getElementById('btnSaveAlias').addEventListener('click', () => saveAlias(document.getElementById('aliasInput').value));
document.getElementById('btnClearAlias').addEventListener('click', () => saveAlias(''));
document.getElementById('aliasInput').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') saveAlias(document.getElementById('aliasInput').value);
});
document.getElementById('btnRunDeep').addEventListener('click', runDeepScan);
document.getElementById('deepPortsInput').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') runDeepScan();
});
document.getElementById('btnDonate').addEventListener('click', () => openModal('donateModal'));
document.getElementById('btnCopyPaypal').addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText('ormayjcapote@gmail.com');
    showToast(t('copied', {val: 'ormayjcapote@gmail.com'}));
  } catch (e) {}
});
document.getElementById('btnCopyMail').addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText('ormayjcapote@gmail.com');
    const btn = document.getElementById('btnCopyMail');
    btn.textContent = t('copiedMail');
    setTimeout(() => { btn.textContent = t('copyMail'); }, 1800);
  } catch (e) {}
});
document.getElementById('btnQuit').addEventListener('click', async () => {
  await apiPost('/api/shutdown', {}).catch(() => {});
  document.body.innerHTML = `<div style="max-width:480px;margin:80px auto;text-align:center;font-family:system-ui;"><h2>${t('stoppedTitle')}</h2><p style="color:var(--muted);margin-top:8px;">${t('stoppedSub')}</p></div>`;
  try { window.close(); } catch (e) {}
});

async function initApp() {
  try {
    const res = await fetch('/api/settings');
    const cfg = await res.json();
    currentTheme = cfg.theme === 'light' ? 'light' : 'dark';
    currentLang = cfg.lang === 'en' ? 'en' : 'es';
    offlineMode = Boolean(cfg.offline_mode);
    showVirtualIfaces = Boolean(cfg.show_virtual_ifaces);
    document.getElementById('chkOffline').checked = offlineMode;
    document.getElementById('chkVirtual').checked = showVirtualIfaces;
    document.getElementById('chkPorts').checked = cfg.scan_ports !== false;
  } catch (e) {}
  applyTheme(currentTheme, false);
  applyLanguage(currentLang, false);
  await loadInterfaces();
  loadIsp();
}

initApp();
</script>
</body>
</html>
"""


def parse_custom_ports_spec(spec: str) -> list[int]:
    if not spec or not spec.strip():
        return []
    ports: set[int] = set()
    for chunk in spec.split(","):
        part = chunk.strip()
        if not part:
            continue
        if "-" in part:
            bounds = part.split("-", 1)
            if len(bounds) != 2:
                raise ValueError(f"Rango de puertos inválido: {part}")
            a, b = int(bounds[0].strip()), int(bounds[1].strip())
            if a < 1 or b > 65535 or a > b or (b - a) > 200:
                raise ValueError(f"Rango de puertos fuera de límites (máx. 200): {part}")
            ports.update(range(a, b + 1))
        else:
            p = int(part)
            if p < 1 or p > 65535:
                raise ValueError(f"Puerto inválido: {p}")
            ports.add(p)
        if len(ports) > 200:
            raise ValueError("Máximo 200 puertos personalizados por escaneo.")
    return sorted(ports)


class NetScanHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _is_local_host_valid(self) -> bool:
        host = (self.headers.get("Host") or "").strip().lower()
        if host:
            host_only = host.split(":", 1)[0]
            if host_only not in ("127.0.0.1", "localhost"):
                return False
        origin = (self.headers.get("Origin") or "").strip().lower()
        if origin:
            parsed = urllib.parse.urlparse(origin)
            if parsed.hostname not in ("127.0.0.1", "localhost"):
                return False
        return True

    def _check_csrf_token(self) -> bool:
        if not self._is_local_host_valid():
            return False
        token = self.headers.get("X-NetScan-Token", "")
        return secrets.compare_digest(token, SESSION_TOKEN)

    def _read_json_body(self) -> dict[str, Any]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("Content-Length inválido")
        if length < 0 or length > MAX_REQUEST_BODY:
            raise ValueError("Tamaño de petición excedido")
        raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
        data = json.loads(raw or "{}")
        if not isinstance(data, dict):
            raise ValueError("Se esperaba un objeto JSON")
        return data

    def _send_json(self, data: Any, status: int = 200) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if not self._is_local_host_valid():
            self._send_json({"error": "Host no permitido"}, 403)
            return
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/":
            rendered = (
                HTML_PAGE.replace("__NETSCAN_TOKEN__", SESSION_TOKEN)
                .replace("__APP_VERSION__", __version__)
                .replace("__PAYPAL_DONATE_URL__", PAYPAL_DONATE_URL)
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(rendered)))
            self.end_headers()
            self.wfile.write(rendered)
        elif parsed.path == "/api/interfaces":
            ifaces = [asdict(i) for i in detect_interfaces(include_virtual=True)]
            self._send_json(ifaces)
        elif parsed.path == "/api/settings":
            self._send_json(load_settings())
        elif parsed.path == "/api/isp":
            cfg = load_settings()
            if cfg.get("offline_mode"):
                self._send_json({"ok": "false", "offline_mode": True, "isp": "", "asn": "", "public_ip": "", "location": ""})
            else:
                self._send_json(detect_isp())
        elif parsed.path == "/api/status":
            with STATE_LOCK:
                self._send_json(dict(SCAN_STATE))
        elif parsed.path == "/api/export":
            qs = urllib.parse.parse_qs(parsed.query)
            fmt = qs.get("fmt", ["json"])[0]
            with STATE_LOCK:
                res = SCAN_STATE.get("last_result")
            if not res:
                self._send_json({"error": "No hay resultados aún"}, 404)
                return
            if fmt == "csv":
                buf = io.StringIO()
                writer = csv.writer(buf)
                writer.writerow(["IP", "Alias", "Hostname", "Tipo", "Sistema_Operativo", "TTL", "MAC", "Fabricante", "Nuevo", "Latencia_ms", "Puertos"])
                for h in res["hosts"]:
                    writer.writerow([
                        h["ip"],
                        h.get("alias", ""),
                        h["hostname"],
                        h["device_type"],
                        h.get("os_name", "Desconocido"),
                        h.get("ttl") or "",
                        h["mac"],
                        h["vendor"],
                        "Sí" if h.get("is_new") else "No",
                        h["latency_ms"] if h["latency_ms"] is not None else "ARP",
                        "; ".join(h["services"]),
                    ])
                raw = buf.getvalue().encode("utf-8-sig")
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="netscan_resultados.csv"')
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            else:
                raw = json.dumps(res, indent=2, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="netscan_resultados.json"')
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
        else:
            self.send_error(404)

    def do_POST(self) -> None:
        if not self._check_csrf_token():
            self._send_json({"error": "Token de sesión inválido o ausente"}, 403)
            return

        if self.path == "/api/shutdown":
            self._send_json({"status": "shutting_down"})
            CANCEL_EVENT.set()
            def _do_stop() -> None:
                if ACTIVE_SHUTDOWN_HOOK:
                    try:
                        ACTIVE_SHUTDOWN_HOOK()
                    except Exception:
                        pass
                try:
                    self.server.shutdown()
                except Exception:
                    pass
            threading.Thread(target=_do_stop, daemon=True).start()
            return

        if self.path == "/api/scan/cancel":
            CANCEL_EVENT.set()
            self._send_json({"status": "cancelling"})
            return

        try:
            body = self._read_json_body()
        except Exception as exc:
            self._send_json({"error": str(exc)}, 400)
            return

        if self.path == "/api/settings":
            updated = save_settings(body)
            self._send_json(updated)
            return

        if self.path == "/api/device/alias":
            try:
                res = update_device_alias(str(body.get("mac", "")), str(body.get("alias", "")))
                with STATE_LOCK:
                    last_res = SCAN_STATE.get("last_result")
                    if last_res and isinstance(last_res.get("hosts"), list):
                        for h in last_res["hosts"]:
                            if normalize_mac(h.get("mac", "")) == res["mac"]:
                                h["alias"] = res["alias"]
                self._send_json(res)
            except ValueError as exc:
                self._send_json({"error": str(exc)}, 400)
            return

        if self.path == "/api/wol":
            try:
                mac = send_wol(str(body.get("mac", "")))
                self._send_json({"ok": True, "mac": mac})
            except ValueError as exc:
                self._send_json({"error": str(exc)}, 400)
            return

        if self.path == "/api/device/portscan":
            try:
                ip = str(body.get("ip", "")).strip()
                custom_ports = parse_custom_ports_spec(str(body.get("ports", "")))
                res = deep_scan_host(ip, custom_ports=custom_ports or None)
                self._send_json(res)
            except ValueError as exc:
                self._send_json({"error": str(exc)}, 400)
            return

        if self.path != "/api/scan":
            self.send_error(404)
            return

        cidr = str(body.get("cidr", "")).strip()
        self_ip = str(body.get("self_ip", "")).strip()
        self_mac = str(body.get("self_mac", "")).strip()
        gateway_ip = str(body.get("gateway_ip", "")).strip()
        try:
            validate_and_prepare_network(cidr, self_ip=self_ip)
        except ValueError as exc:
            self._send_json({"error": str(exc)}, 400)
            return

        with STATE_LOCK:
            if SCAN_STATE["running"]:
                self._send_json({"status": "busy"})
                return
            CANCEL_EVENT.clear()
            SCAN_STATE["running"] = True
            SCAN_STATE["phase"] = "discovering"
            SCAN_STATE["progress"] = 0
            SCAN_STATE["total"] = 1
            SCAN_STATE["found"] = 0
            SCAN_STATE["error"] = ""
            SCAN_STATE["partial_hosts"] = []

        def _worker() -> None:
            def _progress(phase: str, done: int, total: int, found: int) -> None:
                with STATE_LOCK:
                    SCAN_STATE["phase"] = phase
                    SCAN_STATE["progress"] = done
                    SCAN_STATE["total"] = total
                    SCAN_STATE["found"] = found

            def _partial(hosts_snapshot: list[dict[str, Any]]) -> None:
                with STATE_LOCK:
                    SCAN_STATE["partial_hosts"] = hosts_snapshot

            try:
                res = scan_network(
                    cidr=cidr,
                    self_ip=self_ip,
                    gateway_ip=gateway_ip,
                    self_mac=self_mac,
                    scan_common_ports=bool(body.get("scan_ports", True)),
                    progress_cb=_progress,
                    partial_cb=_partial,
                    cancel_event=CANCEL_EVENT,
                )
                with STATE_LOCK:
                    SCAN_STATE["last_result"] = res
                    SCAN_STATE["partial_hosts"] = res["hosts"]
                    SCAN_STATE["phase"] = "cancelled" if res.get("cancelled") else "completed"
                    SCAN_STATE["found"] = len(res["hosts"])
            except Exception as exc:
                with STATE_LOCK:
                    SCAN_STATE["phase"] = "error"
                    SCAN_STATE["error"] = str(exc)
            finally:
                with STATE_LOCK:
                    SCAN_STATE["running"] = False

        threading.Thread(target=_worker, daemon=True).start()
        self._send_json({"status": "started"})


# =============================================================================
# Modo CLI y lanzamiento en ventana independiente
# =============================================================================
def run_cli(args: argparse.Namespace) -> None:
    if args.wol:
        try:
            mac = send_wol(args.wol)
            print(f"Paquete Wake-on-LAN enviado a {mac}")
            return
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            sys.exit(1)

    ifaces = detect_interfaces(include_virtual=True)
    target: NetworkInterface | None = None
    if ifaces:
        if args.iface:
            matches = [i for i in ifaces if i.name == args.iface]
            if not matches:
                print(f"Interfaz '{args.iface}' no encontrada. Disponibles: {[i.name for i in ifaces]}", file=sys.stderr)
                sys.exit(1)
            target = matches[0]
        else:
            physical = [i for i in ifaces if not i.is_virtual]
            target = physical[0] if physical else ifaces[0]

    cidr = args.cidr or (target.cidr if target else "")
    if not cidr:
        print("No se detectaron interfaces activas ni se indicó --cidr.", file=sys.stderr)
        sys.exit(1)

    if not args.json:
        print(f"NetScan Local v{__version__} — Creada por Ormay Jimenez")
        if target and not args.cidr:
            print(f"Interfaz: {target.name} [{target.conn_type}] | IP: {target.ip}/{target.prefix} | Subred: {target.cidr}")
            if target.ssid:
                print(f"Red Wi-Fi (SSID): {target.ssid}")
        else:
            print(f"Subred personalizada: {cidr}")
        if not args.offline:
            isp_info = detect_isp(timeout=2.5)
            if isp_info.get("ok") == "true" and isp_info.get("isp"):
                print(f"Proveedor ISP: {isp_info['isp']} | IP pública: {isp_info.get('public_ip') or '—'} {isp_info.get('asn', '')}".strip())
        print("Escaneando...\n")

    try:
        res = scan_network(
            cidr=cidr,
            self_ip=target.ip if target else "",
            gateway_ip=target.gateway if target else "",
            self_mac=target.mac if target else "",
            scan_common_ports=not args.no_ports,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)

    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return

    if res.get("truncated_from"):
        print(f"Aviso: subred {res['truncated_from']} acotada a {res['cidr']}.\n")

    print(f"{'IP':<16} {'NOMBRE / ALIAS':<22} {'TIPO':<18} {'SISTEMA OP.':<22} {'MAC':<18} {'FABRICANTE':<16} {'LATENCIA':<9} {'PUERTOS'}")
    print("-" * 145)
    for h in res["hosts"]:
        lat = f"{h['latency_ms']} ms" if h["latency_ms"] is not None else "ARP"
        ports = ", ".join(str(p) for p in h["open_ports"]) or "—"
        name = h.get("alias") or h["hostname"] or "—"
        new_mark = " *" if h.get("is_new") else ""
        print(
            f"{h['ip']:<16} {(name + new_mark)[:21]:<22} {h['device_type'][:17]:<18} {h.get('os_name', 'Desconocido')[:21]:<22} "
            f"{h['mac'] or '—':<18} {h['vendor'][:15]:<16} {lat:<9} {ports}"
        )
    print(f"\nTotal: {len(res['hosts'])} dispositivos encontrados en {res['duration_sec']}s.")


def find_app_browser() -> str | None:
    system = platform.system()
    candidates: list[str] = []
    if system == "Windows":
        pf = os.environ.get("PROGRAMFILES", r"C:\Program Files")
        pf86 = os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)")
        local_app = os.environ.get("LOCALAPPDATA", "")
        candidates = [
            os.path.join(pf86, "Microsoft", "Edge", "Application", "msedge.exe"),
            os.path.join(pf, "Microsoft", "Edge", "Application", "msedge.exe"),
            os.path.join(pf, "Google", "Chrome", "Application", "chrome.exe"),
            os.path.join(pf86, "Google", "Chrome", "Application", "chrome.exe"),
            os.path.join(local_app, "Google", "Chrome", "Application", "chrome.exe"),
            os.path.join(pf, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
        ]
        for cmd in ("msedge", "chrome", "brave"):
            found = shutil.which(cmd)
            if found:
                candidates.append(found)
    elif system == "Darwin":
        candidates = [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            "/Applications/Vivaldi.app/Contents/MacOS/Vivaldi",
        ]
    else:
        for cmd in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "brave-browser", "brave", "microsoft-edge", "vivaldi"):
            found = shutil.which(cmd)
            if found:
                candidates.append(found)

    for c in candidates:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


def bind_local_server(preferred_port: int, allow_fallback: bool = True) -> tuple[http.server.ThreadingHTTPServer, int]:
    ports_to_try = [preferred_port]
    if allow_fallback and preferred_port != 0:
        ports_to_try.extend(range(preferred_port + 1, preferred_port + 11))
        ports_to_try.append(0)
    last_err: Exception | None = None
    for p in ports_to_try:
        try:
            srv = http.server.ThreadingHTTPServer(("127.0.0.1", p), NetScanHandler)
            return srv, srv.server_address[1]
        except OSError as exc:
            last_err = exc
    raise last_err or OSError("No se pudo abrir un puerto HTTP local")


def launch_standalone_window(url: str, server: http.server.ThreadingHTTPServer) -> None:
    global ACTIVE_SHUTDOWN_HOOK

    # 1. Intentar pywebview si está disponible (ventana nativa WebKit/WebView2)
    try:
        import webview  # type: ignore

        threading.Thread(target=server.serve_forever, daemon=True).start()
        win = webview.create_window(f"NetScan Local v{__version__} — Ormay Jimenez", url, width=1320, height=860, min_size=(920, 620))
        ACTIVE_SHUTDOWN_HOOK = lambda: win.destroy()
        webview.start()
        ACTIVE_SHUTDOWN_HOOK = None
        server.shutdown()
        server.server_close()
        return
    except Exception:
        pass

    # 2. Modo aplicación independiente (--app) con perfil persistente en directorio de datos
    browser_bin = find_app_browser()
    if browser_bin:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        profile_dir = get_app_data_dir() / "browser_profile"
        profile_dir.mkdir(parents=True, exist_ok=True)
        cmd = [
            browser_bin,
            f"--app={url}",
            f"--user-data-dir={profile_dir}",
            "--window-size=1320,860",
            "--new-window",
            "--no-first-run",
            "--no-default-browser-check",
            "--class=NetScanLocal",
        ]
        proc: subprocess.Popen[Any] | None = None
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            ACTIVE_SHUTDOWN_HOOK = lambda: proc.terminate() if proc and proc.poll() is None else None
            proc.wait()
        finally:
            ACTIVE_SHUTDOWN_HOOK = None
            try:
                server.shutdown()
                server.server_close()
            except Exception:
                pass
        return

    # 3. Fallback si no hay motor Chromium/Edge/WebView disponible
    threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nCerrando NetScan Local...")
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description=f"NetScan Local v{__version__} — Escáner de red LAN y Wireless")
    parser.add_argument("--version", action="version", version=f"NetScan Local {__version__}")
    parser.add_argument("--cli", action="store_true", help="Ejecutar en modo terminal (sin interfaz web)")
    parser.add_argument("--iface", help="Nombre de interfaz a escanear en modo CLI (ej. wlan0, eth0)")
    parser.add_argument("--cidr", help="Subred CIDR manual a escanear en modo CLI (ej. 192.168.1.0/24)")
    parser.add_argument("--no-ports", action="store_true", help="Omitir escaneo de puertos en modo CLI")
    parser.add_argument("--offline", action="store_true", help="Modo 100%% local sin consultar ISP en modo CLI")
    parser.add_argument("--json", action="store_true", help="Salida JSON en modo CLI")
    parser.add_argument("--wol", metavar="MAC", help="Enviar paquete mágico Wake-on-LAN a una dirección MAC")
    parser.add_argument("--port", type=int, default=8765, help="Puerto HTTP preferido para la interfaz web (default: 8765)")
    parser.add_argument("--browser", action="store_true", help="Abrir en pestaña normal del navegador")
    parser.add_argument("--no-browser", action="store_true", help="No abrir ventana automáticamente")
    args = parser.parse_args()

    if args.cli or args.wol:
        run_cli(args)
        return

    server, actual_port = bind_local_server(args.port, allow_fallback=True)
    url = f"http://127.0.0.1:{actual_port}"
    print(f"NetScan Local v{__version__} iniciado en {url}")
    print("Presiona Ctrl+C para detener.")
    if args.no_browser:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nCerrando NetScan Local...")
            server.server_close()
    elif args.browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nCerrando NetScan Local...")
            server.server_close()
    else:
        launch_standalone_window(url, server)


if __name__ == "__main__":
    main()
