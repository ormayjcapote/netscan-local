#!/usr/bin/env python3
"""Suite de pruebas unitarias para NetScan Local v2.0 (stdlib unittest)."""

from __future__ import annotations

import email.message
import io
import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import netscan_local as ns  # noqa: E402


class TestParsersAndCore(unittest.TestCase):
    def test_normalize_mac_and_vendor(self) -> None:
        self.assertEqual(ns.normalize_mac("a-b-c-d-e-f"), "0A:0B:0C:0D:0E:0F")
        self.assertEqual(ns.normalize_mac("00-11-32-aa-bb-cc"), "00:11:32:AA:BB:CC")
        self.assertEqual(ns.normalize_mac("00:00:00:00:00:00"), "")
        self.assertEqual(ns.normalize_mac("FF:FF:FF:FF:FF:FF"), "")
        self.assertEqual(ns.normalize_mac("invalid"), "")

        self.assertEqual(ns.lookup_vendor("00:11:32:AA:BB:CC"), "Synology NAS")
        self.assertEqual(ns.lookup_vendor("B8:27:EB:12:34:56"), "Raspberry Pi")
        # MAC localmente administrada (bit 1 = 1 -> 0x02)
        self.assertEqual(ns.lookup_vendor("02:11:22:33:44:55"), "MAC Privada / Aleatoria")

    def test_ping_multilingual_parser(self) -> None:
        win_es = "Respuesta desde 192.168.1.1: bytes=32 tiempo=3ms TTL=64"
        lat, ttl = ns.parse_ping_output(win_es, 50.0)
        self.assertEqual(lat, 3.0)
        self.assertEqual(ttl, 64)

        win_es_lt = "Respuesta desde 192.168.1.1: bytes=32 tiempo<1m TTL=128"
        lat2, ttl2 = ns.parse_ping_output(win_es_lt, 40.0)
        self.assertEqual(lat2, 1.0)
        self.assertEqual(ttl2, 128)

        unix_en = "64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=1.42 ms"
        lat3, ttl3 = ns.parse_ping_output(unix_en, 20.0)
        self.assertEqual(lat3, 1.42)
        self.assertEqual(ttl3, 64)

    def test_windows_ipconfig_es_and_en(self) -> None:
        sample_es = """
Adaptador de LAN inal\ufffdmbrica Wi-Fi:

   Direcci\ufffdn f\ufffdsica. . . . . . . . . . . . . : A4-83-E7-11-22-33
   Direcci\ufffdn IPv4. . . . . . . . . . . . . . : 192.168.10.25(Preferido)
   M\ufffdscara de subred . . . . . . . . . . . . : 255.255.255.0
   Puerta de enlace predeterminada . . . . . : 192.168.10.1

Adaptador de Ethernet vEthernet (WSL):

   Direcci\ufffdn IPv4. . . . . . . . . . . . . . : 172.20.16.1
   M\ufffdscara de subred . . . . . . . . . . . . : 255.255.240.0
"""
        ifaces = ns.parse_windows_ipconfig(sample_es, wifi_ssid="MiCasa_5G")
        self.assertEqual(len(ifaces), 2)
        wifi = ifaces[0]
        self.assertEqual(wifi.conn_type, "Wireless")
        self.assertEqual(wifi.ip, "192.168.10.25")
        self.assertEqual(wifi.cidr, "192.168.10.0/24")
        self.assertEqual(wifi.gateway, "192.168.10.1")
        self.assertEqual(wifi.mac, "A4:83:E7:11:22:33")
        self.assertEqual(wifi.ssid, "MiCasa_5G")
        self.assertFalse(wifi.is_virtual)
        self.assertTrue(ifaces[1].is_virtual)

    def test_linux_interface_parser_virtual_and_mac(self) -> None:
        addr_json = json.dumps([
            {
                "ifname": "wlan0",
                "operstate": "UP",
                "address": "dc:a6:32:01:02:03",
                "addr_info": [{"family": "inet", "local": "192.168.1.50", "prefixlen": 24}],
            },
            {
                "ifname": "docker0",
                "operstate": "UP",
                "address": "02:42:ac:11:00:01",
                "addr_info": [{"family": "inet", "local": "172.17.0.1", "prefixlen": 16}],
            },
        ])
        route_json = json.dumps([{"dev": "wlan0", "gateway": "192.168.1.1"}])
        ifaces = ns.parse_linux_interfaces(
            addr_json, route_json, route_json,
            wifi_check=lambda n: n.startswith("wl"),
            ssid_fn=lambda n: "LabWiFi",
        )
        self.assertEqual(len(ifaces), 2)
        self.assertFalse(ifaces[0].is_virtual)
        self.assertEqual(ifaces[0].mac, "DC:A6:32:01:02:03")
        self.assertEqual(ifaces[0].ssid, "LabWiFi")
        self.assertTrue(ifaces[1].is_virtual)

    def test_macos_netstat_gateways(self) -> None:
        out = """
Internet:
Destination        Gateway            Flags        Netif Expire
default            192.168.1.1        UGScg          en0
default            10.0.0.1           UGScIg         en5
127                127.0.0.1          UCS            lo0
"""
        gws = ns.parse_macos_netstat_gateways(out)
        self.assertEqual(gws, {"en0": "192.168.1.1", "en5": "10.0.0.1"})

    def test_arp_parser(self) -> None:
        mac_out = "? (192.168.1.1) at 0:1d:f:aa:b:cc on en0 ifscope [ethernet]"
        arp = ns.parse_arp_output(mac_out)
        self.assertEqual(arp["192.168.1.1"], "00:1D:0F:AA:0B:CC")

    def test_cidr_validation_and_truncation(self) -> None:
        net, trunc = ns.validate_and_prepare_network("192.168.1.0/24")
        self.assertEqual(str(net), "192.168.1.0/24")
        self.assertEqual(trunc, "")

        # Subred grande con self_ip dentro -> acota a /24
        net2, trunc2 = ns.validate_and_prepare_network("10.0.0.0/16", self_ip="10.0.5.12")
        self.assertEqual(str(net2), "10.0.5.0/24")
        self.assertEqual(trunc2, "10.0.0.0/16")

        # Subred enorme sin self_ip -> rechaza por seguridad
        with self.assertRaises(ValueError):
            ns.validate_and_prepare_network("10.0.0.0/8")

    def test_wol_packet(self) -> None:
        pkt = ns.build_wol_packet("aa-bb-cc-dd-ee-ff")
        self.assertEqual(len(pkt), 102)
        self.assertEqual(pkt[:6], b"\xff" * 6)
        self.assertEqual(pkt[6:12], bytes.fromhex("AABBCCDDEEFF"))

    def test_mdns_and_netbios_packets(self) -> None:
        query = ns.build_mdns_ptr_query("192.168.1.42")
        self.assertIn(b"42", query)
        self.assertIn(b"in-addr", query)

        # Construir respuesta PTR mDNS sintética apuntando a "imac.local."
        hdr = struct.pack("!HHHHHH", 0, 0x8400, 0, 1, 0, 0)
        name = b"\x0242\x011\x03168\x03192\x07in-addr\x04arpa\x00"
        target = b"\x04imac\x05local\x00"
        rr = struct.pack("!HHIH", 12, 1, 120, len(target)) + target
        self.assertEqual(ns.parse_mdns_ptr_response(hdr + name + rr), "imac.local")

        # Respuesta NetBIOS NBSTAT sintética
        nb_hdr = b"\xab\xcd\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00"
        nb_name = b"\x20CK" + (b"A" * 30) + b"\x00"
        nb_rr = struct.pack("!HHIH", 0x0021, 0x0001, 0, 19)
        nb_entry = b"DESKTOP-ORMAY  " + bytes([0x00]) + struct.pack("!H", 0x0400)
        nb_resp = nb_hdr + nb_name + nb_rr + bytes([1]) + nb_entry
        self.assertEqual(ns.parse_netbios_stat_response(nb_resp), "DESKTOP-ORMAY")

    def test_custom_ports_parser(self) -> None:
        self.assertEqual(ns.parse_custom_ports_spec("80, 443, 8000-8002"), [80, 443, 8000, 8001, 8002])
        with self.assertRaises(ValueError):
            ns.parse_custom_ports_spec("1-500")

    def test_os_and_device_inference(self) -> None:
        iphone = ns.HostResult(ip="192.168.1.20", vendor="Apple", open_ports=[62078])
        self.assertEqual(ns.infer_device_type(iphone), "Móvil / Tablet")
        self.assertEqual(ns.infer_os(iphone), "iOS / iPadOS")

        syn = ns.HostResult(ip="192.168.1.30", vendor="Synology NAS", open_ports=[5001, 445])
        self.assertEqual(ns.infer_device_type(syn), "Servidor / NAS")
        self.assertEqual(ns.infer_os(syn), "Synology DSM (Linux)")


class TestStorageAndHttpSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self._old_env = os.environ.get("NETSCAN_DATA_DIR")
        os.environ["NETSCAN_DATA_DIR"] = self.tmpdir.name

    def tearDown(self) -> None:
        if self._old_env is None:
            os.environ.pop("NETSCAN_DATA_DIR", None)
        else:
            os.environ["NETSCAN_DATA_DIR"] = self._old_env
        self.tmpdir.cleanup()

    def _req(self, method: str, path: str, body: dict | None = None, headers: dict | None = None) -> tuple[int, str]:
        """Invoca NetScanHandler directamente en memoria (sin abrir sockets TCP)."""
        raw_body = b""
        hdrs = {"Host": "127.0.0.1:8765"}
        hdrs.update(headers or {})
        if body is not None:
            raw_body = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
            hdrs["Content-Length"] = str(len(raw_body))

        msg = email.message.Message()
        for k, v in hdrs.items():
            msg[k] = v

        handler = ns.NetScanHandler.__new__(ns.NetScanHandler)
        handler.command = method
        handler.path = path
        handler.request_version = "HTTP/1.1"
        handler.requestline = f"{method} {path} HTTP/1.1"
        handler.headers = msg
        handler.rfile = io.BytesIO(raw_body)
        handler.wfile = io.BytesIO()
        handler.client_address = ("127.0.0.1", 50000)
        handler.server = None  # type: ignore[assignment]
        handler._headers_buffer = []

        if method == "GET":
            handler.do_GET()
        elif method == "POST":
            handler.do_POST()
        else:
            raise ValueError(method)

        raw_resp = handler.wfile.getvalue().decode("utf-8", errors="replace")
        head, _, resp_body = raw_resp.partition("\r\n\r\n")
        status_line = head.splitlines()[0]
        status_code = int(status_line.split(" ", 2)[1])
        return status_code, resp_body

    def test_root_embeds_token_and_version(self) -> None:
        status, html = self._req("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(ns.SESSION_TOKEN, html)
        self.assertIn(ns.__version__, html)
        self.assertIn(ns.PAYPAL_DONATE_URL, html)
        self.assertIn("btnDonate", html)

    def test_post_requires_csrf_token(self) -> None:
        status, _ = self._req("POST", "/api/settings", {"theme": "light"})
        self.assertEqual(status, 403)

        status2, body2 = self._req(
            "POST", "/api/settings",
            {"theme": "light", "offline_mode": True},
            headers={"X-NetScan-Token": ns.SESSION_TOKEN},
        )
        self.assertEqual(status2, 200)
        parsed = json.loads(body2)
        self.assertEqual(parsed["theme"], "light")
        self.assertTrue(parsed["offline_mode"])

        # En modo offline, /api/isp no sale a internet
        status3, body3 = self._req("GET", "/api/isp")
        self.assertEqual(status3, 200)
        self.assertTrue(json.loads(body3).get("offline_mode"))

    def test_host_header_dns_rebinding_blocked(self) -> None:
        status, _ = self._req("GET", "/api/settings", headers={"Host": "evil.example.com:8765"})
        self.assertEqual(status, 403)

    def test_scan_rejects_huge_cidr(self) -> None:
        status, body = self._req(
            "POST", "/api/scan",
            {"cidr": "10.0.0.0/8"},
            headers={"X-NetScan-Token": ns.SESSION_TOKEN},
        )
        self.assertEqual(status, 400)
        self.assertIn("error", json.loads(body))

    def test_alias_persistence_and_new_device_detection(self) -> None:
        # Escaneo 1: dispositivo A conocido inicialmente (no se marca nuevo en primer escaneo)
        h1 = [ns.HostResult(ip="192.168.1.10", mac="00:11:32:AA:BB:CC")]
        ns.sync_scanned_devices(h1)
        self.assertFalse(h1[0].is_new)

        # Guardar alias vía API
        status, _ = self._req(
            "POST", "/api/device/alias",
            {"mac": "00:11:32:AA:BB:CC", "alias": "NAS Oficina"},
            headers={"X-NetScan-Token": ns.SESSION_TOKEN},
        )
        self.assertEqual(status, 200)

        # Escaneo 2: dispositivo A mantiene alias, dispositivo B aparece como NUEVO
        h2 = [
            ns.HostResult(ip="192.168.1.10", mac="00:11:32:AA:BB:CC"),
            ns.HostResult(ip="192.168.1.99", mac="B8:27:EB:99:88:77"),
        ]
        ns.sync_scanned_devices(h2)
        self.assertEqual(h2[0].alias, "NAS Oficina")
        self.assertFalse(h2[0].is_new)
        self.assertTrue(h2[1].is_new)


if __name__ == "__main__":
    unittest.main(verbosity=2)
