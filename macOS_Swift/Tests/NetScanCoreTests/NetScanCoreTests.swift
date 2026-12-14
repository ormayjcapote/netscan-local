import XCTest
@testable import NetScanCore

final class NetScanCoreTests: XCTestCase {
    func testNormalizeMACAndVendorLookup() {
        XCTAssertEqual(NetworkUtils.normalizeMAC("b8-27-eb-1-2-3"), "B8:27:EB:01:02:03")
        XCTAssertEqual(NetworkUtils.normalizeMAC("00:00:00:00:00:00"), "")
        XCTAssertEqual(NetworkUtils.normalizeMAC("ff:ff:ff:ff:ff:ff"), "")
        XCTAssertEqual(NetworkUtils.lookupVendor(mac: "B8:27:EB:11:22:33"), "Raspberry Pi")
        XCTAssertEqual(NetworkUtils.lookupVendor(mac: "02:11:22:33:44:55"), "MAC Privada / Aleatoria")
    }

    func testWolPacketStructure() throws {
        let pkt = try NetworkUtils.buildWolPacket(mac: "AA:BB:CC:DD:EE:FF")
        XCTAssertEqual(pkt.count, 102)
        XCTAssertEqual(Array(pkt.prefix(6)), [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
        XCTAssertEqual(Array(pkt[6..<12]), [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
        XCTAssertEqual(Array(pkt.suffix(6)), [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
    }

    func testCIDRValidationAndTruncation() throws {
        let normal = try IPv4Math.validateAndPrepareNetwork(cidr: "192.168.1.42/24", selfIP: "192.168.1.42")
        XCTAssertEqual(normal.cidrString, "192.168.1.0/24")
        XCTAssertEqual(normal.hosts.count, 254)
        XCTAssertEqual(normal.broadcastIP, "192.168.1.255")
        XCTAssertNil(normal.truncatedFrom)

        let huge = try IPv4Math.validateAndPrepareNetwork(cidr: "10.0.0.0/16", selfIP: "10.0.5.12")
        XCTAssertEqual(huge.cidrString, "10.0.5.0/24")
        XCTAssertEqual(huge.hosts.count, 254)
        XCTAssertEqual(huge.truncatedFrom, "10.0.0.0/16")
    }

    func testCustomPortsParser() {
        let ports = NetworkUtils.parseCustomPortsSpec("22, 80, 8000-8003, 443")
        XCTAssertEqual(ports, [22, 80, 443, 8000, 8001, 8002, 8003])
    }

    func testARPAndNetstatAndPingParsers() {
        let arpSample = """
        ? (192.168.1.1) at aa:bb:cc:1:2:3 on en0 ifscope [ethernet]
        ? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
        """
        let parsedARP = NetworkUtils.parseARPOutput(arpSample)
        XCTAssertEqual(parsedARP["192.168.1.1"], "AA:BB:CC:01:02:03")
        XCTAssertNil(parsedARP["192.168.1.255"])

        let netstatSample = """
        Routing tables
        Internet:
        Destination        Gateway            Flags               Netif Expire
        default            192.168.1.1        UGScg                 en0
        default            10.0.0.1           UGScIg                en1
        """
        let gws = NetworkUtils.parseMacOSNetstatGateways(netstatSample)
        XCTAssertEqual(gws.defaultIface, "en0")
        XCTAssertEqual(gws.defaultGW, "192.168.1.1")
        XCTAssertEqual(gws.ifaceGWs["en1"], "10.0.0.1")

        let pingRes = NetworkUtils.parsePingOutput("64 bytes from 192.168.1.1: icmp_seq=0 ttl=64 time=2.456 ms", fallbackMs: 10.0)
        XCTAssertEqual(pingRes.latencyMs, 2.5)
        XCTAssertEqual(pingRes.ttl, 64)
    }

    func testMDNSAndNetBIOSQueries() {
        let mdns = NetworkUtils.buildMDNSPTRQuery(ip: "192.168.1.10")
        XCTAssertNotNil(mdns)
        XCTAssertGreaterThan(mdns!.count, 20)

        let nb = NetworkUtils.buildNetBIOSStatQuery()
        XCTAssertEqual(nb.count, 50)
    }

    func testOSAndDeviceInference() {
        var synology = HostResult(ip: "192.168.1.50", mac: "00:11:32:AA:BB:CC", vendor: "Synology NAS", openPorts: [22, 445, 5001])
        synology.deviceType = NetworkUtils.inferDeviceType(synology)
        synology.osName = NetworkUtils.inferOS(synology)
        XCTAssertEqual(synology.deviceType, "Servidor / NAS")
        XCTAssertEqual(synology.osName, "Synology DSM (Linux)")

        var iphone = HostResult(ip: "192.168.1.60", hostname: "iPhone-de-Ormay.local", openPorts: [62078])
        iphone.deviceType = NetworkUtils.inferDeviceType(iphone)
        iphone.osName = NetworkUtils.inferOS(iphone)
        XCTAssertEqual(iphone.deviceType, "Móvil / Tablet")
        XCTAssertEqual(iphone.osName, "iOS / iPadOS")
    }

    func testAliasPersistenceAndNewDeviceDetection() {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("netscan_test_\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmp) }
        let storage = LocalStorage(dataDirectory: tmp)

        var firstScan = [HostResult(ip: "192.168.1.10", hostname: "mac.local", mac: "B8:27:EB:AA:BB:CC", vendor: "Raspberry Pi")]
        storage.syncScannedDevices(&firstScan)
        XCTAssertFalse(firstScan[0].isNew)

        storage.updateDeviceAlias(mac: "B8:27:EB:AA:BB:CC", alias: "Pi-Hole")

        var secondScan = [
            HostResult(ip: "192.168.1.10", hostname: "mac.local", mac: "B8:27:EB:AA:BB:CC", vendor: "Raspberry Pi"),
            HostResult(ip: "192.168.1.99", hostname: "unknown", mac: "AA:BB:CC:DD:EE:01", vendor: "Desconocido"),
        ]
        storage.syncScannedDevices(&secondScan)
        XCTAssertEqual(secondScan[0].alias, "Pi-Hole")
        XCTAssertFalse(secondScan[0].isNew)
        XCTAssertTrue(secondScan[1].isNew)
    }
}
