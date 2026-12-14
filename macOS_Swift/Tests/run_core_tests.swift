import Foundation
import NetScanCore

func expect(_ condition: @autoclosure () -> Bool, _ message: String, file: StaticString = #file, line: UInt = #line) {
    if !condition() {
        fputs("FAIL [\(file):\(line)]: \(message)\n", stderr)
        exit(1)
    }
}

@main
struct CoreTestRunner {
    static func main() {
        // 1. MAC normalization & OUI vendor lookup
        expect(NetworkUtils.normalizeMAC("b8-27-eb-1-2-3") == "B8:27:EB:01:02:03", "normalizeMAC")
        expect(NetworkUtils.normalizeMAC("00:00:00:00:00:00") == "", "zero MAC rejected")
        expect(NetworkUtils.normalizeMAC("ff:ff:ff:ff:ff:ff") == "", "broadcast MAC rejected")
        expect(NetworkUtils.lookupVendor(mac: "B8:27:EB:11:22:33") == "Raspberry Pi", "Raspberry Pi OUI")
        expect(NetworkUtils.lookupVendor(mac: "02:11:22:33:44:55") == "MAC Privada / Aleatoria", "private MAC")
        print("  [ok] testNormalizeMACAndVendorLookup")

        // 2. Wake-on-LAN packet
        do {
            let pkt = try NetworkUtils.buildWolPacket(mac: "AA:BB:CC:DD:EE:FF")
            expect(pkt.count == 102, "WoL packet length 102")
            expect(Array(pkt.prefix(6)) == [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], "WoL header")
            expect(Array(pkt[6..<12]) == [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF], "WoL first MAC")
            expect(Array(pkt.suffix(6)) == [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF], "WoL last MAC")
            print("  [ok] testWolPacketStructure")
        } catch {
            expect(false, "WoL threw: \(error)")
        }

        // 3. CIDR validation & /22 truncation
        do {
            let normal = try IPv4Math.validateAndPrepareNetwork(cidr: "192.168.1.42/24", selfIP: "192.168.1.42")
            expect(normal.cidrString == "192.168.1.0/24", "normal CIDR")
            expect(normal.hosts.count == 254, "normal /24 host count")
            expect(normal.broadcastIP == "192.168.1.255", "broadcast IP")
            expect(normal.truncatedFrom == nil, "no truncation on /24")

            let huge = try IPv4Math.validateAndPrepareNetwork(cidr: "10.0.0.0/16", selfIP: "10.0.5.12")
            expect(huge.cidrString == "10.0.5.0/24", "truncated /16 -> /24")
            expect(huge.hosts.count == 254, "truncated host count")
            expect(huge.truncatedFrom == "10.0.0.0/16", "truncatedFrom recorded")
            print("  [ok] testCIDRValidationAndTruncation")
        } catch {
            expect(false, "CIDR threw: \(error)")
        }

        // 4. Custom ports parser
        let ports = NetworkUtils.parseCustomPortsSpec("22, 80, 8000-8003, 443")
        expect(ports == [22, 80, 443, 8000, 8001, 8002, 8003], "custom ports parser")
        print("  [ok] testCustomPortsParser")

        // 5. ARP, netstat & ping parsers
        let arpSample = """
        ? (192.168.1.1) at aa:bb:cc:1:2:3 on en0 ifscope [ethernet]
        ? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
        """
        let parsedARP = NetworkUtils.parseARPOutput(arpSample)
        expect(parsedARP["192.168.1.1"] == "AA:BB:CC:01:02:03", "ARP parse valid")
        expect(parsedARP["192.168.1.255"] == nil, "ARP ignores broadcast")

        let netstatSample = """
        Destination        Gateway            Flags               Netif Expire
        default            192.168.1.1        UGScg                 en0
        default            10.0.0.1           UGScIg                en1
        """
        let gws = NetworkUtils.parseMacOSNetstatGateways(netstatSample)
        expect(gws.defaultIface == "en0" && gws.defaultGW == "192.168.1.1" && gws.ifaceGWs["en1"] == "10.0.0.1", "netstat gateways")

        let pingRes = NetworkUtils.parsePingOutput("64 bytes from 192.168.1.1: icmp_seq=0 ttl=64 time=2.456 ms", fallbackMs: 10.0)
        expect(pingRes.latencyMs == 2.5 && pingRes.ttl == 64, "ping parser")
        print("  [ok] testARPNetstatPingParsers")

        // 6. mDNS & NetBIOS packets
        let mdns = NetworkUtils.buildMDNSPTRQuery(ip: "192.168.1.10")
        expect(mdns != nil && mdns!.count > 20, "mDNS PTR query")
        expect(NetworkUtils.buildNetBIOSStatQuery().count == 50, "NetBIOS query length 50")
        print("  [ok] testMDNSAndNetBIOSQueries")

        // 7. OS & device inference
        var synology = HostResult(ip: "192.168.1.50", mac: "00:11:32:AA:BB:CC", vendor: "Synology NAS", openPorts: [22, 445, 5001])
        synology.deviceType = NetworkUtils.inferDeviceType(synology)
        synology.osName = NetworkUtils.inferOS(synology)
        expect(synology.deviceType == "Servidor / NAS" && synology.osName == "Synology DSM (Linux)", "Synology inference")

        var iphone = HostResult(ip: "192.168.1.60", hostname: "iPhone-de-Ormay.local", openPorts: [62078])
        iphone.deviceType = NetworkUtils.inferDeviceType(iphone)
        iphone.osName = NetworkUtils.inferOS(iphone)
        expect(iphone.deviceType == "Móvil / Tablet" && iphone.osName == "iOS / iPadOS", "iPhone inference")
        print("  [ok] testOSAndDeviceInference")

        // 8. Alias persistence & NEW device detection
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("netscan_swift_test_\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmp) }
        let storage = LocalStorage(dataDirectory: tmp)

        var firstScan = [HostResult(ip: "192.168.1.10", hostname: "mac.local", mac: "B8:27:EB:AA:BB:CC", vendor: "Raspberry Pi")]
        storage.syncScannedDevices(&firstScan)
        expect(!firstScan[0].isNew, "first scan not marked NEW")

        storage.updateDeviceAlias(mac: "B8:27:EB:AA:BB:CC", alias: "Pi-Hole")

        var secondScan = [
            HostResult(ip: "192.168.1.10", hostname: "mac.local", mac: "B8:27:EB:AA:BB:CC", vendor: "Raspberry Pi"),
            HostResult(ip: "192.168.1.99", hostname: "unknown", mac: "AA:BB:CC:DD:EE:01", vendor: "Desconocido"),
        ]
        storage.syncScannedDevices(&secondScan)
        expect(secondScan[0].alias == "Pi-Hole" && !secondScan[0].isNew && secondScan[1].isNew, "alias + NEW detection")
        print("  [ok] testAliasPersistenceAndNewDeviceDetection")

        // 9. Regression test: concurrent ping timeouts must never crash
        let scanner = NetworkScanner()
        let stressGroup = DispatchGroup()
        for i in 1...16 {
            stressGroup.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                let res = scanner.pingHost(ip: "192.0.2.\(i)")
                expect(res.latencyMs == nil, "unreachable RFC5737 IP 192.0.2.\(i) returns nil without crashing")
                stressGroup.leave()
            }
        }
        stressGroup.wait()
        _ = scanner.detectInterfaces(includeVirtual: true)
        print("  [ok] testConcurrentPingTimeoutsAndInterfacesNoCrash")

        print("ALL 9 SWIFT CORE TEST SUITES PASSED!")
    }
}
