import Foundation
import Darwin

public struct IPv4Subnet: Equatable, Sendable {
    public let networkAddress: UInt32
    public let prefix: Int
    public let cidrString: String
    public let broadcastIP: String
    public let hosts: [String]
    public let truncatedFrom: String?

    public init(
        networkAddress: UInt32,
        prefix: Int,
        cidrString: String,
        broadcastIP: String,
        hosts: [String],
        truncatedFrom: String? = nil
    ) {
        self.networkAddress = networkAddress
        self.prefix = prefix
        self.cidrString = cidrString
        self.broadcastIP = broadcastIP
        self.hosts = hosts
        self.truncatedFrom = truncatedFrom
    }
}

public enum IPv4Math {
    public static func ipToUInt32(_ ip: String) -> UInt32? {
        let parts = ip.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var result: UInt32 = 0
        for part in parts {
            guard let byte = UInt32(part), byte <= 255 else { return nil }
            result = (result << 8) | byte
        }
        return result
    }

    public static func uint32ToIP(_ value: UInt32) -> String {
        let a = (value >> 24) & 0xFF
        let b = (value >> 16) & 0xFF
        let c = (value >> 8) & 0xFF
        let d = value & 0xFF
        return "\(a).\(b).\(c).\(d)"
    }

    public static func maskForPrefix(_ prefix: Int) -> UInt32 {
        guard prefix > 0 else { return 0 }
        guard prefix < 32 else { return 0xFFFF_FFFF }
        return ~UInt32(0) << UInt32(32 - prefix)
    }

    public static func prefixFromHexMask(_ hex: String) -> Int? {
        let cleaned = hex.lowercased().hasPrefix("0x") ? String(hex.dropFirst(2)) : hex
        guard let mask = UInt32(cleaned, radix: 16) else { return nil }
        return mask.nonzeroBitCount
    }

    public static func validateAndPrepareNetwork(cidr: String, selfIP: String = "") throws -> IPv4Subnet {
        let trimmed = cidr.trimmingCharacters(in: .whitespacesAndNewlines)
        let components = trimmed.split(separator: "/", omittingEmptySubsequences: false)
        guard components.count == 2,
              let baseIP = ipToUInt32(String(components[0])),
              let rawPrefix = Int(components[1]),
              rawPrefix >= 0 && rawPrefix <= 32 else {
            throw NSError(domain: "NetScanCore", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "CIDR inválido: \(cidr)"
            ])
        }

        let originalMask = maskForPrefix(rawPrefix)
        let originalNet = baseIP & originalMask
        let originalCIDR = "\(uint32ToIP(originalNet))/\(rawPrefix)"

        var effectivePrefix = rawPrefix
        var effectiveNet = originalNet
        var truncatedFrom: String? = nil

        if rawPrefix < 22 {
            // Large subnet auto-narrowed to /24 around selfIP (or /24 at network base)
            effectivePrefix = 24
            let anchor = ipToUInt32(selfIP) ?? originalNet
            let mask24 = maskForPrefix(24)
            effectiveNet = anchor & mask24
            truncatedFrom = originalCIDR
        }

        let mask = maskForPrefix(effectivePrefix)
        let broadcast = effectiveNet | ~mask
        let effectiveCIDR = "\(uint32ToIP(effectiveNet))/\(effectivePrefix)"

        var hosts: [String] = []
        if effectivePrefix == 32 {
            hosts = [uint32ToIP(effectiveNet)]
        } else if effectivePrefix == 31 {
            hosts = [uint32ToIP(effectiveNet), uint32ToIP(broadcast)]
        } else {
            let start = effectiveNet &+ 1
            let end = broadcast &- 1
            if start <= end {
                let count = Int(end - start) + 1
                let capped = min(count, NetScanConstants.maxScanHosts)
                hosts.reserveCapacity(capped)
                for offset in 0..<capped {
                    hosts.append(uint32ToIP(start &+ UInt32(offset)))
                }
            }
        }

        return IPv4Subnet(
            networkAddress: effectiveNet,
            prefix: effectivePrefix,
            cidrString: effectiveCIDR,
            broadcastIP: uint32ToIP(broadcast),
            hosts: hosts,
            truncatedFrom: truncatedFrom
        )
    }
}

public enum NetworkUtils {
    public static func normalizeMAC(_ mac: String) -> String {
        let trimmed = mac.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        let replaced = trimmed.replacingOccurrences(of: "-", with: ":")
        let parts = replaced.split(separator: ":")
        if parts.count == 6 {
            var formatted: [String] = []
            for p in parts {
                guard p.count >= 1 && p.count <= 2,
                      let byte = UInt8(p, radix: 16) else {
                    return ""
                }
                formatted.append(String(format: "%02X", byte))
            }
            let joined = formatted.joined(separator: ":")
            if joined == "00:00:00:00:00:00" || joined == "FF:FF:FF:FF:FF:FF" {
                return ""
            }
            return joined
        }
        let hexOnly = trimmed.uppercased().filter { "0123456789ABCDEF".contains($0) }
        guard hexOnly.count == 12 else { return "" }
        var pairs: [String] = []
        var idx = hexOnly.startIndex
        for _ in 0..<6 {
            let next = hexOnly.index(idx, offsetBy: 2)
            pairs.append(String(hexOnly[idx..<next]))
            idx = next
        }
        let joined = pairs.joined(separator: ":")
        if joined == "00:00:00:00:00:00" || joined == "FF:FF:FF:FF:FF:FF" {
            return ""
        }
        return joined
    }

    public static func lookupVendor(mac: String) -> String {
        let norm = normalizeMAC(mac)
        guard norm.count >= 8 else { return "Desconocido" }
        let prefix = String(norm.prefix(8))
        if let known = NetScanConstants.ouiVendors[prefix] {
            return known
        }
        // Check locally administered bit (second hex char bit 1)
        let firstByteHex = String(norm.prefix(2))
        if let firstByte = UInt8(firstByteHex, radix: 16), (firstByte & 0x02) != 0 {
            return "MAC Privada / Aleatoria"
        }
        return "Desconocido"
    }

    public static func buildWolPacket(mac: String) throws -> Data {
        let norm = normalizeMAC(mac)
        guard !norm.isEmpty else {
            throw NSError(domain: "NetScanCore", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "Dirección MAC inválida para Wake-on-LAN"
            ])
        }
        let bytes = norm.split(separator: ":").compactMap { UInt8($0, radix: 16) }
        guard bytes.count == 6 else {
            throw NSError(domain: "NetScanCore", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "Dirección MAC inválida"
            ])
        }
        var packet = Data(repeating: 0xFF, count: 6)
        for _ in 0..<16 {
            packet.append(contentsOf: bytes)
        }
        return packet
    }

    @discardableResult
    public static func sendWol(mac: String, broadcastIP: String = "255.255.255.255", port: UInt16 = 9) throws -> String {
        let norm = normalizeMAC(mac)
        let packet = try buildWolPacket(mac: norm)

        let sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard sock >= 0 else {
            throw NSError(domain: "NetScanCore", code: 3, userInfo: [
                NSLocalizedDescriptionKey: "No se pudo abrir socket UDP para Wake-on-LAN"
            ])
        }
        defer { close(sock) }

        var enable: Int32 = 1
        setsockopt(sock, SOL_SOCKET, SO_BROADCAST, &enable, socklen_t(MemoryLayout<Int32>.size))

        var targets = [broadcastIP]
        if broadcastIP != "255.255.255.255" {
            targets.append("255.255.255.255")
        }

        var sentAny = false
        for target in targets {
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = port.bigEndian
            if inet_pton(AF_INET, target, &addr.sin_addr) == 1 {
                let sent = packet.withUnsafeBytes { buf -> ssize_t in
                    withUnsafePointer(to: &addr) { ptr in
                        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                            sendto(sock, buf.baseAddress, buf.count, 0, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
                        }
                    }
                }
                if sent == packet.count {
                    sentAny = true
                }
            }
        }

        guard sentAny else {
            throw NSError(domain: "NetScanCore", code: 4, userInfo: [
                NSLocalizedDescriptionKey: "No se pudo enviar el paquete Wake-on-LAN"
            ])
        }
        return norm
    }

    public static func parseCustomPortsSpec(_ spec: String) -> [Int] {
        let trimmed = spec.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return [] }
        var ports = Set<Int>()
        for token in trimmed.split(whereSeparator: { $0 == "," || $0 == " " || $0 == ";" }) {
            let s = String(token).trimmingCharacters(in: .whitespaces)
            if s.contains("-") {
                let bounds = s.split(separator: "-", maxSplits: 1)
                if bounds.count == 2,
                   let lo = Int(bounds[0]),
                   let hi = Int(bounds[1]),
                   lo >= 1 && hi <= 65535 && lo <= hi {
                    let cappedHi = min(hi, lo + 255)
                    for p in lo...cappedHi {
                        ports.insert(p)
                        if ports.count >= 256 { break }
                    }
                }
            } else if let p = Int(s), p >= 1 && p <= 65535 {
                ports.insert(p)
            }
            if ports.count >= 256 { break }
        }
        return ports.sorted()
    }

    public static func parseMacOSNetstatGateways(_ output: String) -> (defaultIface: String, defaultGW: String, ifaceGWs: [String: String]) {
        var defaultIface = ""
        var defaultGW = ""
        var ifaceGWs: [String: String] = [:]

        for line in output.split(whereSeparator: \.isNewline) {
            let parts = line.split(whereSeparator: \.isWhitespace).map(String.init)
            guard parts.count >= 4, parts[0] == "default" else { continue }
            let gw = parts[1]
            let iface = parts[3]
            guard IPv4Math.ipToUInt32(gw) != nil else { continue }
            if defaultIface.isEmpty {
                defaultIface = iface
                defaultGW = gw
            }
            if ifaceGWs[iface] == nil {
                ifaceGWs[iface] = gw
            }
        }
        return (defaultIface, defaultGW, ifaceGWs)
    }

    public static func parseARPOutput(_ output: String) -> [String: String] {
        var result: [String: String] = [:]
        guard let regex = try? NSRegularExpression(
            pattern: #"(\d+\.\d+\.\d+\.\d+)\)?\s+at\s+([0-9a-fA-F:]{11,17})"#,
            options: []
        ) else { return result }

        for line in output.split(whereSeparator: \.isNewline) {
            let s = String(line)
            let range = NSRange(s.startIndex..<s.endIndex, in: s)
            if let match = regex.firstMatch(in: s, options: [], range: range),
               let ipRange = Range(match.range(at: 1), in: s),
               let macRange = Range(match.range(at: 2), in: s) {
                let ip = String(s[ipRange])
                let norm = normalizeMAC(String(s[macRange]))
                if !norm.isEmpty {
                    result[ip] = norm
                }
            }
        }
        return result
    }

    public static func parsePingOutput(_ stdout: String, fallbackMs: Double) -> (latencyMs: Double, ttl: Int?) {
        var latency = fallbackMs
        var ttl: Int? = nil

        if let timeRegex = try? NSRegularExpression(pattern: #"(?:time|tiempo|temps|zeit)\s*[=<]\s*([0-9]+(?:[.,][0-9]+)?)"#, options: [.caseInsensitive]) {
            let range = NSRange(stdout.startIndex..<stdout.endIndex, in: stdout)
            if let m = timeRegex.firstMatch(in: stdout, options: [], range: range),
               let r = Range(m.range(at: 1), in: stdout) {
                let valStr = String(stdout[r]).replacingOccurrences(of: ",", with: ".")
                if let parsed = Double(valStr) {
                    latency = parsed
                }
            }
        }

        if let ttlRegex = try? NSRegularExpression(pattern: #"ttl\s*=\s*(\d+)"#, options: [.caseInsensitive]) {
            let range = NSRange(stdout.startIndex..<stdout.endIndex, in: stdout)
            if let m = ttlRegex.firstMatch(in: stdout, options: [], range: range),
               let r = Range(m.range(at: 1), in: stdout),
               let parsed = Int(stdout[r]) {
                ttl = parsed
            }
        }

        return ((latency * 10.0).rounded() / 10.0, ttl)
    }

    // MARK: - mDNS / DNS Reverse PTR

    public static func buildMDNSPTRQuery(ip: String) -> Data? {
        let parts = ip.split(separator: ".")
        guard parts.count == 4 else { return nil }
        let labels = parts.reversed().map(String.init) + ["in-addr", "arpa"]
        var packet = Data([0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        for label in labels {
            let bytes = Array(label.utf8)
            packet.append(UInt8(bytes.count))
            packet.append(contentsOf: bytes)
        }
        packet.append(0x00)
        // QTYPE = PTR (12), QCLASS = IN (1)
        packet.append(contentsOf: [0x00, 0x0C, 0x00, 0x01])
        return packet
    }

    public static func decodeDNSName(data: Data, offset: Int) -> (String, Int) {
        let bytes = [UInt8](data)
        var labels: [String] = []
        var cur = offset
        var jumped = false
        var endPos = offset
        var guardSteps = 0

        while cur < bytes.count && guardSteps < 64 {
            guardSteps += 1
            let length = Int(bytes[cur])
            if length == 0 {
                if !jumped { endPos = cur + 1 }
                break
            }
            if (length & 0xC0) == 0xC0 {
                if cur + 1 >= bytes.count { break }
                let ptr = ((length & 0x3F) << 8) | Int(bytes[cur + 1])
                if !jumped { endPos = cur + 2 }
                cur = ptr
                jumped = true
                continue
            }
            cur += 1
            if cur + length > bytes.count { break }
            let slice = Data(bytes[cur..<(cur + length)])
            if let str = String(data: slice, encoding: .utf8) {
                labels.append(str)
            }
            cur += length
            if !jumped { endPos = cur }
        }
        return (labels.joined(separator: "."), endPos)
    }

    public static func parseMDNSPTRResponse(_ data: Data) -> String {
        let bytes = [UInt8](data)
        guard bytes.count >= 12 else { return "" }
        let qdCount = (Int(bytes[4]) << 8) | Int(bytes[5])
        let anCount = (Int(bytes[6]) << 8) | Int(bytes[7])
        guard anCount > 0 else { return "" }

        var pos = 12
        for _ in 0..<qdCount {
            let (_, next) = decodeDNSName(data: data, offset: pos)
            pos = next + 4
            if pos > bytes.count { return "" }
        }

        for _ in 0..<anCount {
            let (_, next) = decodeDNSName(data: data, offset: pos)
            pos = next
            guard pos + 10 <= bytes.count else { return "" }
            let rtype = (Int(bytes[pos]) << 8) | Int(bytes[pos + 1])
            let rdlen = (Int(bytes[pos + 8]) << 8) | Int(bytes[pos + 9])
            pos += 10
            guard pos + rdlen <= bytes.count else { return "" }
            if rtype == 12 {
                let (name, _) = decodeDNSName(data: data, offset: pos)
                let cleaned = name.trimmingCharacters(in: CharacterSet(charactersIn: ". "))
                if !cleaned.isEmpty {
                    return cleaned
                }
            }
            pos += rdlen
        }
        return ""
    }

    // MARK: - NetBIOS NBSTAT

    public static func buildNetBIOSStatQuery() -> Data {
        var data = Data([
            0xA2, 0x48, // Transaction ID
            0x00, 0x00, // Flags
            0x00, 0x01, // Questions = 1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x20,       // Name length = 32
            0x43, 0x4B, // '*' encoded
        ])
        for _ in 0..<15 {
            data.append(contentsOf: [0x41, 0x41]) // 0x00 encoded
        }
        data.append(contentsOf: [
            0x00,       // Terminator
            0x00, 0x21, // NBSTAT
            0x00, 0x01, // IN
        ])
        return data
    }

    public static func parseNetBIOSStatResponse(_ data: Data) -> String {
        let bytes = [UInt8](data)
        guard bytes.count >= 57 else { return "" }
        let numNames = Int(bytes[56])
        var pos = 57
        var fallback = ""

        for _ in 0..<numNames {
            guard pos + 18 <= bytes.count else { break }
            let nameBytes = Data(bytes[pos..<(pos + 15)])
            let suffix = bytes[pos + 15]
            let flags = (UInt16(bytes[pos + 16]) << 8) | UInt16(bytes[pos + 17])
            pos += 18

            let isGroup = (flags & 0x8000) != 0
            let rawName = (String(data: nameBytes, encoding: .ascii) ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            guard !rawName.isEmpty, !rawName.hasPrefix("\u{01}\u{02}") else { continue }

            if !isGroup && (suffix == 0x00 || suffix == 0x20) {
                return rawName
            }
            if fallback.isEmpty && !isGroup {
                fallback = rawName
            }
        }
        return fallback
    }

    // MARK: - Device & OS Classification

    public static func inferDeviceType(_ host: HostResult) -> String {
        if host.isGateway { return "Router / Gateway" }
        if host.isSelf { return "Este equipo" }

        let ports = Set(host.openPorts)
        let vendor = host.vendor.lowercased()
        let hname = host.hostname.lowercased()
        let note = host.discoveryNote.lowercased()

        if ports.contains(631) || ports.contains(9100) || ["canon", "epson", "brother", "xerox"].contains(where: vendor.contains) {
            return "Impresora"
        }
        if ["vmware", "virtualbox", "qemu", "hyper-v", "xen", "parallels", "docker", "proxmox"].contains(where: vendor.contains) {
            return "Máquina Virtual"
        }
        if ["synology", "qnap"].contains(where: vendor.contains) || (ports.contains(445) && ports.contains(22)) || ports.contains(8006) {
            return "Servidor / NAS"
        }
        if ["espressif", "philips hue", "sonos", "tuya", "shelly", "amazon", "roku", "ring", "nest"].contains(where: vendor.contains)
            || ports.contains(1883) || ports.contains(8123) || ports.contains(8008) {
            return "IoT / Smart Home"
        }
        if ["nintendo", "playstation", "xbox"].contains(where: vendor.contains)
            || ["dlna", "smarttv", "webos", "roku", "bravia"].contains(where: note.contains) {
            return "TV / Consola"
        }
        if ports.contains(62078) || ["iphone", "ipad"].contains(where: hname.contains) {
            return "Móvil / Tablet"
        }
        if ports.contains(3389) || ports.contains(5357) {
            return "PC Windows"
        }
        if vendor.contains("apple") || ports.contains(548) || ["macbook", "imac", "mac-mini", "macmini", "macstudio"].contains(where: hname.contains) {
            return "Dispositivo Apple"
        }
        if ["google", "samsung", "xiaomi", "huawei", "motorola", "oneplus", "htc"].contains(where: vendor.contains) {
            return "Móvil / Tablet"
        }
        if ["ubiquiti", "mikrotik", "tp-link", "netgear", "d-link", "linksys", "cisco", "aruba", "tenda", "zte"].contains(where: vendor.contains) {
            return "Router / Red"
        }
        if ports.contains(22) || ports.contains(80) || ports.contains(443) {
            return "Servidor / Red"
        }
        return "Dispositivo"
    }

    public static func inferOS(_ host: HostResult) -> String {
        if host.isSelf {
            let v = ProcessInfo.processInfo.operatingSystemVersion
            return "macOS \(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
        }

        let ports = Set(host.openPorts)
        let vendor = host.vendor.lowercased()
        let hname = host.hostname.lowercased()
        let note = host.discoveryNote.lowercased()
        let ttl = host.ttl

        if host.isGateway || (ttl != nil && ttl! >= 240) { return "Firmware Router / Embebido" }
        if vendor.contains("synology") || ports.contains(5001) { return "Synology DSM (Linux)" }
        if vendor.contains("qnap") { return "QNAP QTS (Linux)" }
        if vendor.contains("proxmox") || ports.contains(8006) { return "Proxmox VE (Linux)" }
        if vendor.contains("mikrotik") || ports.contains(8291) { return "MikroTik RouterOS" }
        if vendor.contains("raspberry pi") { return "Raspberry Pi OS (Linux)" }
        if ["espressif", "philips hue", "sonos", "tuya", "shelly", "roku", "ring"].contains(where: vendor.contains) || ports.contains(1883) {
            return "Firmware IoT / Embebido"
        }
        if note.contains("webos") { return "LG webOS" }
        if ports.contains(62078) || ["iphone", "ipad"].contains(where: hname.contains) { return "iOS / iPadOS" }
        if ports.contains(3389) || ports.contains(5357) || (ttl != nil && ttl! >= 100 && ttl! <= 135) { return "Windows" }
        if ports.contains(548) || ["macbook", "imac", "mac-mini", "macmini", "macstudio"].contains(where: hname.contains) { return "macOS" }
        if vendor.contains("apple") {
            if ports.contains(22) || ports.contains(5000) || ports.contains(5900) {
                return "macOS"
            }
            return "iOS / macOS (Apple)"
        }
        if ["google", "samsung", "xiaomi", "huawei", "motorola", "oneplus", "htc"].contains(where: vendor.contains) || ports.contains(8008) {
            return "Android"
        }
        if ports.contains(631) || ports.contains(9100) || ["canon", "epson", "brother", "xerox"].contains(where: vendor.contains) {
            return "Firmware Impresora"
        }
        if ports.contains(22) || ports.contains(8123) || (ttl != nil && ttl! >= 40 && ttl! <= 70) { return "Linux / Unix" }
        if ports.contains(139) || ports.contains(445) { return "Windows / Samba" }
        return "Desconocido"
    }
}
