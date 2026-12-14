import Foundation
import Darwin
import CoreWLAN

public final class NetworkScanner {
    public init() {}

    // MARK: - Subprocess Helper

    private static func runCommand(_ path: String, arguments: [String], timeout: TimeInterval = 2.5) -> (output: String, exitCode: Int32) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: path)
        proc.arguments = arguments

        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = FileHandle.nullDevice
        proc.standardInput = FileHandle.nullDevice

        let exitSema = DispatchSemaphore(value: 0)
        proc.terminationHandler = { _ in
            exitSema.signal()
        }

        let readHandle = pipe.fileHandleForReading
        let writeHandle = pipe.fileHandleForWriting

        do {
            try proc.run()
        } catch {
            try? readHandle.close()
            try? writeHandle.close()
            return ("", -1)
        }

        // Close parent's copy of write end so EOF arrives immediately when child exits
        try? writeHandle.close()

        let bufLock = NSLock()
        var outputData = Data()
        let readGroup = DispatchGroup()
        readGroup.enter()
        DispatchQueue.global(qos: .utility).async {
            let chunk = readHandle.readDataToEndOfFile()
            try? readHandle.close()
            bufLock.lock()
            outputData = chunk
            bufLock.unlock()
            readGroup.leave()
        }

        let waitRes = exitSema.wait(timeout: .now() + timeout)
        var timedOut = false
        if waitRes == .timedOut {
            timedOut = true
            proc.terminate()
            if exitSema.wait(timeout: .now() + 0.25) == .timedOut {
                kill(proc.processIdentifier, SIGKILL)
                _ = exitSema.wait(timeout: .now() + 0.25)
            }
        }

        if proc.isRunning {
            proc.waitUntilExit()
        }
        _ = readGroup.wait(timeout: .now() + 0.3)

        let code: Int32 = timedOut ? -1 : proc.terminationStatus
        bufLock.lock()
        let snapshot = outputData
        bufLock.unlock()
        let out = String(data: snapshot, encoding: .utf8) ?? String(data: snapshot, encoding: .isoLatin1) ?? ""
        return (out, code)
    }

    // MARK: - Native macOS Interface Detection

    public func detectInterfaces(includeVirtual: Bool = true) -> [NetworkInterface] {
        let netstatOut = Self.runCommand("/usr/sbin/netstat", arguments: ["-rn", "-f", "inet"], timeout: 2.0).output
        let (defaultIface, defaultGW, ifaceGWs) = NetworkUtils.parseMacOSNetstatGateways(netstatOut)

        // Hardware ports map (en0 -> Wi-Fi, etc.)
        var hwPorts: [String: String] = [:]
        let hwOut = Self.runCommand("/usr/sbin/networksetup", arguments: ["-listallhardwareports"], timeout: 2.0).output
        var currentPortName = ""
        for line in hwOut.split(whereSeparator: \.isNewline) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("Hardware Port:") {
                currentPortName = trimmed.replacingOccurrences(of: "Hardware Port:", with: "").trimmingCharacters(in: .whitespaces)
            } else if trimmed.hasPrefix("Device:") {
                let dev = trimmed.replacingOccurrences(of: "Device:", with: "").trimmingCharacters(in: .whitespaces)
                if !dev.isEmpty {
                    hwPorts[dev] = currentPortName
                }
            }
        }

        let ifconfigOut = Self.runCommand("/sbin/ifconfig", arguments: [], timeout: 2.0).output
        let ignoredPrefixes = ["lo", "awdl", "llw", "gif", "stf", "anpi"]
        let virtualPrefixes = ["utun", "bridge", "vmnet", "vboxnet", "feth"]

        let inetRegex = try? NSRegularExpression(pattern: #"inet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\s+0x([0-9a-fA-F]+)"#)
        let etherRegex = try? NSRegularExpression(pattern: #"ether\s+([0-9a-fA-F:]+)"#)

        var interfaces: [NetworkInterface] = []
        var currentIface = ""
        var currentMAC = ""

        for rawLine in ifconfigOut.split(whereSeparator: \.isNewline) {
            let line = String(rawLine)
            if !line.hasPrefix("\t") && !line.hasPrefix(" ") && line.contains(":") {
                currentIface = String(line.split(separator: ":", maxSplits: 1)[0]).trimmingCharacters(in: .whitespaces)
                currentMAC = ""
                continue
            }
            guard !currentIface.isEmpty else { continue }

            let range = NSRange(line.startIndex..<line.endIndex, in: line)
            if line.contains("ether "), let m = etherRegex?.firstMatch(in: line, range: range),
               let r = Range(m.range(at: 1), in: line) {
                currentMAC = NetworkUtils.normalizeMAC(String(line[r]))
            } else if line.contains("inet "),
                      !ignoredPrefixes.contains(where: { currentIface.hasPrefix($0) }),
                      let m = inetRegex?.firstMatch(in: line, range: range),
                      let ipR = Range(m.range(at: 1), in: line),
                      let maskR = Range(m.range(at: 2), in: line) {
                let ip = String(line[ipR])
                if ip.hasPrefix("127.") || ip.hasPrefix("169.254.") { continue }
                let hexMask = String(line[maskR])
                let prefix = IPv4Math.prefixFromHexMask(hexMask) ?? 24
                let ipVal = IPv4Math.ipToUInt32(ip) ?? 0
                let netVal = ipVal & IPv4Math.maskForPrefix(prefix)
                let cidr = "\(IPv4Math.uint32ToIP(netVal))/\(prefix)"

                let portLabel = (hwPorts[currentIface] ?? "").lowercased()
                let isWiFi = portLabel.contains("wi-fi") || portLabel.contains("airport")
                let isVirtual = virtualPrefixes.contains(where: { currentIface.hasPrefix($0) })

                var ssid = ""
                if isWiFi {
                    if let cwIface = CWWiFiClient.shared().interface(withName: currentIface),
                       let name = cwIface.ssid(), !name.isEmpty {
                        ssid = name
                    } else {
                        let airportOut = Self.runCommand("/usr/sbin/networksetup", arguments: ["-getairportnetwork", currentIface], timeout: 1.5).output
                        if let colon = airportOut.range(of: "Current Wi-Fi Network:") {
                            ssid = String(airportOut[colon.upperBound...]).trimmingCharacters(in: .whitespacesAndNewlines)
                        }
                    }
                }

                let gw = ifaceGWs[currentIface] ?? (currentIface == defaultIface ? defaultGW : "")
                interfaces.append(NetworkInterface(
                    name: currentIface,
                    connType: isWiFi ? "Wireless" : "LAN",
                    ip: ip,
                    prefix: prefix,
                    cidr: cidr,
                    gateway: gw,
                    ssid: ssid,
                    mac: currentMAC,
                    isDefault: currentIface == defaultIface,
                    isVirtual: isVirtual
                ))
            }
        }

        if !interfaces.isEmpty && !interfaces.contains(where: \.isDefault) {
            if let idx = interfaces.firstIndex(where: { !$0.isVirtual }) {
                interfaces[idx].isDefault = true
            } else {
                interfaces[0].isDefault = true
            }
        }

        if !includeVirtual {
            let physical = interfaces.filter { !$0.isVirtual }
            if !physical.isEmpty {
                interfaces = physical
            }
        }

        interfaces.sort { a, b in
            if a.isDefault != b.isDefault { return a.isDefault }
            if a.isVirtual != b.isVirtual { return !a.isVirtual }
            if (a.connType == "Wireless") != (b.connType == "Wireless") { return a.connType == "Wireless" }
            return a.name < b.name
        }
        return interfaces
    }

    // MARK: - ARP, Ping, TCP, mDNS, NetBIOS, SSDP, Reverse DNS

    public func readARPTable() -> [String: String] {
        let out = Self.runCommand("/usr/sbin/arp", arguments: ["-an"], timeout: 2.0).output
        return NetworkUtils.parseARPOutput(out)
    }

    public func pingHost(ip: String) -> (latencyMs: Double?, ttl: Int?) {
        let start = Date()
        let (out, code) = Self.runCommand("/sbin/ping", arguments: ["-c", "1", "-W", "350", "-t", "1", ip], timeout: 1.4)
        let elapsed = Date().timeIntervalSince(start) * 1000.0
        guard code == 0 else { return (nil, nil) }
        let parsed = NetworkUtils.parsePingOutput(out, fallbackMs: elapsed)
        return (parsed.latencyMs, parsed.ttl)
    }

    public func tcpConnect(ip: String, port: Int, timeoutSec: Double = 0.25) -> Bool {
        let sock = socket(AF_INET, SOCK_STREAM, 0)
        guard sock >= 0 else { return false }
        defer { close(sock) }

        let flags = fcntl(sock, F_GETFL, 0)
        _ = fcntl(sock, F_SETFL, flags | O_NONBLOCK)

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(port).bigEndian
        guard inet_pton(AF_INET, ip, &addr.sin_addr) == 1 else { return false }

        let res = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                connect(sock, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if res == 0 { return true }
        guard errno == EINPROGRESS else { return false }

        var pfd = pollfd(fd: sock, events: Int16(POLLOUT), revents: 0)
        let waitMs = Int32(max(20, Int(timeoutSec * 1000.0)))
        let pollRes = poll(&pfd, 1, waitMs)
        guard pollRes > 0, (pfd.revents & Int16(POLLOUT)) != 0 else { return false }

        var sockErr: Int32 = 0
        var errLen = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(sock, SOL_SOCKET, SO_ERROR, &sockErr, &errLen)
        return sockErr == 0
    }

    public func probeHostTCP(ip: String) -> Double? {
        let start = Date()
        for port in [80, 443, 22, 445, 548, 62078] {
            if tcpConnect(ip: ip, port: port, timeoutSec: 0.14) {
                return ((Date().timeIntervalSince(start) * 1000.0) * 10.0).rounded() / 10.0
            }
        }
        return nil
    }

    public func queryMDNSPTR(ip: String, timeoutSec: Double = 0.25) -> String {
        guard let query = NetworkUtils.buildMDNSPTRQuery(ip: ip) else { return "" }
        let sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard sock >= 0 else { return "" }
        defer { close(sock) }

        var tv = timeval(tv_sec: 0, tv_usec: Int32(timeoutSec * 1_000_000))
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(5353).bigEndian
        guard inet_pton(AF_INET, ip, &addr.sin_addr) == 1 else { return "" }

        _ = query.withUnsafeBytes { buf in
            withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    sendto(sock, buf.baseAddress, buf.count, 0, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }

        var recvBuf = [UInt8](repeating: 0, count: 1500)
        let n = recv(sock, &recvBuf, recvBuf.count, 0)
        guard n > 12 else { return "" }
        return NetworkUtils.parseMDNSPTRResponse(Data(recvBuf[0..<n]))
    }

    public func queryNetBIOSName(ip: String, timeoutSec: Double = 0.22) -> String {
        let query = NetworkUtils.buildNetBIOSStatQuery()
        let sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard sock >= 0 else { return "" }
        defer { close(sock) }

        var tv = timeval(tv_sec: 0, tv_usec: Int32(timeoutSec * 1_000_000))
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(137).bigEndian
        guard inet_pton(AF_INET, ip, &addr.sin_addr) == 1 else { return "" }

        _ = query.withUnsafeBytes { buf in
            withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    sendto(sock, buf.baseAddress, buf.count, 0, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }

        var recvBuf = [UInt8](repeating: 0, count: 1500)
        let n = recv(sock, &recvBuf, recvBuf.count, 0)
        guard n >= 57 else { return "" }
        return NetworkUtils.parseNetBIOSStatResponse(Data(recvBuf[0..<n]))
    }

    public func discoverSSDP(timeoutSec: Double = 0.5) -> [String: String] {
        var found: [String: String] = [:]
        let sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard sock >= 0 else { return found }
        defer { close(sock) }

        var tv = timeval(tv_sec: 0, tv_usec: 150_000)
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        let payload = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(1900).bigEndian
        inet_pton(AF_INET, "239.255.255.250", &addr.sin_addr)

        let payloadData = Data(payload.utf8)
        _ = payloadData.withUnsafeBytes { buf in
            withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    sendto(sock, buf.baseAddress, buf.count, 0, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }

        let deadline = Date().addingTimeInterval(timeoutSec)
        var recvBuf = [UInt8](repeating: 0, count: 2048)
        while Date() < deadline {
            var srcAddr = sockaddr_in()
            var srcLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let n = withUnsafeMutablePointer(to: &srcAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    recvfrom(sock, &recvBuf, recvBuf.count, 0, sockPtr, &srcLen)
                }
            }
            if n <= 0 { break }
            var ipCStr = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            var sinAddr = srcAddr.sin_addr
            if inet_ntop(AF_INET, &sinAddr, &ipCStr, socklen_t(INET_ADDRSTRLEN)) != nil {
                let ip = String(cString: ipCStr)
                if found[ip] == nil, let text = String(bytes: recvBuf[0..<n], encoding: .utf8) {
                    var serverNote = ""
                    for line in text.split(whereSeparator: \.isNewline) {
                        let s = String(line)
                        if s.lowercased().hasPrefix("server:") {
                            serverNote = String(s.dropFirst(7)).trimmingCharacters(in: .whitespaces)
                            break
                        }
                    }
                    found[ip] = serverNote.isEmpty ? "UPnP/SSDP" : String(serverNote.prefix(64))
                }
            }
        }
        return found
    }

    public func reverseDNS(ip: String) -> String {
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        guard inet_pton(AF_INET, ip, &addr.sin_addr) == 1 else { return "" }

        var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let res = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                getnameinfo(sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size), &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NAMEREQD)
            }
        }
        guard res == 0 else { return "" }
        let name = String(cString: hostBuf).trimmingCharacters(in: CharacterSet(charactersIn: ". "))
        return name == ip ? "" : name
    }

    public func resolveHostname(ip: String, isSelf: Bool) -> String {
        if isSelf {
            let local = Host.current().localizedName ?? ProcessInfo.processInfo.hostName
            if !local.isEmpty { return local }
        }
        let mdns = queryMDNSPTR(ip: ip)
        if !mdns.isEmpty { return mdns }
        let nb = queryNetBIOSName(ip: ip)
        if !nb.isEmpty { return nb }
        return reverseDNS(ip: ip)
    }

    public func scanPortsParallel(ip: String, ports: [Int], timeoutSec: Double = 0.22) async -> [Int] {
        await withTaskGroup(of: Int?.self) { group in
            var open: [Int] = []
            var iterator = ports.makeIterator()
            let maxConcurrent = 32

            for _ in 0..<min(maxConcurrent, ports.count) {
                if let p = iterator.next() {
                    group.addTask {
                        if Task.isCancelled { return nil }
                        return self.tcpConnect(ip: ip, port: p, timeoutSec: timeoutSec) ? p : nil
                    }
                }
            }

            while let foundPort = await group.next() {
                if let p = foundPort { open.append(p) }
                if !Task.isCancelled, let nextPort = iterator.next() {
                    group.addTask {
                        if Task.isCancelled { return nil }
                        return self.tcpConnect(ip: ip, port: nextPort, timeoutSec: timeoutSec) ? nextPort : nil
                    }
                }
            }
            return open.sorted()
        }
    }

    // MARK: - Deep Port Scan

    public func deepScanHost(ip: String, customPorts: [Int]? = nil) async -> DeepScanResult {
        let start = Date()
        let targets: [Int]
        if let custom = customPorts, !custom.isEmpty {
            targets = custom
        } else {
            targets = NetScanConstants.deepPorts.keys.sorted()
        }
        let open = await scanPortsParallel(ip: ip, ports: targets, timeoutSec: 0.28)
        let services = open.map { p in
            if let label = NetScanConstants.deepPorts[p] {
                return "\(p)/\(label)"
            }
            return "\(p)/TCP"
        }
        let elapsed = ((Date().timeIntervalSince(start)) * 100.0).rounded() / 100.0
        return DeepScanResult(ip: ip, openPorts: open, services: services, scannedCount: targets.count, durationSec: elapsed)
    }

    // MARK: - HTTPS-Only ISP Detection

    public func detectISP() async -> ISPInfo {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 3.5
        config.timeoutIntervalForResource = 5.0
        let session = URLSession(configuration: config)

        // 1. ipwho.is
        if let url = URL(string: "https://ipwho.is/") {
            var req = URLRequest(url: url)
            req.setValue("NetScanLocal/2.0", forHTTPHeaderField: "User-Agent")
            if let (data, resp) = try? await session.data(for: req),
               let http = resp as? HTTPURLResponse, http.statusCode == 200,
               let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               (json["success"] as? Bool) == true {
                let conn = json["connection"] as? [String: Any] ?? [:]
                let isp = (conn["isp"] as? String) ?? (conn["org"] as? String) ?? ""
                if !isp.isEmpty {
                    let asnNum = conn["asn"].map { "AS\($0)" } ?? ""
                    let city = json["city"] as? String ?? ""
                    let country = json["country"] as? String ?? ""
                    let loc = [city, country].filter { !$0.isEmpty }.joined(separator: ", ")
                    return ISPInfo(
                        ok: true,
                        isp: isp,
                        asn: asnNum,
                        publicIP: json["ip"] as? String ?? "",
                        location: loc
                    )
                }
            }
        }

        // 2. ipinfo.io
        if let url = URL(string: "https://ipinfo.io/json") {
            var req = URLRequest(url: url)
            req.setValue("NetScanLocal/2.0", forHTTPHeaderField: "User-Agent")
            if let (data, resp) = try? await session.data(for: req),
               let http = resp as? HTTPURLResponse, http.statusCode == 200,
               let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               let org = json["org"] as? String, !org.isEmpty {
                let city = json["city"] as? String ?? ""
                let country = json["country"] as? String ?? ""
                let loc = [city, country].filter { !$0.isEmpty }.joined(separator: ", ")
                return ISPInfo(
                    ok: true,
                    isp: org,
                    asn: "",
                    publicIP: json["ip"] as? String ?? "",
                    location: loc
                )
            }
        }

        // 3. ifconfig.co
        if let url = URL(string: "https://ifconfig.co/json") {
            var req = URLRequest(url: url)
            req.setValue("NetScanLocal/2.0", forHTTPHeaderField: "User-Agent")
            req.setValue("application/json", forHTTPHeaderField: "Accept")
            if let (data, resp) = try? await session.data(for: req),
               let http = resp as? HTTPURLResponse, http.statusCode == 200,
               let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               let isp = json["asn_org"] as? String, !isp.isEmpty {
                let asn = json["asn"] as? String ?? ""
                let city = json["city"] as? String ?? ""
                let country = json["country"] as? String ?? ""
                let loc = [city, country].filter { !$0.isEmpty }.joined(separator: ", ")
                return ISPInfo(
                    ok: true,
                    isp: isp,
                    asn: asn,
                    publicIP: json["ip"] as? String ?? "",
                    location: loc
                )
            }
        }

        return ISPInfo(ok: false)
    }

    // MARK: - Full Live Network Scan

    public func scanNetwork(
        interface: NetworkInterface,
        cidrOverride: String?,
        scanPorts: Bool,
        storage: LocalStorage,
        onProgress: @escaping @Sendable (ScanProgress) -> Void,
        onHostUpdate: @escaping @Sendable ([HostResult]) -> Void
    ) async throws -> (hosts: [HostResult], subnet: IPv4Subnet, durationSec: Double) {
        let start = Date()
        let rawCIDR = (cidrOverride?.trimmingCharacters(in: .whitespacesAndNewlines)).flatMap { $0.isEmpty ? nil : $0 } ?? interface.cidr
        let subnet = try IPv4Math.validateAndPrepareNetwork(cidr: rawCIDR, selfIP: interface.ip)
        let targetIPs = subnet.hosts

        var progress = ScanProgress()
        progress.phase = .discovering
        progress.total = targetIPs.count
        if let orig = subnet.truncatedFrom {
            progress.truncatedNotice = "\(orig) -> \(subnet.cidrString)"
        }
        onProgress(progress)

        // Start SSDP discovery in background while pinging
        let ssdpTask = Task.detached(priority: .utility) { [self] in
            self.discoverSSDP(timeoutSec: 0.65)
        }

        // Phase 1: Parallel Discovery (Ping + TCP fallback)
        struct RawHit: Sendable {
            let ip: String
            let latencyMs: Double?
            let ttl: Int?
        }

        var hits: [String: RawHit] = [:]
        // Always include local host & gateway if inside subnet
        if targetIPs.contains(interface.ip) {
            hits[interface.ip] = RawHit(ip: interface.ip, latencyMs: 0.1, ttl: 64)
        }

        let maxDiscoveryConcurrency = 24
        await withTaskGroup(of: (String, RawHit?).self) { group in
            var iter = targetIPs.makeIterator()
            var completed = 0

            func enqueueNext() {
                guard !Task.isCancelled, let ip = iter.next() else { return }
                group.addTask {
                    if Task.isCancelled { return (ip, nil) }
                    if ip == interface.ip {
                        return (ip, RawHit(ip: ip, latencyMs: 0.1, ttl: 64))
                    }
                    let (lat, ttl) = self.pingHost(ip: ip)
                    if let l = lat {
                        return (ip, RawHit(ip: ip, latencyMs: l, ttl: ttl))
                    }
                    if let tcpLat = self.probeHostTCP(ip: ip) {
                        return (ip, RawHit(ip: ip, latencyMs: tcpLat, ttl: nil))
                    }
                    return (ip, nil)
                }
            }

            for _ in 0..<min(maxDiscoveryConcurrency, targetIPs.count) {
                enqueueNext()
            }

            while let (ip, maybeHit) = await group.next() {
                completed += 1
                if let hit = maybeHit {
                    hits[ip] = hit
                }
                if completed % 8 == 0 || completed == targetIPs.count || maybeHit != nil {
                    progress.done = completed
                    progress.found = hits.count
                    progress.durationSec = Date().timeIntervalSince(start)
                    onProgress(progress)
                }
                enqueueNext()
            }
        }

        // Merge ARP & SSDP discovered IPs that belong to this subnet
        let arpTable = readARPTable()
        let ssdpMap = await ssdpTask.value
        let targetSet = Set(targetIPs)

        for (ip, _) in arpTable where targetSet.contains(ip) && hits[ip] == nil {
            hits[ip] = RawHit(ip: ip, latencyMs: nil, ttl: nil)
        }
        for (ip, _) in ssdpMap where targetSet.contains(ip) && hits[ip] == nil {
            hits[ip] = RawHit(ip: ip, latencyMs: nil, ttl: nil)
        }

        // Phase 2: Parallel Enrichment (mDNS, NetBIOS, rDNS, Ports, Vendor, OS/Type)
        let hitList = hits.values.sorted { (IPv4Math.ipToUInt32($0.ip) ?? 0) < (IPv4Math.ipToUInt32($1.ip) ?? 0) }
        progress.phase = .enriching
        progress.total = max(1, hitList.count)
        progress.done = 0
        progress.found = hitList.count
        onProgress(progress)

        let commonPortList = NetScanConstants.commonPorts.keys.sorted()
        var resultsByIP: [String: HostResult] = [:]

        // Emit initial skeleton hosts immediately so UI streams smoothly
        for hit in hitList {
            let isSelf = hit.ip == interface.ip
            let isGW = !interface.gateway.isEmpty && hit.ip == interface.gateway
            let mac = isSelf ? interface.mac : (arpTable[hit.ip] ?? "")
            let vendor = NetworkUtils.lookupVendor(mac: mac)
            var h = HostResult(
                ip: hit.ip,
                mac: mac,
                vendor: vendor,
                latencyMs: hit.latencyMs,
                ttl: hit.ttl,
                discoveryNote: ssdpMap[hit.ip] ?? "",
                isGateway: isGW,
                isSelf: isSelf
            )
            h.deviceType = NetworkUtils.inferDeviceType(h)
            h.osName = NetworkUtils.inferOS(h)
            resultsByIP[hit.ip] = h
        }
        onHostUpdate(resultsByIP.values.sorted { $0.ipSortKey < $1.ipSortKey })

        let maxEnrichConcurrency = 16
        await withTaskGroup(of: HostResult.self) { group in
            var iter = hitList.makeIterator()
            var enriched = 0

            func enqueueEnrich() {
                guard !Task.isCancelled, let hit = iter.next() else { return }
                group.addTask {
                    let isSelf = hit.ip == interface.ip
                    let isGW = !interface.gateway.isEmpty && hit.ip == interface.gateway
                    let mac = isSelf ? interface.mac : (arpTable[hit.ip] ?? "")
                    let vendor = NetworkUtils.lookupVendor(mac: mac)
                    let hostname = self.resolveHostname(ip: hit.ip, isSelf: isSelf)

                    let openPorts: [Int]
                    if scanPorts && !Task.isCancelled {
                        openPorts = await self.scanPortsParallel(ip: hit.ip, ports: commonPortList, timeoutSec: 0.22)
                    } else {
                        openPorts = []
                    }

                    let services = openPorts.map { p in
                        if let label = NetScanConstants.commonPorts[p] {
                            return "\(p)/\(label)"
                        }
                        return "\(p)/TCP"
                    }

                    var host = HostResult(
                        ip: hit.ip,
                        hostname: hostname,
                        mac: mac,
                        vendor: vendor,
                        latencyMs: hit.latencyMs,
                        ttl: hit.ttl,
                        openPorts: openPorts,
                        services: services,
                        discoveryNote: ssdpMap[hit.ip] ?? "",
                        isGateway: isGW,
                        isSelf: isSelf
                    )
                    host.deviceType = NetworkUtils.inferDeviceType(host)
                    host.osName = NetworkUtils.inferOS(host)
                    return host
                }
            }

            for _ in 0..<min(maxEnrichConcurrency, hitList.count) {
                enqueueEnrich()
            }

            while let host = await group.next() {
                enriched += 1
                resultsByIP[host.ip] = host
                progress.done = enriched
                progress.found = resultsByIP.count
                progress.durationSec = Date().timeIntervalSince(start)
                onProgress(progress)
                onHostUpdate(resultsByIP.values.sorted { $0.ipSortKey < $1.ipSortKey })
                enqueueEnrich()
            }
        }

        var finalHosts = resultsByIP.values.sorted { $0.ipSortKey < $1.ipSortKey }
        storage.syncScannedDevices(&finalHosts)

        let totalSec = ((Date().timeIntervalSince(start)) * 100.0).rounded() / 100.0
        progress.phase = Task.isCancelled ? .cancelled : .completed
        progress.durationSec = totalSec
        progress.found = finalHosts.count
        onProgress(progress)
        onHostUpdate(finalHosts)

        return (finalHosts, subnet, totalSec)
    }
}
