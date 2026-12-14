import Foundation

public struct NetworkInterface: Identifiable, Hashable, Codable, Sendable {
    public var id: String { "\(name)-\(ip)" }
    public let name: String
    public let connType: String   // "LAN" or "Wireless"
    public let ip: String
    public let prefix: Int
    public let cidr: String
    public let gateway: String
    public let ssid: String
    public let mac: String
    public var isDefault: Bool
    public let isVirtual: Bool
    public let state: String

    public init(
        name: String,
        connType: String,
        ip: String,
        prefix: Int,
        cidr: String,
        gateway: String = "",
        ssid: String = "",
        mac: String = "",
        isDefault: Bool = false,
        isVirtual: Bool = false,
        state: String = "UP"
    ) {
        self.name = name
        self.connType = connType
        self.ip = ip
        self.prefix = prefix
        self.cidr = cidr
        self.gateway = gateway
        self.ssid = ssid
        self.mac = mac
        self.isDefault = isDefault
        self.isVirtual = isVirtual
        self.state = state
    }
}

public struct HostResult: Identifiable, Hashable, Codable, Sendable {
    public var id: String { ip }
    public let ip: String
    public var hostname: String
    public var alias: String
    public var mac: String
    public var vendor: String
    public var latencyMs: Double?
    public var ttl: Int?
    public var osName: String
    public var openPorts: [Int]
    public var services: [String]
    public var deviceType: String
    public var discoveryNote: String
    public var isGateway: Bool
    public var isSelf: Bool
    public var isNew: Bool

    public init(
        ip: String,
        hostname: String = "",
        alias: String = "",
        mac: String = "",
        vendor: String = "Desconocido",
        latencyMs: Double? = nil,
        ttl: Int? = nil,
        osName: String = "Desconocido",
        openPorts: [Int] = [],
        services: [String] = [],
        deviceType: String = "Dispositivo",
        discoveryNote: String = "",
        isGateway: Bool = false,
        isSelf: Bool = false,
        isNew: Bool = false
    ) {
        self.ip = ip
        self.hostname = hostname
        self.alias = alias
        self.mac = mac
        self.vendor = vendor
        self.latencyMs = latencyMs
        self.ttl = ttl
        self.osName = osName
        self.openPorts = openPorts
        self.services = services
        self.deviceType = deviceType
        self.discoveryNote = discoveryNote
        self.isGateway = isGateway
        self.isSelf = isSelf
        self.isNew = isNew
    }

    public var ipSortKey: UInt32 {
        IPv4Math.ipToUInt32(ip) ?? 0
    }

    public var displayName: String {
        if !alias.isEmpty { return alias }
        if !hostname.isEmpty { return hostname }
        return "—"
    }
}

public struct ISPInfo: Equatable, Codable, Sendable {
    public let ok: Bool
    public let isp: String
    public let asn: String
    public let publicIP: String
    public let location: String
    public let isOfflineMode: Bool

    public init(
        ok: Bool = false,
        isp: String = "",
        asn: String = "",
        publicIP: String = "",
        location: String = "",
        isOfflineMode: Bool = false
    ) {
        self.ok = ok
        self.isp = isp
        self.asn = asn
        self.publicIP = publicIP
        self.location = location
        self.isOfflineMode = isOfflineMode
    }

    public var metaSummary: String {
        [publicIP, asn, location]
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
            .joined(separator: " • ")
    }
}

public struct ScanProgress: Equatable, Sendable {
    public enum Phase: String, Sendable {
        case idle
        case discovering
        case enriching
        case completed
        case cancelled
    }

    public var phase: Phase = .idle
    public var total: Int = 0
    public var done: Int = 0
    public var found: Int = 0
    public var durationSec: Double = 0
    public var truncatedNotice: String = ""

    public init() {}

    public var fraction: Double {
        guard total > 0 else { return 0 }
        return min(1.0, max(0.0, Double(done) / Double(total)))
    }
}

public struct DeepScanResult: Sendable {
    public let ip: String
    public let openPorts: [Int]
    public let services: [String]
    public let scannedCount: Int
    public let durationSec: Double

    public init(ip: String, openPorts: [Int], services: [String], scannedCount: Int, durationSec: Double) {
        self.ip = ip
        self.openPorts = openPorts
        self.services = services
        self.scannedCount = scannedCount
        self.durationSec = durationSec
    }
}

public enum AppLanguage: String, CaseIterable, Codable, Sendable {
    case es
    case en
}

public enum AppTheme: String, CaseIterable, Codable, Sendable {
    case dark
    case light
}

public struct AppSettings: Codable, Equatable, Sendable {
    public var theme: String
    public var lang: String
    public var scanPorts: Bool
    public var offlineMode: Bool
    public var showVirtual: Bool

    public init(
        theme: String = "dark",
        lang: String = "es",
        scanPorts: Bool = true,
        offlineMode: Bool = false,
        showVirtual: Bool = false
    ) {
        self.theme = theme
        self.lang = lang
        self.scanPorts = scanPorts
        self.offlineMode = offlineMode
        self.showVirtual = showVirtual
    }

    enum CodingKeys: String, CodingKey {
        case theme
        case lang
        case scanPorts = "scan_ports"
        case offlineMode = "offline_mode"
        case showVirtual = "show_virtual"
    }
}

public struct DeviceRecord: Codable, Equatable, Sendable {
    public var alias: String
    public var firstSeen: Double
    public var lastSeen: Double
    public var lastIP: String
    public var lastHostname: String
    public var vendor: String

    public init(
        alias: String = "",
        firstSeen: Double = 0,
        lastSeen: Double = 0,
        lastIP: String = "",
        lastHostname: String = "",
        vendor: String = ""
    ) {
        self.alias = alias
        self.firstSeen = firstSeen
        self.lastSeen = lastSeen
        self.lastIP = lastIP
        self.lastHostname = lastHostname
        self.vendor = vendor
    }

    enum CodingKeys: String, CodingKey {
        case alias
        case firstSeen = "first_seen"
        case lastSeen = "last_seen"
        case lastIP = "last_ip"
        case lastHostname = "last_hostname"
        case vendor
    }
}

public struct DeviceStore: Codable, Equatable, Sendable {
    public var scanCount: Int
    public var devices: [String: DeviceRecord]

    public init(scanCount: Int = 0, devices: [String: DeviceRecord] = [:]) {
        self.scanCount = scanCount
        self.devices = devices
    }

    enum CodingKeys: String, CodingKey {
        case scanCount = "scan_count"
        case devices
    }
}
