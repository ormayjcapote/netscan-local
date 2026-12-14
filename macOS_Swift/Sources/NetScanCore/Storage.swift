import Foundation

public final class LocalStorage {
    public let dataDirectory: URL
    private let lock = NSLock()

    public init(dataDirectory: URL? = nil) {
        if let dir = dataDirectory {
            self.dataDirectory = dir
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support")
            self.dataDirectory = appSupport.appendingPathComponent("NetScanLocal", isDirectory: true)
        }
        try? FileManager.default.createDirectory(at: self.dataDirectory, withIntermediateDirectories: true)
    }

    private var settingsURL: URL { dataDirectory.appendingPathComponent("settings.json") }
    private var devicesURL: URL { dataDirectory.appendingPathComponent("devices.json") }

    public func loadSettings() -> AppSettings {
        lock.lock()
        defer { lock.unlock() }
        guard let data = try? Data(contentsOf: settingsURL),
              let decoded = try? JSONDecoder().decode(AppSettings.self, from: data) else {
            return AppSettings()
        }
        return decoded
    }

    public func saveSettings(_ settings: AppSettings) {
        lock.lock()
        defer { lock.unlock() }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let data = try? encoder.encode(settings) {
            try? data.write(to: settingsURL, options: .atomic)
        }
    }

    public func loadDeviceStore() -> DeviceStore {
        lock.lock()
        defer { lock.unlock() }
        guard let data = try? Data(contentsOf: devicesURL),
              let decoded = try? JSONDecoder().decode(DeviceStore.self, from: data) else {
            return DeviceStore()
        }
        return decoded
    }

    private func writeDeviceStoreUnlocked(_ store: DeviceStore) {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let data = try? encoder.encode(store) {
            try? data.write(to: devicesURL, options: .atomic)
        }
    }

    @discardableResult
    public func updateDeviceAlias(mac: String, alias: String) -> DeviceRecord? {
        let norm = NetworkUtils.normalizeMAC(mac)
        guard !norm.isEmpty else { return nil }
        let cleanAlias = String(alias.trimmingCharacters(in: .whitespacesAndNewlines).prefix(80))

        lock.lock()
        defer { lock.unlock() }

        var store: DeviceStore
        if let data = try? Data(contentsOf: devicesURL),
           let decoded = try? JSONDecoder().decode(DeviceStore.self, from: data) {
            store = decoded
        } else {
            store = DeviceStore()
        }

        let now = Date().timeIntervalSince1970
        var rec = store.devices[norm] ?? DeviceRecord(firstSeen: now, lastSeen: now)
        rec.alias = cleanAlias
        rec.lastSeen = now
        store.devices[norm] = rec
        writeDeviceStoreUnlocked(store)
        return rec
    }

    public func syncScannedDevices(_ hosts: inout [HostResult]) {
        lock.lock()
        defer { lock.unlock() }

        var store: DeviceStore
        if let data = try? Data(contentsOf: devicesURL),
           let decoded = try? JSONDecoder().decode(DeviceStore.self, from: data) {
            store = decoded
        } else {
            store = DeviceStore()
        }

        let hasPreviousScan = store.scanCount > 0
        let now = Date().timeIntervalSince1970

        for idx in hosts.indices {
            let norm = NetworkUtils.normalizeMAC(hosts[idx].mac)
            guard !norm.isEmpty else { continue }
            if var rec = store.devices[norm] {
                hosts[idx].alias = rec.alias
                hosts[idx].isNew = false
                rec.lastSeen = now
                rec.lastIP = hosts[idx].ip
                if !hosts[idx].hostname.isEmpty {
                    rec.lastHostname = hosts[idx].hostname
                }
                if !hosts[idx].vendor.isEmpty && hosts[idx].vendor != "Desconocido" {
                    rec.vendor = hosts[idx].vendor
                }
                store.devices[norm] = rec
            } else {
                hosts[idx].isNew = hasPreviousScan && !hosts[idx].isSelf && !hosts[idx].isGateway
                store.devices[norm] = DeviceRecord(
                    alias: hosts[idx].alias,
                    firstSeen: now,
                    lastSeen: now,
                    lastIP: hosts[idx].ip,
                    lastHostname: hosts[idx].hostname,
                    vendor: hosts[idx].vendor
                )
            }
        }

        if !hosts.isEmpty {
            store.scanCount += 1
            writeDeviceStoreUnlocked(store)
        }
    }
}
