import Foundation
import SwiftUI
import AppKit
import NetScanCore

enum FilterChip: String, CaseIterable, Identifiable {
    case all, newOnly, withPorts, apple, windows, linux, router, printer, iot
    var id: String { rawValue }
}

enum SortColumn: String {
    case ip, hostname, deviceType, vendor, latency, ports
}

@MainActor
final class ScannerViewModel: ObservableObject {
    private let scanner = NetworkScanner()
    private let storage = LocalStorage()
    private var scanTask: Task<Void, Never>?

    @Published var interfaces: [NetworkInterface] = []
    @Published var selectedInterfaceID: String = ""
    @Published var cidrInput: String = ""
    @Published var hosts: [HostResult] = []
    @Published var isp: ISPInfo = ISPInfo()
    @Published var isLoadingISP: Bool = false
    @Published var progress: ScanProgress = ScanProgress()
    @Published var isScanning: Bool = false
    @Published var scannedCIDR: String = "—"
    @Published var lastDurationSec: Double? = nil

    @Published var searchText: String = ""
    @Published var activeFilter: FilterChip = .all
    @Published var sortColumn: SortColumn = .ip
    @Published var sortAscending: Bool = true

    @Published var lang: AppLanguage = .es { didSet { persistSettings() } }
    @Published var theme: AppTheme = .dark { didSet { persistSettings() } }
    @Published var scanPorts: Bool = true { didSet { persistSettings() } }
    @Published var offlineMode: Bool = false {
        didSet {
            persistSettings()
            Task { await refreshISP() }
        }
    }
    @Published var showVirtual: Bool = false {
        didSet {
            persistSettings()
            refreshInterfaces()
        }
    }

    @Published var toastMessage: String = ""
    @Published var toastIsError: Bool = false

    // Active sheets
    @Published var deepScanTarget: HostResult? = nil
    @Published var aliasTarget: HostResult? = nil
    @Published var showAboutSheet: Bool = false

    private var isBootstrapping = true

    var l10n: L10n { L10n(lang: lang) }

    var selectedInterface: NetworkInterface? {
        interfaces.first { $0.id == selectedInterfaceID } ?? interfaces.first
    }

    var totalOpenPorts: Int {
        hosts.reduce(0) { $0 + $1.openPorts.count }
    }

    var filteredHosts: [HostResult] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let filtered = hosts.filter { h in
            switch activeFilter {
            case .all: break
            case .newOnly: if !h.isNew { return false }
            case .withPorts: if h.openPorts.isEmpty { return false }
            case .apple:
                let s = "\(h.vendor) \(h.osName) \(h.deviceType) \(h.hostname)".lowercased()
                if !(s.contains("apple") || s.contains("macos") || s.contains("ios") || s.contains("iphone") || s.contains("ipad") || s.contains("macbook")) { return false }
            case .windows:
                let s = "\(h.osName) \(h.deviceType)".lowercased()
                if !s.contains("windows") { return false }
            case .linux:
                let s = "\(h.osName) \(h.vendor)".lowercased()
                if !(s.contains("linux") || s.contains("raspberry") || s.contains("proxmox") || s.contains("synology") || s.contains("qnap")) { return false }
            case .router:
                if !(h.isGateway || h.deviceType.lowercased().contains("router")) { return false }
            case .printer:
                if !h.deviceType.lowercased().contains("impresora") { return false }
            case .iot:
                let s = h.deviceType.lowercased()
                if !(s.contains("iot") || s.contains("tv")) { return false }
            }

            if q.isEmpty { return true }
            let portsStr = h.services.joined(separator: " ") + " " + h.openPorts.map(String.init).joined(separator: " ")
            let haystack = "\(h.ip) \(h.hostname) \(h.alias) \(h.mac) \(h.vendor) \(h.osName) \(h.deviceType) \(h.discoveryNote) \(portsStr)".lowercased()
            return haystack.contains(q)
        }

        return filtered.sorted { a, b in
            let asc: Bool
            switch sortColumn {
            case .ip:
                asc = a.ipSortKey < b.ipSortKey
            case .hostname:
                asc = a.displayName.localizedCaseInsensitiveCompare(b.displayName) == .orderedAscending
            case .deviceType:
                asc = a.deviceType.localizedCaseInsensitiveCompare(b.deviceType) == .orderedAscending
            case .vendor:
                asc = a.vendor.localizedCaseInsensitiveCompare(b.vendor) == .orderedAscending
            case .latency:
                asc = (a.latencyMs ?? 99999) < (b.latencyMs ?? 99999)
            case .ports:
                asc = a.openPorts.count < b.openPorts.count
            }
            return sortAscending ? asc : !asc
        }
    }

    init() {
        let saved = storage.loadSettings()
        self.lang = AppLanguage(rawValue: saved.lang) ?? .es
        self.theme = AppTheme(rawValue: saved.theme) ?? .dark
        self.scanPorts = saved.scanPorts
        self.offlineMode = saved.offlineMode
        self.showVirtual = saved.showVirtual
        self.isBootstrapping = false

        refreshInterfaces()
        Task {
            await refreshISP()
        }
    }

    private func persistSettings() {
        guard !isBootstrapping else { return }
        let s = AppSettings(
            theme: theme.rawValue,
            lang: lang.rawValue,
            scanPorts: scanPorts,
            offlineMode: offlineMode,
            showVirtual: showVirtual
        )
        storage.saveSettings(s)
    }

    func refreshInterfaces() {
        let includeVirt = showVirtual
        let detected = scanner.detectInterfaces(includeVirtual: includeVirt)
        self.interfaces = detected
        if let existing = detected.first(where: { $0.id == selectedInterfaceID }) {
            self.selectedInterfaceID = existing.id
            if cidrInput.isEmpty { self.cidrInput = existing.cidr }
        } else if let first = detected.first {
            self.selectedInterfaceID = first.id
            self.cidrInput = first.cidr
        }
    }

    func selectInterface(_ iface: NetworkInterface) {
        selectedInterfaceID = iface.id
        cidrInput = iface.cidr
    }

    func refreshISP() async {
        if offlineMode {
            isLoadingISP = false
            isp = ISPInfo(ok: false, isOfflineMode: true)
            return
        }
        isLoadingISP = true
        let result = await scanner.detectISP()
        if offlineMode {
            isp = ISPInfo(ok: false, isOfflineMode: true)
        } else {
            isp = result
        }
        isLoadingISP = false
    }

    func toggleSort(_ column: SortColumn) {
        if sortColumn == column {
            sortAscending.toggle()
        } else {
            sortColumn = column
            sortAscending = true
        }
    }

    func startScan() {
        guard !isScanning else { return }
        guard let iface = selectedInterface else {
            showToast(lang == .es ? "No se detectó ninguna interfaz de red activa." : "No active network interface detected.", isError: true)
            return
        }

        let targetCIDR = cidrInput.trimmingCharacters(in: .whitespacesAndNewlines)
        isScanning = true
        hosts = []
        progress = ScanProgress()
        progress.phase = .discovering

        let doPorts = scanPorts
        let storageRef = storage
        let scannerRef = scanner
        let onProgress: @Sendable (ScanProgress) -> Void = { [weak self] prog in
            guard let vm = self else { return }
            Task { @MainActor in
                vm.progress = prog
            }
        }
        let onHostUpdate: @Sendable ([HostResult]) -> Void = { [weak self] partial in
            guard let vm = self else { return }
            Task { @MainActor in
                vm.hosts = partial
            }
        }

        scanTask = Task.detached(priority: .userInitiated) { [weak self] in
            do {
                let (finalHosts, subnet, duration) = try await scannerRef.scanNetwork(
                    interface: iface,
                    cidrOverride: targetCIDR.isEmpty ? nil : targetCIDR,
                    scanPorts: doPorts,
                    storage: storageRef,
                    onProgress: onProgress,
                    onHostUpdate: onHostUpdate
                )
                guard let vm = self else { return }
                await MainActor.run {
                    vm.hosts = finalHosts
                    vm.scannedCIDR = subnet.cidrString
                    vm.lastDurationSec = duration
                    vm.isScanning = false
                }
            } catch {
                guard let vm = self else { return }
                await MainActor.run {
                    vm.isScanning = false
                    vm.progress.phase = .idle
                    vm.showToast(error.localizedDescription, isError: true)
                }
            }
        }
    }

    func cancelScan() {
        scanTask?.cancel()
        scanTask = nil
        isScanning = false
        progress.phase = .cancelled
    }

    func saveAlias(for host: HostResult, alias: String) {
        guard !host.mac.isEmpty else {
            showToast(l10n.wolNoMac, isError: true)
            return
        }
        if let rec = storage.updateDeviceAlias(mac: host.mac, alias: alias) {
            if let idx = hosts.firstIndex(where: { $0.ip == host.ip }) {
                hosts[idx].alias = rec.alias
            }
            showToast(lang == .es ? "Alias guardado." : "Alias saved.")
        }
    }

    func sendWakeOnLAN(for host: HostResult) {
        guard !host.mac.isEmpty else {
            showToast(l10n.wolNoMac, isError: true)
            return
        }
        let bcast = (try? IPv4Math.validateAndPrepareNetwork(cidr: scannedCIDR != "—" ? scannedCIDR : (selectedInterface?.cidr ?? "255.255.255.255/32")).broadcastIP) ?? "255.255.255.255"
        do {
            let norm = try NetworkUtils.sendWol(mac: host.mac, broadcastIP: bcast)
            showToast("\(l10n.wolSent) \(norm)")
        } catch {
            showToast(error.localizedDescription, isError: true)
        }
    }

    func runDeepScan(for host: HostResult, customSpec: String?) async -> DeepScanResult {
        let customPorts = customSpec.map { NetworkUtils.parseCustomPortsSpec($0) }
        let result = await scanner.deepScanHost(ip: host.ip, customPorts: (customPorts?.isEmpty == false) ? customPorts : nil)
        if let idx = hosts.firstIndex(where: { $0.ip == host.ip }) {
            let mergedPorts = Array(Set(hosts[idx].openPorts + result.openPorts)).sorted()
            hosts[idx].openPorts = mergedPorts
            hosts[idx].services = mergedPorts.map { p in
                if let label = NetScanConstants.deepPorts[p] { return "\(p)/\(label)" }
                return "\(p)/TCP"
            }
            hosts[idx].deviceType = NetworkUtils.inferDeviceType(hosts[idx])
            hosts[idx].osName = NetworkUtils.inferOS(hosts[idx])
        }
        return result
    }

    func exportCSV() {
        guard !hosts.isEmpty else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "netscan_local_\(Int(Date().timeIntervalSince1970)).csv"
        panel.allowedContentTypes = [.commaSeparatedText]
        guard panel.runModal() == .OK, let url = panel.url else { return }

        var lines = ["IP,Hostname,Alias,MAC,Vendor,Type,OS,Latency_ms,TTL,OpenPorts,New,Gateway"]
        for h in filteredHosts {
            func csvEsc(_ s: String) -> String {
                let q = s.replacingOccurrences(of: "\"", with: "\"\"")
                return "\"\(q)\""
            }
            let row = [
                csvEsc(h.ip),
                csvEsc(h.hostname),
                csvEsc(h.alias),
                csvEsc(h.mac),
                csvEsc(h.vendor),
                csvEsc(h.deviceType),
                csvEsc(h.osName),
                h.latencyMs.map { String(format: "%.1f", $0) } ?? "",
                h.ttl.map(String.init) ?? "",
                csvEsc(h.services.joined(separator: "; ")),
                h.isNew ? "true" : "false",
                h.isGateway ? "true" : "false"
            ].joined(separator: ",")
            lines.append(row)
        }

        do {
            try lines.joined(separator: "\n").write(to: url, atomically: true, encoding: .utf8)
            showToast(lang == .es ? "CSV exportado correctamente." : "CSV exported successfully.")
        } catch {
            showToast(error.localizedDescription, isError: true)
        }
    }

    func exportJSON() {
        guard !hosts.isEmpty else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "netscan_local_\(Int(Date().timeIntervalSince1970)).json"
        panel.allowedContentTypes = [.json]
        guard panel.runModal() == .OK, let url = panel.url else { return }

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        do {
            let data = try encoder.encode(filteredHosts)
            try data.write(to: url, options: .atomic)
            showToast(lang == .es ? "JSON exportado correctamente." : "JSON exported successfully.")
        } catch {
            showToast(error.localizedDescription, isError: true)
        }
    }

    func showToast(_ message: String, isError: Bool = false) {
        toastMessage = message
        toastIsError = isError
        Task {
            try? await Task.sleep(nanoseconds: 4_000_000_000)
            if toastMessage == message {
                toastMessage = ""
            }
        }
    }
}
