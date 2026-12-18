import SwiftUI
import AppKit
import NetScanCore

struct RadarLogoView: View {
    let size: CGFloat

    private var loadedIcon: NSImage? {
        if let url = Bundle.main.url(forResource: "AppIcon", withExtension: "png"),
           let img = NSImage(contentsOf: url) {
            return img
        }
        if let url = Bundle.main.url(forResource: "AppIcon", withExtension: "icns"),
           let img = NSImage(contentsOf: url) {
            return img
        }
        return nil
    }

    var body: some View {
        if let icon = loadedIcon {
            Image(nsImage: icon)
                .resizable()
                .interpolation(.high)
                .antialiased(true)
                .aspectRatio(contentMode: .fit)
                .frame(width: size * 1.18, height: size * 1.18)
        } else {
            ZStack {
                RoundedRectangle(cornerRadius: size * 0.24, style: .continuous)
                    .fill(Color(red: 0.04, green: 0.07, blue: 0.13))
                    .overlay(
                        RoundedRectangle(cornerRadius: size * 0.24, style: .continuous)
                            .stroke(Color.cyan.opacity(0.45), lineWidth: 1.5)
                    )
                Circle()
                    .stroke(Color.cyan.opacity(0.65), lineWidth: 1.5)
                    .padding(size * 0.18)
                Circle()
                    .stroke(Color.teal.opacity(0.85), lineWidth: 1.3)
                    .padding(size * 0.32)
                Circle()
                    .fill(Color.cyan)
                    .frame(width: size * 0.14, height: size * 0.14)
                Circle()
                    .fill(Color.green)
                    .frame(width: size * 0.12, height: size * 0.12)
                    .offset(x: size * 0.22, y: -size * 0.18)
            }
            .frame(width: size, height: size)
        }
    }
}

struct ContentView: View {
    @ObservedObject var vm: ScannerViewModel

    private var surfaceColor: Color {
        vm.theme == .dark ? Color(red: 0.09, green: 0.12, blue: 0.19) : Color(NSColor.controlBackgroundColor)
    }

    private var bgColor: Color {
        vm.theme == .dark ? Color(red: 0.05, green: 0.07, blue: 0.13) : Color(NSColor.windowBackgroundColor)
    }

    private var borderColor: Color {
        vm.theme == .dark ? Color.white.opacity(0.11) : Color.black.opacity(0.10)
    }

    var body: some View {
        let t = vm.l10n
        VStack(spacing: 12) {
            headerBar(t: t)
            interfacesSection(t: t)
            kpiSection(t: t)
            if vm.isScanning || vm.progress.phase == .completed || vm.progress.phase == .cancelled {
                progressBanner(t: t)
            }
            toolbarAndChips(t: t)
            hostsTable(t: t)
            if !vm.toastMessage.isEmpty {
                toastBar
            }
        }
        .padding(16)
        .frame(minWidth: 1020, minHeight: 680)
        .background(bgColor.ignoresSafeArea())
        .preferredColorScheme(vm.theme == .dark ? .dark : .light)
        .sheet(item: $vm.deepScanTarget) { host in
            DeepScanSheet(vm: vm, host: host)
        }
        .sheet(item: $vm.aliasTarget) { host in
            AliasSheet(vm: vm, host: host)
        }
        .sheet(isPresented: $vm.showAboutSheet) {
            AboutSheet(vm: vm)
        }
    }

    // MARK: - Header

    private func headerBar(t: L10n) -> some View {
        HStack(spacing: 12) {
            RadarLogoView(size: 38)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 8) {
                    Text("NetScan Local")
                        .font(.title2.bold())
                    Text("v\(NetScanConstants.appVersion) Native")
                        .font(.caption.bold())
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2)
                        .background(Color.cyan.opacity(0.18))
                        .foregroundColor(.cyan)
                        .clipShape(Capsule())
                }
                HStack(spacing: 6) {
                    Text(t.subtitle)
                        .font(.caption)
                        .foregroundColor(.secondary)
                    Text("•")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    Button(t.createdBy) {
                        vm.showAboutSheet = true
                    }
                    .buttonStyle(.plain)
                    .font(.caption.bold())
                    .foregroundColor(.cyan)
                }
            }

            Spacer()

            HStack(spacing: 10) {
                Toggle(t.scanPorts, isOn: $vm.scanPorts)
                    .toggleStyle(.checkbox)
                    .font(.caption)

                Toggle(t.localMode, isOn: $vm.offlineMode)
                    .toggleStyle(.checkbox)
                    .font(.caption)
                    .help(t.localModeHelp)

                Picker("", selection: $vm.lang) {
                    Text("ES").tag(AppLanguage.es)
                    Text("EN").tag(AppLanguage.en)
                }
                .pickerStyle(.segmented)
                .frame(width: 78)

                Button {
                    vm.theme = vm.theme == .dark ? .light : .dark
                } label: {
                    Image(systemName: vm.theme == .dark ? "sun.max.fill" : "moon.fill")
                }
                .buttonStyle(.bordered)
                .help(vm.theme == .dark ? "Light Mode" : "Dark Mode")

                if vm.isScanning {
                    Button(role: .destructive) {
                        vm.cancelScan()
                    } label: {
                        Label(t.btnCancel, systemImage: "xmark.circle.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.red)
                } else {
                    Button {
                        vm.startScan()
                    } label: {
                        Label(t.btnScan, systemImage: "antenna.radiowaves.left.and.right")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.cyan)
                }
            }
        }
    }

    // MARK: - Network Interfaces & CIDR

    private func interfacesSection(t: L10n) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(t.interfacesTitle)
                    .font(.caption.bold())
                    .foregroundColor(.secondary)
                    .textCase(.uppercase)

                Button {
                    vm.refreshInterfaces()
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.caption)
                }
                .buttonStyle(.plain)
                .foregroundColor(.secondary)
                .help(t.btnRefresh)

                Toggle(t.showVirtual, isOn: $vm.showVirtual)
                    .toggleStyle(.checkbox)
                    .font(.caption)
                    .padding(.leading, 8)

                Spacer()

                HStack(spacing: 6) {
                    Text(t.cidrLabel)
                        .font(.caption.bold())
                        .foregroundColor(.secondary)
                    TextField("192.168.1.0/24", text: $vm.cidrInput)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(.caption, design: .monospaced))
                        .frame(width: 155)
                    Text(t.cidrHint)
                        .font(.caption2)
                        .foregroundColor(.secondary)
                }
            }

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 10) {
                    ForEach(vm.interfaces) { iface in
                        let selected = iface.id == vm.selectedInterface?.id
                        Button {
                            vm.selectInterface(iface)
                        } label: {
                            VStack(alignment: .leading, spacing: 4) {
                                HStack(spacing: 6) {
                                    Text(iface.name)
                                        .font(.system(.subheadline, design: .monospaced).bold())
                                    Text(iface.connType == "Wireless" ? "Wi-Fi" : "LAN")
                                        .font(.caption2.bold())
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background((iface.connType == "Wireless" ? Color.teal : Color.blue).opacity(0.2))
                                        .foregroundColor(iface.connType == "Wireless" ? .teal : .blue)
                                        .clipShape(Capsule())
                                    if iface.isVirtual {
                                        Text("VIRTUAL")
                                            .font(.caption2.bold())
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 2)
                                            .background(Color.secondary.opacity(0.2))
                                            .foregroundColor(.secondary)
                                            .clipShape(Capsule())
                                    }
                                    Spacer(minLength: 4)
                                    if !iface.ssid.isEmpty {
                                        Text(iface.ssid)
                                            .font(.caption2.bold())
                                            .foregroundColor(.teal)
                                            .lineLimit(1)
                                    }
                                }
                                Text("\(iface.ip)/\(iface.prefix)  •  GW: \(iface.gateway.isEmpty ? "—" : iface.gateway)")
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundColor(.secondary)
                                    .lineLimit(1)
                                if !iface.mac.isEmpty {
                                    Text("MAC: \(iface.mac)")
                                        .font(.system(.caption2, design: .monospaced))
                                        .foregroundColor(.secondary.opacity(0.85))
                                        .lineLimit(1)
                                }
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 9)
                            .frame(minWidth: 255, alignment: .leading)
                            .background(surfaceColor)
                            .overlay(
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .stroke(selected ? Color.cyan : borderColor, lineWidth: selected ? 1.6 : 1)
                            )
                            .cornerRadius(10)
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
    }

    // MARK: - KPI Cards (with strictly contained ISP box!)

    private func kpiSection(t: L10n) -> some View {
        HStack(spacing: 10) {
            kpiCard(title: t.kpiHosts, value: vm.hosts.isEmpty && !vm.isScanning ? "—" : "\(vm.hosts.count)")
            kpiCard(title: t.kpiCidr, value: vm.scannedCIDR, mono: true)
            kpiCard(title: t.kpiPorts, value: vm.hosts.isEmpty && !vm.isScanning ? "—" : "\(vm.totalOpenPorts)")
            kpiCard(title: t.kpiTime, value: vm.lastDurationSec.map { String(format: "%.1fs", $0) } ?? "—")
            ispCard(t: t)
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    private func kpiCard(title: String, value: String, mono: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.caption2.bold())
                .foregroundColor(.secondary)
                .textCase(.uppercase)
                .lineLimit(1)
            Text(value)
                .font(mono ? .system(.title3, design: .monospaced).bold() : .title2.bold())
                .lineLimit(1)
                .minimumScaleFactor(0.75)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 13)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(surfaceColor)
        .overlay(RoundedRectangle(cornerRadius: 11, style: .continuous).stroke(borderColor, lineWidth: 1))
        .cornerRadius(11)
        .clipped()
    }

    private func ispCard(t: L10n) -> some View {
        let mainText: String
        let metaText: String
        if vm.offlineMode || vm.isp.isOfflineMode {
            mainText = t.ispPrivacy
            metaText = ""
        } else if vm.isLoadingISP {
            mainText = t.ispDetecting
            metaText = ""
        } else if vm.isp.ok && !vm.isp.isp.isEmpty {
            mainText = vm.isp.isp
            metaText = vm.isp.metaSummary
        } else {
            mainText = t.ispOffline
            metaText = ""
        }
        let fullTooltip = metaText.isEmpty ? mainText : "\(mainText)\n\(metaText)"

        return VStack(alignment: .leading, spacing: 3) {
            Text(t.kpiIsp)
                .font(.caption2.bold())
                .foregroundColor(.secondary)
                .textCase(.uppercase)
                .lineLimit(1)
            Text(mainText)
                .font(.system(.callout).bold())
                .lineLimit(2)
                .truncationMode(.tail)
                .fixedSize(horizontal: false, vertical: true)
            if !metaText.isEmpty {
                Text(metaText)
                    .font(.system(.caption2, design: .monospaced))
                    .foregroundColor(.secondary)
                    .lineLimit(2)
                    .truncationMode(.middle)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 13)
        .padding(.vertical, 10)
        .frame(minWidth: 210, maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(surfaceColor)
        .overlay(RoundedRectangle(cornerRadius: 11, style: .continuous).stroke(borderColor, lineWidth: 1))
        .cornerRadius(11)
        .clipped()
        .help(fullTooltip)
    }

    // MARK: - Progress Banner

    private func progressBanner(t: L10n) -> some View {
        let statusLabel: String
        switch vm.progress.phase {
        case .discovering:
            statusLabel = "\(t.phaseDiscovering) (\(vm.progress.done)/\(vm.progress.total))"
        case .enriching:
            statusLabel = "\(t.phaseEnriching) (\(vm.progress.done)/\(vm.progress.total))"
        case .completed:
            statusLabel = "\(t.phaseCompleted): \(vm.progress.found) • \(String(format: "%.1fs", vm.progress.durationSec))"
        case .cancelled:
            statusLabel = "\(t.phaseCancelled): \(vm.progress.found)"
        case .idle:
            statusLabel = ""
        }

        return VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(statusLabel)
                    .font(.caption.bold())
                if !vm.progress.truncatedNotice.isEmpty {
                    Text("(\(vm.progress.truncatedNotice))")
                        .font(.caption2)
                        .foregroundColor(.orange)
                }
                Spacer()
                Text("\(Int(vm.progress.fraction * 100))%")
                    .font(.system(.caption, design: .monospaced))
                    .foregroundColor(.secondary)
            }
            ProgressView(value: vm.progress.phase == .completed ? 1.0 : vm.progress.fraction)
                .progressViewStyle(.linear)
                .tint(vm.progress.phase == .completed ? .green : .cyan)
        }
        .padding(.horizontal, 13)
        .padding(.vertical, 9)
        .background(surfaceColor)
        .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).stroke(borderColor, lineWidth: 1))
        .cornerRadius(10)
    }

    // MARK: - Toolbar & Filter Chips

    private func toolbarAndChips(t: L10n) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .foregroundColor(.secondary)
                    TextField(t.searchPlaceholder, text: $vm.searchText)
                        .textFieldStyle(.plain)
                    if !vm.searchText.isEmpty {
                        Button {
                            vm.searchText = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .foregroundColor(.secondary)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(surfaceColor)
                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).stroke(borderColor, lineWidth: 1))
                .cornerRadius(8)

                Spacer()

                Button {
                    vm.exportCSV()
                } label: {
                    Label(t.exportCSV, systemImage: "tablecells")
                }
                .disabled(vm.hosts.isEmpty)

                Button {
                    vm.exportJSON()
                } label: {
                    Label(t.exportJSON, systemImage: "curlybraces")
                }
                .disabled(vm.hosts.isEmpty)
            }

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    chipButton(.all, label: "\(t.chipAll) (\(vm.hosts.count))")
                    chipButton(.newOnly, label: t.chipNew)
                    chipButton(.withPorts, label: t.chipPorts)
                    chipButton(.apple, label: t.chipApple)
                    chipButton(.windows, label: t.chipWindows)
                    chipButton(.linux, label: t.chipLinux)
                    chipButton(.router, label: t.chipRouter)
                    chipButton(.printer, label: t.chipPrinter)
                    chipButton(.iot, label: t.chipIoT)
                }
            }
        }
    }

    private func chipButton(_ chip: FilterChip, label: String) -> some View {
        let active = vm.activeFilter == chip
        return Button(label) {
            vm.activeFilter = chip
        }
        .buttonStyle(.plain)
        .font(.caption.bold())
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .background(active ? Color.cyan.opacity(0.22) : surfaceColor)
        .foregroundColor(active ? .cyan : .secondary)
        .overlay(Capsule().stroke(active ? Color.cyan : borderColor, lineWidth: 1))
        .clipShape(Capsule())
    }

    // MARK: - Devices Table

    private func hostsTable(t: L10n) -> some View {
        VStack(spacing: 0) {
            // Table Header
            HStack(spacing: 8) {
                sortableHeader(t.colIP, col: .ip, width: 155)
                sortableHeader(t.colHost, col: .hostname, width: 195)
                sortableHeader(t.colType, col: .deviceType, width: 170)
                sortableHeader(t.colMAC, col: .vendor, width: 175)
                sortableHeader(t.colLatency, col: .latency, width: 72)
                sortableHeader(t.colPorts, col: .ports, width: nil)
                Text(t.colActions)
                    .font(.caption2.bold())
                    .foregroundColor(.secondary)
                    .textCase(.uppercase)
                    .frame(width: 96, alignment: .trailing)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(Color.secondary.opacity(0.08))

            Divider()

            if vm.filteredHosts.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: "network")
                        .font(.largeTitle)
                        .foregroundColor(.secondary.opacity(0.5))
                    Text(vm.hosts.isEmpty ? t.emptyInitial : t.emptyFilter)
                        .font(.subheadline)
                        .foregroundColor(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .padding(40)
            } else {
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(vm.filteredHosts) { host in
                            hostRow(host, t: t)
                            Divider().opacity(0.5)
                        }
                    }
                }
            }
        }
        .background(surfaceColor)
        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(borderColor, lineWidth: 1))
        .cornerRadius(12)
    }

    private func sortableHeader(_ title: String, col: SortColumn, width: CGFloat?) -> some View {
        Button {
            vm.toggleSort(col)
        } label: {
            HStack(spacing: 3) {
                Text(title)
                    .font(.caption2.bold())
                    .textCase(.uppercase)
                if vm.sortColumn == col {
                    Image(systemName: vm.sortAscending ? "chevron.up" : "chevron.down")
                        .font(.system(size: 9, weight: .bold))
                }
            }
            .foregroundColor(vm.sortColumn == col ? .cyan : .secondary)
            .frame(maxWidth: width == nil ? .infinity : width, alignment: .leading)
        }
        .buttonStyle(.plain)
        .frame(width: width, alignment: .leading)
    }

    private func hostRow(_ host: HostResult, t: L10n) -> some View {
        HStack(spacing: 8) {
            // IP + badges
            VStack(alignment: .leading, spacing: 3) {
                Text(host.ip)
                    .font(.system(.callout, design: .monospaced).bold())
                    .textSelection(.enabled)
                HStack(spacing: 4) {
                    if host.isGateway {
                        pillBadge(t.badgeGateway, color: .blue)
                    }
                    if host.isSelf {
                        pillBadge(t.badgeSelf, color: .teal)
                    }
                    if host.isNew {
                        pillBadge(t.badgeNew, color: .orange)
                    }
                }
            }
            .frame(width: 155, alignment: .leading)

            // Hostname / Alias
            VStack(alignment: .leading, spacing: 2) {
                Text(host.displayName)
                    .font(.callout.weight(host.alias.isEmpty ? .regular : .semibold))
                    .lineLimit(1)
                    .truncationMode(.tail)
                if !host.alias.isEmpty && !host.hostname.isEmpty {
                    Text(host.hostname)
                        .font(.caption2)
                        .foregroundColor(.secondary)
                        .lineLimit(1)
                } else if !host.discoveryNote.isEmpty {
                    Text(host.discoveryNote)
                        .font(.caption2)
                        .foregroundColor(.secondary)
                        .lineLimit(1)
                }
            }
            .frame(width: 195, alignment: .leading)

            // Type / OS
            VStack(alignment: .leading, spacing: 2) {
                Text(host.deviceType)
                    .font(.caption.bold())
                    .lineLimit(1)
                Text(host.osName)
                    .font(.caption2)
                    .foregroundColor(.secondary)
                    .lineLimit(1)
            }
            .frame(width: 170, alignment: .leading)

            // MAC / Vendor
            VStack(alignment: .leading, spacing: 2) {
                Text(host.mac.isEmpty ? "—" : host.mac)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .lineLimit(1)
                Text(host.vendor)
                    .font(.caption2)
                    .foregroundColor(.secondary)
                    .lineLimit(1)
            }
            .frame(width: 175, alignment: .leading)

            // Latency
            Text(host.latencyMs.map { String(format: "%.1f ms", $0) } ?? "—")
                .font(.system(.caption, design: .monospaced))
                .foregroundColor(.secondary)
                .frame(width: 72, alignment: .leading)

            // Open Ports
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 4) {
                    if host.openPorts.isEmpty {
                        Text("—")
                            .font(.caption)
                            .foregroundColor(.secondary)
                    } else {
                        ForEach(Array(zip(host.openPorts, host.services)), id: \.0) { port, service in
                            let isWeb = NetScanConstants.webPorts.contains(port)
                            let scheme = NetScanConstants.httpsPorts.contains(port) ? "https" : "http"
                            if isWeb, let url = URL(string: "\(scheme)://\(host.ip):\(port)") {
                                Button {
                                    NSWorkspace.shared.open(url)
                                } label: {
                                    Text(service)
                                        .font(.system(.caption2, design: .monospaced).bold())
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(Color.cyan.opacity(0.16))
                                        .foregroundColor(.cyan)
                                        .cornerRadius(4)
                                }
                                .buttonStyle(.plain)
                                .help("Abrir \(url.absoluteString)")
                            } else {
                                Text(service)
                                    .font(.system(.caption2, design: .monospaced))
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Color.secondary.opacity(0.14))
                                    .cornerRadius(4)
                            }
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            // Row Actions
            HStack(spacing: 6) {
                Button {
                    vm.deepScanTarget = host
                } label: {
                    Image(systemName: "magnifyingglass")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .help(t.deepScanTitle)

                Button {
                    vm.aliasTarget = host
                } label: {
                    Image(systemName: "pencil")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(host.mac.isEmpty)
                .help(t.aliasTitle)

                Button {
                    vm.sendWakeOnLAN(for: host)
                } label: {
                    Image(systemName: "power")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(host.mac.isEmpty)
                .help("Wake-on-LAN")
            }
            .frame(width: 96, alignment: .trailing)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
    }

    private func pillBadge(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.system(size: 9.5, weight: .bold))
            .padding(.horizontal, 5)
            .padding(.vertical, 1.5)
            .background(color.opacity(0.2))
            .foregroundColor(color)
            .clipShape(Capsule())
    }

    private var toastBar: some View {
        HStack(spacing: 8) {
            Image(systemName: vm.toastIsError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                .foregroundColor(vm.toastIsError ? .orange : .green)
            Text(vm.toastMessage)
                .font(.caption.bold())
            Spacer()
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
        .background((vm.toastIsError ? Color.orange : Color.green).opacity(0.15))
        .cornerRadius(8)
    }
}
