import SwiftUI
import AppKit
import NetScanCore

struct DeepScanSheet: View {
    @ObservedObject var vm: ScannerViewModel
    let host: HostResult
    @Environment(\.dismiss) private var dismiss

    @State private var customSpec: String = ""
    @State private var isRunning: Bool = false
    @State private var result: DeepScanResult? = nil

    var body: some View {
        let t = vm.l10n
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(t.deepScanTitle)
                        .font(.headline)
                    Text("\(host.ip) \(host.displayName != "—" ? "(\(host.displayName))" : "")")
                        .font(.system(.subheadline, design: .monospaced))
                        .foregroundColor(.secondary)
                }
                Spacer()
                Button(t.btnClose) { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }

            Divider()

            HStack(spacing: 10) {
                Button {
                    runScan(custom: nil)
                } label: {
                    Label(t.deepScanTop65, systemImage: "dot.radiowaves.left.and.right")
                }
                .buttonStyle(.borderedProminent)
                .disabled(isRunning)

                if isRunning {
                    ProgressView()
                        .controlSize(.small)
                }
            }

            VStack(alignment: .leading, spacing: 6) {
                Text(t.deepScanCustomLabel)
                    .font(.caption)
                    .foregroundColor(.secondary)
                HStack {
                    TextField("22,80,443,8000-8010", text: $customSpec)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(.body, design: .monospaced))
                    Button(t.deepScanRunCustom) {
                        runScan(custom: customSpec)
                    }
                    .disabled(isRunning || customSpec.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }

            if let res = result {
                Divider()
                HStack {
                    Text(vm.lang == .es
                         ? "Analizados \(res.scannedCount) puertos en \(String(format: "%.2f", res.durationSec))s — \(res.openPorts.count) abiertos"
                         : "Scanned \(res.scannedCount) ports in \(String(format: "%.2f", res.durationSec))s — \(res.openPorts.count) open")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    Spacer()
                }

                if res.openPorts.isEmpty {
                    Text(t.deepScanNoPorts)
                        .font(.subheadline)
                        .foregroundColor(.secondary)
                        .padding(.vertical, 8)
                } else {
                    ScrollView {
                        LazyVGrid(columns: [GridItem(.adaptive(minimum: 130), spacing: 8)], alignment: .leading, spacing: 8) {
                            ForEach(Array(zip(res.openPorts, res.services)), id: \.0) { port, service in
                                let isWeb = NetScanConstants.webPorts.contains(port)
                                let scheme = NetScanConstants.httpsPorts.contains(port) ? "https" : "http"
                                if isWeb, let url = URL(string: "\(scheme)://\(host.ip):\(port)") {
                                    Button {
                                        NSWorkspace.shared.open(url)
                                    } label: {
                                        HStack(spacing: 4) {
                                            Image(systemName: "arrow.up.right.square")
                                                .font(.caption2)
                                            Text(service)
                                                .font(.system(.caption, design: .monospaced))
                                                .lineLimit(1)
                                        }
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 5)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                        .background(Color.accentColor.opacity(0.16))
                                        .cornerRadius(6)
                                    }
                                    .buttonStyle(.plain)
                                } else {
                                    Text(service)
                                        .font(.system(.caption, design: .monospaced))
                                        .lineLimit(1)
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 5)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                        .background(Color.secondary.opacity(0.14))
                                        .cornerRadius(6)
                                }
                            }
                        }
                    }
                    .frame(maxHeight: 180)
                }
            }

            Spacer(minLength: 0)
        }
        .padding(20)
        .frame(width: 520, height: 380)
    }

    private func runScan(custom: String?) {
        isRunning = true
        Task {
            let res = await vm.runDeepScan(for: host, customSpec: custom)
            result = res
            isRunning = false
        }
    }
}

struct AliasSheet: View {
    @ObservedObject var vm: ScannerViewModel
    let host: HostResult
    @Environment(\.dismiss) private var dismiss

    @State private var aliasText: String = ""

    var body: some View {
        let t = vm.l10n
        VStack(alignment: .leading, spacing: 14) {
            Text(t.aliasTitle)
                .font(.headline)

            Text("\(host.ip)  •  \(host.mac)")
                .font(.system(.caption, design: .monospaced))
                .foregroundColor(.secondary)

            TextField(t.aliasPlaceholder, text: $aliasText)
                .textFieldStyle(.roundedBorder)

            HStack {
                if !host.alias.isEmpty {
                    Button(t.btnClear, role: .destructive) {
                        vm.saveAlias(for: host, alias: "")
                        dismiss()
                    }
                }
                Spacer()
                Button(t.btnClose) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button(t.btnSave) {
                    vm.saveAlias(for: host, alias: aliasText)
                    dismiss()
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 420)
        .onAppear {
            aliasText = host.alias
        }
    }
}

struct AboutSheet: View {
    @ObservedObject var vm: ScannerViewModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        let t = vm.l10n
        VStack(spacing: 16) {
            RadarLogoView(size: 56)

            VStack(spacing: 4) {
                Text(t.aboutTitle)
                    .font(.title3.bold())
                Text("\(NetScanConstants.author) • \(NetScanConstants.authorEmail)")
                    .font(.caption)
                    .foregroundColor(.secondary)
            }

            Text(t.aboutDesc)
                .font(.subheadline)
                .multilineTextAlignment(.center)
                .foregroundColor(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            HStack(spacing: 10) {
                Button(t.openWebsite) {
                    NSWorkspace.shared.open(NetScanConstants.websiteURL)
                }
                Button(t.openGitHub) {
                    NSWorkspace.shared.open(NetScanConstants.githubURL)
                }
                Button {
                    NSWorkspace.shared.open(NetScanConstants.paypalURL)
                } label: {
                    Label(t.donatePayPal, systemImage: "heart.fill")
                }
                .buttonStyle(.borderedProminent)
                .tint(.orange)
            }

            Button(t.btnClose) { dismiss() }
                .keyboardShortcut(.cancelAction)
        }
        .padding(24)
        .frame(width: 460)
    }
}
