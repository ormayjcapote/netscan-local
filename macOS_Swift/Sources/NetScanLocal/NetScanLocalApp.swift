import SwiftUI
import AppKit
import Darwin

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        signal(SIGPIPE, SIG_IGN)
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }
}

@main
struct NetScanLocalApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var appDelegate
    @StateObject private var vm = ScannerViewModel()

    var body: some Scene {
        WindowGroup("NetScan Local") {
            ContentView(vm: vm)
        }
        .commands {
            CommandGroup(replacing: .appInfo) {
                Button("Acerca de NetScan Local") {
                    vm.showAboutSheet = true
                }
            }
            CommandMenu("Escaneo") {
                Button(vm.l10n.btnScan) {
                    vm.startScan()
                }
                .keyboardShortcut("r", modifiers: .command)
                .disabled(vm.isScanning)

                Button(vm.l10n.btnCancel) {
                    vm.cancelScan()
                }
                .keyboardShortcut(".", modifiers: .command)
                .disabled(!vm.isScanning)

                Divider()

                Button(vm.l10n.exportCSV) {
                    vm.exportCSV()
                }
                .keyboardShortcut("e", modifiers: [.command, .shift])
                .disabled(vm.hosts.isEmpty)

                Button(vm.l10n.exportJSON) {
                    vm.exportJSON()
                }
                .disabled(vm.hosts.isEmpty)
            }
        }
    }
}
