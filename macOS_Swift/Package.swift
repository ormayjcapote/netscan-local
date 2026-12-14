// swift-tools-version: 5.8
import PackageDescription

let package = Package(
    name: "NetScanLocal",
    platforms: [
        .macOS(.v12),
    ],
    products: [
        .library(name: "NetScanCore", targets: ["NetScanCore"]),
        .executable(name: "NetScanLocal", targets: ["NetScanLocal"]),
    ],
    targets: [
        .target(
            name: "NetScanCore",
            linkerSettings: [
                .linkedFramework("CoreWLAN"),
                .linkedFramework("Foundation"),
            ]
        ),
        .executableTarget(
            name: "NetScanLocal",
            dependencies: ["NetScanCore"],
            linkerSettings: [
                .linkedFramework("SwiftUI"),
                .linkedFramework("AppKit"),
            ]
        ),
        .testTarget(
            name: "NetScanCoreTests",
            dependencies: ["NetScanCore"]
        ),
    ]
)
