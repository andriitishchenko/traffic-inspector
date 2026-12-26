// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "InspectorKit",
    platforms: [.macOS(.v15)],
    products: [
        .library(name: "InspectorCore", targets: ["InspectorCore"]),
        .library(name: "InspectorEngine", targets: ["InspectorEngine"]),
        .library(name: "InspectorModules", targets: ["InspectorModules"]),
        .library(name: "InspectorAgent", targets: ["InspectorAgent"]),
        .executable(name: "inspector", targets: ["inspector"]),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-nio.git", from: "2.101.0"),
        .package(url: "https://github.com/apple/swift-nio-ssl.git", from: "2.37.0"),
        .package(url: "https://github.com/apple/swift-nio-http2.git", from: "1.36.0"),
    ],
    targets: [
        // Models, filters, rules, parsers, storage, export. No networking, no UI.
        .target(name: "InspectorCore", linkerSettings: [.linkedLibrary("sqlite3"), .linkedLibrary("z")]),
        // The proxy itself: ingress, TLS, protocol relays, interception pipeline.
        .target(name: "InspectorEngine", dependencies: [
            "InspectorCore",
            .product(name: "NIOCore", package: "swift-nio"),
            .product(name: "NIOPosix", package: "swift-nio"),
            .product(name: "NIOTLS", package: "swift-nio"),
            .product(name: "NIOSSL", package: "swift-nio-ssl"),
            .product(name: "NIOHTTP2", package: "swift-nio-http2"),
            .product(name: "NIOHPACK", package: "swift-nio-http2"),
        ]),
        // Sources beside the web traffic: serial port, Wi-Fi, Bluetooth. Each stands alone; the registry lists them.
        .target(name: "InspectorModules", dependencies: ["InspectorCore"]),
        // Control by AI agents and scripts: the tools, MCP, the socket between the command-line tool and the app.
        .target(name: "InspectorAgent", dependencies: ["InspectorCore", "InspectorEngine", "InspectorModules"]),
        // The command-line tool: MCP server, single calls, and the engine without the app.
        .executableTarget(name: "inspector", dependencies: ["InspectorCore", "InspectorEngine", "InspectorAgent"]),
        .testTarget(name: "InspectorCoreTests", dependencies: ["InspectorCore"]),
        .testTarget(name: "InspectorModulesTests", dependencies: ["InspectorModules"]),
        .testTarget(name: "InspectorAgentTests", dependencies: ["InspectorAgent"]),
        .testTarget(name: "InspectorEngineTests", dependencies: [
            "InspectorEngine",
            .product(name: "NIOEmbedded", package: "swift-nio"),
            .product(name: "NIOHTTP1", package: "swift-nio"),
            .product(name: "NIOHTTP2", package: "swift-nio-http2"),
        ], resources: [.copy("Fixtures")]),
    ],
    swiftLanguageModes: [.v6]
)
