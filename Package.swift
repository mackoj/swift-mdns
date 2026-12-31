// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "swift-mdns",
    platforms: [
        .macOS(.v13),
        .iOS(.v16),
        .tvOS(.v16),
        .watchOS(.v9),
        .visionOS(.v1),
    ],
    products: [
        // The mDNS (RFC 6762) and DNS-SD (RFC 6763) messages, and the answers to them. Pure Swift, no I/O.
        .library(name: "MDNS", targets: ["MDNS"]),
        // A responder and browser on SwiftNIO sockets.
        .library(name: "MDNSNIO", targets: ["MDNSNIO"]),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-nio", from: "2.106.0")
    ],
    targets: [
        .target(name: "MDNS", swiftSettings: strictSettings),
        .target(
            name: "MDNSNIO",
            dependencies: [
                "MDNS",
                .product(name: "NIOCore", package: "swift-nio"),
                .product(name: "NIOPosix", package: "swift-nio"),
            ],
            swiftSettings: strictSettings
        ),
        .testTarget(name: "MDNSTests", dependencies: ["MDNS"], swiftSettings: strictSettings),
        .testTarget(name: "MDNSNIOTests", dependencies: ["MDNS", "MDNSNIO"], swiftSettings: strictSettings),
    ],
    swiftLanguageModes: [.v6]
)

var strictSettings: [SwiftSetting] {
    [
        .strictMemorySafety(),
        .enableUpcomingFeature("ExistentialAny"),
        .enableUpcomingFeature("InternalImportsByDefault"),
        .enableUpcomingFeature("MemberImportVisibility"),
        .treatAllWarnings(as: .error),
    ]
}
