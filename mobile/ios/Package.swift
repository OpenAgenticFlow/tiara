// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "OpenTiaraCompanion",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "OpenTiaraCore",
            targets: ["OpenTiaraCore"]
        ),
    ],
    targets: [
        .target(
            name: "OpenTiaraCore",
            path: "Sources/OpenTiaraCore"
        ),
        .testTarget(
            name: "OpenTiaraCoreTests",
            dependencies: ["OpenTiaraCore"],
            path: "Tests/OpenTiaraCoreTests"
        ),
    ]
)
