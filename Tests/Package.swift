// swift-tools-version: 6.2

import PackageDescription

let package = Package(
    name: "UniFiTests",
    platforms: [.macOS(.v13)],
    products: [
        .executable(name: "t_unifi", targets: ["UniFiTests"]),
        .executable(name: "t_unifi_live", targets: ["UniFiLiveTests"]),
    ],
    dependencies: [
        .package(url: "https://github.com/swift-lco/Errors.git", branch: "master"),
        .package(url: "https://github.com/swift-lco/Milieu.git", branch: "master"),
        .package(url: "https://github.com/swift-lco/Difference.git", branch: "master"),
        .package(path: ".."),
    ],
    targets: [
        .executableTarget(
            name: "UniFiTests",
            dependencies: [
                .product(name: "UniFi", package: "UniFi"),
                .product(name: "UniFiPlanning", package: "UniFi"),
                .product(name: "Difference", package: "Difference"),
                .product(name: "Milieu", package: "Milieu"),
                .product(name: "Errors", package: "Errors"),
            ]
        ),
        .executableTarget(
            name: "UniFiLiveTests",
            dependencies: [
                .product(name: "UniFi", package: "UniFi"),
                .product(name: "Milieu", package: "Milieu"),
            ]
        ),
    ],
    swiftLanguageModes: [.v6]
)

for target in package.targets {
    switch target.type {
    case .regular, .executable, .test, .macro:
        var settings = target.swiftSettings ?? []
        settings.append(.treatAllWarnings(as: .error))
        settings.append(.unsafeFlags(["-continue-building-after-errors"]))
        target.swiftSettings = settings
    case .plugin, .system, .binary:
        break
    @unknown default:
        break
    }
}
