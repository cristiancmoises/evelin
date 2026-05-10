// swift-tools-version:5.9
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
import PackageDescription

let package = Package(
    name: "Evelin",
    platforms: [.macOS(.v13), .linux],
    products: [
        .library(name: "Evelin", targets: ["Evelin"]),
        .executable(name: "hello-evelin", targets: ["HelloEvelin"]),
    ],
    targets: [
        .systemLibrary(name: "CEvelin", pkgConfig: "evelin"),
        .target(
            name: "Evelin",
            dependencies: ["CEvelin"]
        ),
        .executableTarget(
            name: "HelloEvelin",
            dependencies: ["Evelin"],
            path: "Examples"
        ),
        .testTarget(name: "EvelinTests", dependencies: ["Evelin"]),
    ]
)
