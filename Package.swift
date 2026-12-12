// swift-tools-version: 6.2

//===----------------------------------------------------------------------===//
//
// This source file is part of the irrresolve project.
//
// Copyright (c) 2026 Craig A. Munro
//
// Licensed under the Apache License, Version 2.0.
// See the LICENSE file for details.
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import PackageDescription

let package = Package(
    name: "irrresolve",
    platforms: [.macOS(.v15)],
    products: [.executable(name: "irrresolve", targets: ["IRRResolveExecutable"])],
    dependencies: [
        // CHANGE: Use the sibling checkout until the route-set API has a published tag.
        .package(path: "../swift-irrd-client"),
        .package(url: "https://github.com/RouteObjects/swift-cidr.git", .upToNextMinor(from: "0.11.0")),
        .package(url: "https://github.com/apple/swift-argument-parser.git", from: "1.7.0"),
    ],
    targets: [
        // CHANGE: Keep argument handling testable without importing an executable or exporting a second IRR library.
        .target(
            name: "IRRResolveCLI",
            dependencies: [
                .product(name: "IRRdClient", package: "swift-irrd-client"),
                .product(name: "CIDR", package: "swift-cidr"),
                .product(name: "ArgumentParser", package: "swift-argument-parser"),
            ]
        ),
        .executableTarget(name: "IRRResolveExecutable", dependencies: ["IRRResolveCLI"]),
        .testTarget(
            name: "IRRResolveCLITests",
            dependencies: ["IRRResolveCLI", .product(name: "CIDR", package: "swift-cidr")]
        ),
    ],
    swiftLanguageModes: [.v6]
)
