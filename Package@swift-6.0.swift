// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "AMSMB2",
    platforms: [
        .iOS(.v13),
        .macOS(.v10_15),
        .macCatalyst(.v13),
        .tvOS(.v14),
        .watchOS(.v6),
        .visionOS(.v1),
    ],
    products: [
        .library(
            name: "AMSMB2",
            type: .dynamic,
            targets: ["AMSMB2"]
        ),
    ],
    dependencies: [],
    targets: [
        // Lokale Abweichung (claudio-app T-1573): AES-GCM/GMAC über CryptoKit
        // für libsmb2, siehe docs/technik/VENDORING.md, AMSMB2.
        .target(
            name: "SMB2Crypto",
            path: "SMB2Crypto"
        ),
        .target(
            name: "libsmb2",
            dependencies: [
                "SMB2Crypto",
            ],
            path: "Dependencies/libsmb2",
            exclude: [
                "lib/CMakeLists.txt",
                "lib/libsmb2.syms",
                "lib/Makefile.am",
                "lib/Makefile.AMIGA",
                "lib/Makefile.AMIGA_AROS",
                "lib/Makefile.AMIGA_OS3",
                "lib/Makefile.PS3_PPU",
                "lib/ps2",
            ],
            sources: [
                "lib",
            ],
            publicHeadersPath: "include",
            cSettings: [
                .headerSearchPath("include"),
                .headerSearchPath("include/apple"),
                .headerSearchPath("include/smb2"),
                .headerSearchPath("lib"),
                .define("_U_", to: "__attribute__((unused))"),
                .define("HAVE_CONFIG_H", to: "1"),
            ],
            linkerSettings: [
            ]
        ),
        .target(
            name: "AMSMB2",
            dependencies: [
                "libsmb2",
            ],
            path: "AMSMB2"
        ),
        // Regression test for the local iCloud Audio Player patch
        // (Vendor/AMSMB2.patch) — see docs/technik/VENDORING.md. Intentionally
        // separate from the upstream AMSMB2Tests/ directory (unwired here;
        // it needs a live SMB server and is out of scope for this guard).
        .testTarget(
            name: "AMSMB2ClampTests",
            dependencies: [
                "AMSMB2",
            ],
            path: "AMSMB2ClampTests"
        ),
        // Lokale Abweichung (claudio-app T-1461): Prüfsummen über die
        // C-Schnittstellen von libsmb2, siehe docs/technik/VENDORING.md, AMSMB2.
        .testTarget(
            name: "LibSMB2DigestTests",
            dependencies: [
                "libsmb2",
            ],
            path: "LibSMB2DigestTests",
            cSettings: [
                .headerSearchPath("../Dependencies/libsmb2/include"),
                .headerSearchPath("../Dependencies/libsmb2/include/apple"),
                .headerSearchPath("../Dependencies/libsmb2/include/smb2"),
                .headerSearchPath("../Dependencies/libsmb2/lib"),
                .define("_U_", to: "__attribute__((unused))"),
                .define("HAVE_CONFIG_H", to: "1"),
            ]
        ),
    ]
)

for target in package.targets {
    let swiftSettings: [SwiftSetting] = [
        .enableUpcomingFeature("ExistentialAny"),
        // Lokale Abweichung (claudio-app), Teil von Vendor/AMSMB2.patch: wie in
        // Package.swift. Unter Swift 6 gilt dieses Manifest, nicht das
        // Basismanifest (ISS-212). Siehe docs/technik/VENDORING.md, AMSMB2.
        .unsafeFlags(["-suppress-warnings"]),
    ]
    target.swiftSettings = swiftSettings
}
