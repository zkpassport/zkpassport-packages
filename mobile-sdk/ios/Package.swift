// swift-tools-version:5.9

import PackageDescription

let package = Package(
    name: "ZKPassport",
    defaultLocalization: "en",
    platforms: [.iOS("16.4")],
    products: [
        .library(name: "ZKPassport", targets: ["ZKPassport"]),
        // Reads IDs without a chip by camera. Its own library, because Regula's Document Reader adds about 64 MB
        .library(name: "ZKPassportCameraRead", targets: ["ZKPassportCameraRead"]),
    ],
    dependencies: [
        // The App Clip's prover, at the version the clip uses
        .package(url: "https://github.com/Swoir/Swoir", exact: "1.0.0-3"),
        .package(url: "https://github.com/Swoir/Swoirenberg.git", exact: "1.0.0-3"),
        // Regula's Document Reader 9.11, newer than the ZKPassport app's 9.9: its tilt screen shows the user how to tilt
        .package(url: "https://github.com/regulaforensics/DocumentReader-Swift-Package.git", exact: "9.11.7500"),
        .package(url: "https://github.com/regulaforensics/DocumentReaderFullAuth-Swift-Package.git", exact: "9.11.22081"),
    ],
    targets: [
        // The Rust crate zkpassport-mobile and the Swift generated from it, built by scripts/setup-ios.sh (gitignored)
        .binaryTarget(name: "ZKPassportMobileFFI", path: "Binaries/ZKPassportMobileFFI.xcframework"),
        .target(name: "ZKPassportMobile", dependencies: ["ZKPassportMobileFFI"]),
        // Static-libcrypto OpenSSL, built by scripts/build-openssl-ios.sh (gitignored). Its own names keep it apart
        // from other OpenSSL copies in the app
        .binaryTarget(name: "ZKPassportOpenSSL", path: "Binaries/ZKPassportOpenSSL.xcframework"),
        // The App Clip's chip reader, based on NFCPassportReader (MIT, see its LICENSE)
        .target(
            name: "ZKPassportChipReader",
            dependencies: ["ZKPassportOpenSSL"],
            exclude: ["LICENSE"],
            resources: [.process("Resources")]
        ),
        .testTarget(name: "ZKPassportChipReaderTests", dependencies: ["ZKPassportChipReader", "ZKPassportOpenSSL"]),
        .target(
            name: "ZKPassport",
            dependencies: [
                "ZKPassportMobile",
                "ZKPassportChipReader",
                .product(name: "Swoir", package: "Swoir"),
                .product(name: "Swoirenberg", package: "Swoirenberg"),
            ],
            // The Rust core reads the size of the files it keeps in the app's cache folder
            resources: [.copy("PrivacyInfo.xcprivacy")]
        ),
        .target(
            name: "ZKPassportCameraRead",
            dependencies: [
                "ZKPassport",
                .product(name: "DocumentReader", package: "DocumentReader-Swift-Package"),
                .product(name: "FullAuth", package: "DocumentReaderFullAuth-Swift-Package"),
            ]
        ),
    ]
)
