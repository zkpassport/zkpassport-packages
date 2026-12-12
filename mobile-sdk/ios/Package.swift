// swift-tools-version:5.9

import PackageDescription

let package = Package(
    name: "ZKPassport",
    platforms: [.iOS("16.4")],
    products: [
        .library(name: "ZKPassport", targets: ["ZKPassport"]),
        // Reads IDs without a chip by camera. Its own library, because Regula's Document Reader adds about 64 MB
        .library(name: "ZKPassportCameraRead", targets: ["ZKPassportCameraRead"]),
    ],
    dependencies: [
        // The App Clip's chip reader and prover, at the versions the clip uses
        .package(path: "../../ios/PassportReader"),
        .package(url: "https://github.com/Swoir/Swoir", exact: "1.0.0-3"),
        .package(url: "https://github.com/Swoir/Swoirenberg.git", exact: "1.0.0-3"),
        // Regula's Document Reader 9.11, newer than the ZKPassport app's 9.9: its tilt screen shows the user how to tilt
        .package(url: "https://github.com/regulaforensics/DocumentReader-Swift-Package.git", exact: "9.11.7500"),
        .package(url: "https://github.com/regulaforensics/DocumentReaderFullAuth-Swift-Package.git", exact: "9.11.22081"),
    ],
    targets: [
        // The Rust crate zkpassport-mobile and the Swift generated from it, built by sdk/scripts/setup-ios.sh (gitignored)
        .binaryTarget(name: "ZKPassportMobileFFI", path: "Binaries/ZKPassportMobileFFI.xcframework"),
        .target(name: "ZKPassportMobile", dependencies: ["ZKPassportMobileFFI"]),
        .target(
            name: "ZKPassport",
            dependencies: [
                "ZKPassportMobile",
                .product(name: "PassportReader", package: "PassportReader"),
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
