// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "AppServices",
    platforms: [.iOS(.v16), .macOS(.v12), .tvOS(.v15), .watchOS(.v9)],
    products: [.library(name: "AppServices", targets: ["AppServices"])],
    targets: [
        .target(name: "AppServices"),
        .testTarget(name: "AppServicesTests", dependencies: ["AppServices"], resources: [.copy("Fixtures")]),
    ]
)
