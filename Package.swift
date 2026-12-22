// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "SwiftGateway",
    products: [.library(name: "SwiftGateway", targets: ["SwiftGateway"])],
    dependencies: [.package(url: "https://github.com/twodayslate/app-attest.git", revision: "27bf820fe3c100e4bb0b4c7d1a95b53e6dbf1d23")],
    targets: [
        .target(name: "SwiftGateway", dependencies: [.product(name: "AppAttest", package: "app-attest")]),
        .testTarget(name: "SwiftGatewayTests", dependencies: ["SwiftGateway"], resources: [.copy("Fixtures")]),
    ]
)
