// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "SwiftGateway",
    products: [.library(name: "SwiftGateway", targets: ["SwiftGateway"])],
    dependencies: [.package(url: "https://github.com/twodayslate/app-attest.git", revision: "e8400e697809cb153820c807990048916fc166bf")],
    targets: [
        .target(name: "SwiftGateway", dependencies: [.product(name: "AppAttest", package: "app-attest")]),
        .testTarget(name: "SwiftGatewayTests", dependencies: ["SwiftGateway"], resources: [.copy("Fixtures")]),
    ]
)
