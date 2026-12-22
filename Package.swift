// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "SwiftGateway",
    products: [.library(name: "SwiftGateway", targets: ["SwiftGateway"])],
    dependencies: [.package(url: "https://github.com/twodayslate/app-attest.git", revision: "b684dcbc19d9a0c6827bfedfa07c3bd6b71d62c9")],
    targets: [
        .target(name: "SwiftGateway", dependencies: [.product(name: "AppAttest", package: "app-attest")]),
        .testTarget(name: "SwiftGatewayTests", dependencies: ["SwiftGateway"], resources: [.copy("Fixtures")]),
    ]
)
