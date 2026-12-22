// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "SwiftGateway",
    products: [.library(name: "SwiftGateway", targets: ["SwiftGateway"])],
    targets: [
        .target(name: "SwiftGateway"),
        .testTarget(name: "SwiftGatewayTests", dependencies: ["SwiftGateway"], resources: [.copy("Fixtures")]),
    ]
)
