// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "SwiftGateway",
    platforms: [.iOS(.v16), .macOS(.v12), .tvOS(.v15), .watchOS(.v9)],
    products: [.library(name: "SwiftGateway", targets: ["SwiftGateway"])],
    targets: [
        .target(name: "SwiftGateway"),
        .testTarget(name: "SwiftGatewayTests", dependencies: ["SwiftGateway"], resources: [.copy("Fixtures")]),
    ]
)
