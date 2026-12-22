// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "SwiftGateway",
    products: [.library(name: "SwiftGateway", targets: ["SwiftGateway"])],
    dependencies: [.package(url: "https://github.com/twodayslate/app-attest.git", revision: "a29db8c8a8a06ec63a74ac73e66a31564d7f5254")],
    targets: [
        .target(name: "SwiftGateway", dependencies: [.product(name: "AppAttest", package: "app-attest")]),
        .testTarget(name: "SwiftGatewayTests", dependencies: ["SwiftGateway"], resources: [.copy("Fixtures")]),
    ]
)
