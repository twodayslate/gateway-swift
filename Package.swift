// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "SwiftGateway",
    products: [.library(name: "SwiftGateway", targets: ["SwiftGateway"])],
    dependencies: [.package(url: "https://github.com/twodayslate/app-attest.git", revision: "7870633ba25ec63239091f6eb96f4da0674dcfc5")],
    targets: [
        .target(name: "SwiftGateway", dependencies: [.product(name: "AppAttest", package: "app-attest")]),
        .testTarget(name: "SwiftGatewayTests", dependencies: ["SwiftGateway"], resources: [.copy("Fixtures")]),
    ]
)
