import XCTest
@testable import AppServices

final class GatewayRequestTests: XCTestCase {
    func testOriginalInitializerFunctionReferenceForwardsConfiguration() throws {
        let factory = URLRequest.init(gateway:url:serviceName:serviceId:token:authenticationType:authenticationKey:authenticationPrefix:proxy:cachePolicy:timeoutInterval:)
        let request = try XCTUnwrap(factory(
            URL(string: "http://localhost:8787")!,
            URL(string: "https://api.example.com/v1/models?limit=2")!,
            "Models", "models", "service-token", .header, "Authorization", "Bearer",
            URL(string: "https://proxy.example.com")!, .reloadIgnoringLocalCacheData, 27
        ))

        XCTAssertEqual(request.url?.absoluteString, "http://localhost:8787/v1/models?limit=2")
        XCTAssertEqual(request.cachePolicy, .reloadIgnoringLocalCacheData)
        XCTAssertEqual(request.timeoutInterval, 27)
        for (header, value) in [
            "x-gateway-service-name": "Models",
            "x-gateway-service-id": "models",
            "x-gateway-service-token": "service-token",
            "x-gateway-service-auth-type": "HEADER",
            "x-gateway-service-auth-key": "Authorization",
            "x-gateway-service-auth-prefix": "Bearer",
            "x-gateway-service-type": "GATEWAY",
            "x-gateway-service-proxy": "proxy.example.com",
            "x-gateway-service-host": "api.example.com",
        ] {
            XCTAssertEqual(request.value(forHTTPHeaderField: header), value, header)
        }
        XCTAssertNil(request.value(forHTTPHeaderField: "x-gateway-app-id"))
        XCTAssertNil(request.value(forHTTPHeaderField: "x-gateway-developer-key"))
    }

    func testDeveloperCredentialsAndLocalGatewayPort() throws {
        let request = try XCTUnwrap(URLRequest(
            gateway: URL(string: "http://localhost:8787")!,
            url: URL(string: "https://api.example.com/v1/models")!,
            serviceName: nil, serviceId: nil, token: nil, authenticationType: .header,
            authenticationKey: "Authorization", authenticationPrefix: "Bearer",
            appId: "one", developerKey: "developer-token"
        ))
        XCTAssertEqual(request.url?.absoluteString, "http://localhost:8787/v1/models")
        XCTAssertEqual(request.value(forHTTPHeaderField: "x-gateway-service-host"), "api.example.com")
        XCTAssertEqual(request.value(forHTTPHeaderField: "x-gateway-app-id"), "one")
        XCTAssertEqual(request.value(forHTTPHeaderField: "x-gateway-developer-key"), "developer-token")
    }

    func testExample() throws {
        let request = try XCTUnwrap(
            URLRequest(
                gateway: URL(string: "https://gateway.netutils.workers.dev")!,
                url: URL(string: "https://api.openai.com/v1/models")!,
                serviceName: nil,
                serviceId: nil,
                token: nil,
                authenticationType: .header,
                authenticationKey: nil,
                authenticationPrefix: nil
            )
        )

        XCTAssertEqual(request.value(forHTTPHeaderField: "x-gateway-service-host"), "api.openai.com")
        XCTAssertEqual(request.url?.host, "gateway.netutils.workers.dev")
    }
}
