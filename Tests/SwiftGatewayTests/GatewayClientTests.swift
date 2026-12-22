import XCTest
import CryptoKit
@testable import SwiftGateway

private final class StreamingURLProtocol: URLProtocol {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1",
                                       headerFields: ["Content-Type": "text/event-stream"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        let key = request.value(forHTTPHeaderField: "x-gateway-developer-key") ?? "missing"
        client?.urlProtocol(self, didLoad: Data("data: \(key)\n\n".utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

@available(iOS 15, macOS 12, tvOS 15, watchOS 9, *)
private actor TestAppAttestService: AppAttestService {
    var supported: Bool
    var generated = 0
    var attested = 0
    var asserted = 0
    var hashes: [Data] = []
    init(supported: Bool = true) { self.supported = supported }
    func isSupported() -> Bool { supported }
    func generateKey() -> String {
        generated += 1
        return Data(repeating: UInt8(generated), count: 32).base64EncodedString()
    }
    func attestKey(_ keyId: String, clientDataHash: Data) -> Data {
        attested += 1
        return Data("attestation".utf8)
    }
    func generateAssertion(_ keyId: String, clientDataHash: Data) -> Data {
        asserted += 1
        hashes.append(clientDataHash)
        return Data("assertion".utf8)
    }
    func counts() -> [Int] { [generated, attested, asserted] }
    func assertionHashes() -> [Data] { hashes }
}

private actor TestKeyStore: AppAttestKeyStore {
    var keys: [String: AppAttestKey] = [:]
    func load(namespace: String) -> AppAttestKey? { keys[namespace] }
    func save(_ key: AppAttestKey?, namespace: String) { keys[namespace] = key }
}

@available(iOS 15, macOS 12, tvOS 15, watchOS 9, *)
private actor TestGatewayTransport {
    var requests: [URLRequest] = []
    var registeredKeys: Set<String> = []
    var loseEnrollmentResponse = false
    var failChallenges = false
    var denyBuild = false
    func setBuildDenied(_ denied: Bool) { denyBuild = denied }
    var count = 0
    var activeProxyRequests = 0
    var maxActiveProxyRequests = 0

    func setLoseEnrollmentResponse() { loseEnrollmentResponse = true }
    func setFailChallenges() { failChallenges = true }
    func resetServerKeys() { registeredKeys = [] }
    func recorded() -> [URLRequest] { requests }
    func maxConcurrentRequests() -> Int { maxActiveProxyRequests }

    func send(_ request: URLRequest) async throws -> (Data, URLResponse) {
        requests.append(request)
        let url = try XCTUnwrap(request.url)
        var data = Data()
        var status = 200
        if url.path == "/_gateway/auth/challenge" {
            if failChallenges { throw URLError(.notConnectedToInternet) }
            let body = try JSONDecoder().decode([String: String].self, from: XCTUnwrap(request.httpBody))
            count += 1
            data = try JSONSerialization.data(withJSONObject: [
                "challenge": "challenge-\(count)", "registered": registeredKeys.contains(body["keyId"]!),
                // The verifier switches to strict after issuing the first challenge.
                "buildPolicyId": denyBuild && count > 1 ? "strict" : "default",
            ])
        } else if url.path == "/_gateway/auth/attest" {
            let body = try JSONDecoder().decode([String: String].self, from: XCTUnwrap(request.httpBody))
            registeredKeys.insert(body["keyId"]!)
            if denyBuild {
                status = 403
                data = Data(#"{"error":"Authentication rejected","code":"build_not_allowed","buildPolicyId":"strict","registered":true}"#.utf8)
            } else {
                registeredKeys.insert(body["keyId"]!)
                if loseEnrollmentResponse {
                    loseEnrollmentResponse = false
                    throw URLError(.networkConnectionLost)
                }
                status = 204
            }
        } else {
            if denyBuild { status = 403 }
            activeProxyRequests += 1
            maxActiveProxyRequests = max(maxActiveProxyRequests, activeProxyRequests)
            await Task.yield()
            activeProxyRequests -= 1
            data = Data("proxied".utf8)
        }
        return (data, try XCTUnwrap(HTTPURLResponse(url: url, statusCode: status, httpVersion: nil, headerFields: nil)))
    }
}

@available(iOS 15, macOS 12, tvOS 15, watchOS 9, *)
final class GatewayClientTests: XCTestCase {
    private let gateway = URL(string: "https://gateway.example")!

    private func request() -> URLRequest {
        var request = URLRequest(url: URL(string: "https://gateway.example/ai/chat?model=test")!)
        request.httpMethod = "POST"
        request.httpBody = Data("{\"message\":\"hello\"}".utf8)
        request.setValue("api.example.com", forHTTPHeaderField: "x-gateway-service-host")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        return request
    }

    private func client(service: TestAppAttestService, transport: TestGatewayTransport,
                        store: TestKeyStore = TestKeyStore(), authentication: GatewayAuthentication = .appAttest,
                        failurePolicy: GatewayAuthenticationFailurePolicy = .fail, appId: String = "one") throws -> GatewayClient {
        try GatewayClient(gateway: gateway, appId: appId, authentication: authentication, failurePolicy: failurePolicy,
                          identity: AppAttestIdentity(appId: appId, scope: "test", service: service, keyStore: store), transport: { try await transport.send($0) })
    }

    func testDeveloperKeyAuthenticationDoesNotEnroll() async throws {
        let service = TestAppAttestService()
        let transport = TestGatewayTransport()
        let client = try client(service: service, transport: transport, authentication: .developerKey("developer-token"))
        _ = try await client.data(for: request())
        let requests = await transport.recorded()
        XCTAssertEqual(requests.count, 1)
        XCTAssertEqual(requests[0].value(forHTTPHeaderField: "x-gateway-app-id"), "one")
        XCTAssertEqual(requests[0].value(forHTTPHeaderField: "x-gateway-developer-key"), "developer-token")
        let counts = await service.counts()
        XCTAssertEqual(counts, [0, 0, 0])
    }

    func testEnrollsOnceAndSignsEveryRequestWithoutChangingBody() async throws {
        let service = TestAppAttestService()
        let transport = TestGatewayTransport()
        let client = try client(service: service, transport: transport)
        _ = try await client.data(for: request())
        _ = try await client.data(for: request())
        let counts = await service.counts()
        XCTAssertEqual(counts, [1, 1, 2])
        let requests = await transport.recorded()
        let proxied = requests.filter { $0.url?.path == "/ai/chat" }
        XCTAssertEqual(proxied.count, 2)
        XCTAssertEqual(proxied[0].httpBody, request().httpBody)
        XCTAssertEqual(proxied[0].value(forHTTPHeaderField: "x-gateway-app-attest-assertion"), Data("assertion".utf8).base64EncodedString())
        let hashes = await service.assertionHashes()
        let challenge = try XCTUnwrap(proxied[0].value(forHTTPHeaderField: "x-gateway-app-attest-challenge"))
        XCTAssertEqual(hashes[0], Data(SHA256.hash(data: try GatewayRequestPayload.data(for: proxied[0], appId: "one", challenge: challenge))))
    }

    func testObservationFallbackSendsUnsignedOnUnsupportedDevice() async throws {
        let service = TestAppAttestService(supported: false)
        let transport = TestGatewayTransport()
        let client = try client(service: service, transport: transport, failurePolicy: .allowUnauthenticated)
        _ = try await client.data(for: request())
        let requests = await transport.recorded()
        XCTAssertEqual(requests.count, 1)
        XCTAssertNil(requests[0].value(forHTTPHeaderField: "x-gateway-app-attest-assertion"))
        XCTAssertEqual(requests[0].value(forHTTPHeaderField: "x-gateway-app-id"), "one")
    }

    func testRequiredAuthenticationFailsOnUnsupportedDevice() async throws {
        let transport = TestGatewayTransport()
        let client = try client(service: TestAppAttestService(supported: false), transport: transport)
        do {
            _ = try await client.data(for: request())
            XCTFail("Expected unsupported-device error")
        } catch {
            XCTAssertEqual(error as? GatewayAuthenticationError, .appAttestUnsupported)
        }
        let requests = await transport.recorded()
        XCTAssertTrue(requests.isEmpty)
    }

    func testObservationFallbackHandlesAttestationNetworkFailure() async throws {
        let transport = TestGatewayTransport()
        await transport.setFailChallenges()
        let client = try client(service: TestAppAttestService(), transport: transport, failurePolicy: .allowUnauthenticated)
        let (data, _) = try await client.data(for: request())
        XCTAssertEqual(data, Data("proxied".utf8))
    }

    func testDeniedBuildRetainsEnrollmentAcrossLaunchesAndPolicyChanges() async throws {
        let service = TestAppAttestService(), transport = TestGatewayTransport(), store = TestKeyStore()
        await transport.setBuildDenied(true)
        for _ in 0..<3 {
            let gateway = try client(service: service, transport: transport, store: store)
            do {
                let (_, response) = try await gateway.data(for: request())
                XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 403)
            } catch GatewayAuthenticationError.server(let status, let code) {
                XCTAssertEqual(status, 403)
                XCTAssertEqual(code, "build_not_allowed")
            }
        }
        let counts = await service.counts(), requests = await transport.recorded()
        XCTAssertEqual(counts, [1, 1, 3])
        XCTAssertEqual(requests.filter { $0.url?.path == "/_gateway/auth/attest" }.count, 1)

        let persisted = await store.keys.values.first
        XCTAssertEqual(persisted?.registered, true)
        await transport.setBuildDenied(false)
        let gateway = try client(service: service, transport: transport, store: store)
        _ = try await gateway.data(for: request())
        let updated = await service.counts()
        XCTAssertEqual(updated, [1, 1, 4])
    }

    func testLostEnrollmentResponseDoesNotGenerateAnotherKey() async throws {
        let service = TestAppAttestService()
        let transport = TestGatewayTransport()
        await transport.setLoseEnrollmentResponse()
        let client = try client(service: service, transport: transport)
        do {
            _ = try await client.data(for: request())
            XCTFail("Expected interrupted enrollment")
        } catch {}
        _ = try await client.data(for: request())
        let counts = await service.counts()
        XCTAssertEqual(counts, [1, 1, 1])
    }

    func testMissingServerKeyReenrolls() async throws {
        let service = TestAppAttestService()
        let transport = TestGatewayTransport()
        let client = try client(service: service, transport: transport)
        _ = try await client.data(for: request())
        await transport.resetServerKeys()
        _ = try await client.data(for: request())
        let counts = await service.counts()
        XCTAssertEqual(counts, [2, 2, 2])
    }

    func testCredentialsCannotBeSentOutsideGatewayOrigin() async throws {
        let transport = TestGatewayTransport()
        let client = try client(service: TestAppAttestService(), transport: transport, authentication: .developerKey("secret"))
        do {
            _ = try await client.data(for: URLRequest(url: URL(string: "https://other.example/ai")!))
            XCTFail("Expected origin validation")
        } catch {
            XCTAssertEqual(error as? GatewayAuthenticationError, .requestOutsideGateway)
        }
        let requests = await transport.recorded()
        XCTAssertTrue(requests.isEmpty)
    }

    func testConcurrentClientsSharingAKeySerializeTransmission() async throws {
        let service = TestAppAttestService()
        let transport = TestGatewayTransport()
        let store = TestKeyStore()
        let first = try client(service: service, transport: transport, store: store)
        let second = try client(service: service, transport: transport, store: store)
        let firstRequest = request()
        let secondRequest = request()
        async let one = first.data(for: firstRequest)
        async let two = second.data(for: secondRequest)
        _ = try await (one, two)
        let counts = await service.counts()
        XCTAssertEqual(counts, [1, 1, 2])
        let concurrency = await transport.maxConcurrentRequests()
        XCTAssertEqual(concurrency, 1)
    }

    func testExplicitIdentitySharesOneEnrollmentAcrossOrigins() async throws {
        let service = TestAppAttestService()
        let transport = TestGatewayTransport()
        let identity = try AppAttestIdentity(appId: "one", scope: "shared-production", service: service, keyStore: TestKeyStore())
        let first = try GatewayClient(gateway: gateway, appId: "one", authentication: .appAttest, failurePolicy: .fail,
                                      identity: identity, transport: { try await transport.send($0) })
        let otherOrigin = URL(string: "https://other-service.example")!
        let second = try GatewayClient(gateway: otherOrigin, appId: "one", authentication: .appAttest, failurePolicy: .fail,
                                       identity: identity, transport: { try await transport.send($0) })
        let firstRequest = request()
        var secondRequest = request()
        secondRequest.url = URL(string: "https://other-service.example/ai/chat?model=test")!
        let otherRequest = secondRequest
        async let one = first.data(for: firstRequest)
        async let two = second.data(for: otherRequest)
        _ = try await (one, two)
        let counts = await service.counts(), concurrency = await transport.maxConcurrentRequests()
        XCTAssertEqual(counts, [1, 1, 2])
        XCTAssertEqual(concurrency, 1)
        let proxied = await transport.recorded().filter { $0.url?.path == "/ai/chat" }
        XCTAssertEqual(Set(proxied.compactMap { $0.value(forHTTPHeaderField: "x-gateway-app-attest-key-id") }).count, 1)
        XCTAssertEqual(Set(proxied.compactMap { $0.url?.host }), ["gateway.example", "other-service.example"])
    }

    func testSharedIdentityMustMatchTheClientApp() throws {
        let identity = try AppAttestIdentity(appId: "two", scope: "production", service: TestAppAttestService(), keyStore: TestKeyStore())
        XCTAssertThrowsError(try GatewayClient(gateway: gateway, appId: "one", identity: identity)) {
            XCTAssertEqual($0 as? GatewayAuthenticationError, .identityAppIdMismatch)
        }
    }

    func testCanonicalPayloadMatchesWorkerVector() throws {
        struct Fixture: Decodable {
            let appId: String, challenge: String, url: URL, method: String, headers: [String: String], body: String, payloadHash: String
        }
        let url = try XCTUnwrap(Bundle.module.url(forResource: "request-signing", withExtension: "json", subdirectory: "Fixtures"))
        let fixture = try JSONDecoder().decode(Fixture.self, from: Data(contentsOf: url))
        var request = URLRequest(url: fixture.url)
        request.httpMethod = fixture.method
        request.allHTTPHeaderFields = fixture.headers
        request.httpBody = Data(fixture.body.utf8)
        let payload = try GatewayRequestPayload.data(for: request, appId: fixture.appId, challenge: fixture.challenge)
        let hash = SHA256.hash(data: payload).map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(hash, fixture.payloadHash)
    }

    func testCanonicalRequestTargetsMatchWorkerVectors() throws {
        struct Fixture: Decodable {
            let appId: String, challenge: String, method: String, headers: [String: String], body: String
        }
        struct TargetFixture: Decodable {
            let name: String, url: URL, target: String, payloadHash: String
        }
        let fixtureURL = try XCTUnwrap(Bundle.module.url(forResource: "request-signing", withExtension: "json", subdirectory: "Fixtures"))
        let fixture = try JSONDecoder().decode(Fixture.self, from: Data(contentsOf: fixtureURL))
        let targetsURL = try XCTUnwrap(Bundle.module.url(forResource: "request-targets", withExtension: "json", subdirectory: "Fixtures"))
        let targets = try JSONDecoder().decode([TargetFixture].self, from: Data(contentsOf: targetsURL))
        for target in targets {
            var request = URLRequest(url: target.url)
            request.httpMethod = fixture.method
            request.allHTTPHeaderFields = fixture.headers
            request.httpBody = Data(fixture.body.utf8)
            let payload = try GatewayRequestPayload.data(for: request, appId: fixture.appId, challenge: fixture.challenge)
            XCTAssertEqual(String(decoding: payload, as: UTF8.self).components(separatedBy: "\n")[4], target.target, target.name)
            let hash = SHA256.hash(data: payload).map { String(format: "%02x", $0) }.joined()
            XCTAssertEqual(hash, target.payloadHash, target.name)
        }
    }

    func testMissingContentTypeIsSetBeforeSigning() async throws {
        let transport = TestGatewayTransport()
        let client = try client(service: TestAppAttestService(), transport: transport)
        var unsigned = request()
        unsigned.setValue(nil, forHTTPHeaderField: "Content-Type")
        _ = try await client.data(for: unsigned)
        let requests = await transport.recorded()
        let proxied = try XCTUnwrap(requests.last)
        XCTAssertEqual(proxied.value(forHTTPHeaderField: "Content-Type"), "application/octet-stream")
    }

    func testAppEnrollmentIsIsolatedEvenWithSharedKeyStore() async throws {
        let service = TestAppAttestService()
        let transport = TestGatewayTransport()
        let store = TestKeyStore()
        let one = try client(service: service, transport: transport, store: store)
        let two = try client(service: service, transport: transport, store: store, appId: "two")
        _ = try await one.data(for: request())
        _ = try await two.data(for: request())
        let counts = await service.counts()
        XCTAssertEqual(counts, [2, 2, 2])
        let requests = await transport.recorded().filter { $0.url?.path == "/ai/chat" }
        XCTAssertEqual(requests.map { $0.value(forHTTPHeaderField: "x-gateway-app-id") }, ["one", "two"])
        XCTAssertNotEqual(requests[0].value(forHTTPHeaderField: "x-gateway-app-attest-key-id"),
                          requests[1].value(forHTTPHeaderField: "x-gateway-app-attest-key-id"))
    }

    func testStreamingResponseUsesAuthenticatedTransport() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [StreamingURLProtocol.self]
        let session = URLSession(configuration: configuration)
        defer { session.invalidateAndCancel() }
        let client = try GatewayClient(gateway: gateway, appId: "one", authentication: .developerKey("stream-test-key"), session: session)
        let (bytes, response) = try await client.bytes(for: request())
        XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 200)
        var lines: [String] = []
        for try await line in bytes.lines { lines.append(line) }
        XCTAssertTrue(lines.contains("data: stream-test-key"))
    }
}
