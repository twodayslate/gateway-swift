import XCTest
@testable import AppServices

@available(iOS 16, macOS 12, tvOS 15, watchOS 9, *)
private actor Device: AppAttestService {
    var supported = true
    var generated = 0, attested = 0, asserted = 0
    var hashes: [Data] = []
    func isSupported() -> Bool { supported }
    func disable() { supported = false }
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

private actor MemoryStore: AppAttestKeyStore {
    var keys: [String: AppAttestKey] = [:]
    func load(namespace: String) -> AppAttestKey? { keys[namespace] }
    func save(_ key: AppAttestKey?, namespace: String) { keys[namespace] = key }
}

private actor RequestGate {
    private var isOpen = false
    private var waiter: CheckedContinuation<Void, Never>?
    func wait() async {
        if isOpen { return }
        await withCheckedContinuation { waiter = $0 }
    }
    func open() {
        isOpen = true
        waiter?.resume()
        waiter = nil
    }
}

@available(iOS 16, macOS 12, tvOS 15, watchOS 9, *)
private actor Backend {
    var requests: [URLRequest] = []
    var registered: Set<String> = []
    var expiredReceipts: Set<String> = []
    func expireReceipt(_ keyId: String) { expiredReceipts.insert(keyId) }
    var denyBuild = false
    func setBuildDenied(_ denied: Bool) { denyBuild = denied }
    var challengeIDs: [String: String] = [:]
    var count = 0, gatewayEnrollments = 0, active = 0, maxActive = 0
    var loseEnrollmentResponse = false, failProvision = false, enrollmentUnavailable = false

    func configure(loseResponse: Bool = false, failProvision: Bool = false, enrollmentUnavailable: Bool = false) {
        loseEnrollmentResponse = loseResponse
        self.failProvision = failProvision
        self.enrollmentUnavailable = enrollmentUnavailable
    }
    func recorded() -> [URLRequest] { requests }
    func enrollmentCount() -> Int { gatewayEnrollments }
    func maximumConcurrentSends() -> Int { maxActive }
    func gatewayChallenge(_ keyId: String) -> AppAttestChallenge {
        AppAttestChallenge(challenge: "gateway-challenge", registered: registered.contains(keyId))
    }
    func gatewayEnroll(_ keyId: String) { registered.insert(keyId); gatewayEnrollments += 1 }
    func gatewaySend(_ proof: AppAttestAssertion?) async throws -> String {
        try await sending()
        return try XCTUnwrap(proof).keyId
    }
    private func sending() async throws {
        active += 1
        maxActive = max(maxActive, active)
        defer { active -= 1 }
        try await Task.sleep(nanoseconds: 2_000_000)
    }
    func send(_ request: URLRequest) async throws -> (Data, URLResponse) {
        requests.append(request)
        let url = try XCTUnwrap(request.url)
        let body = try JSONDecoder().decode([String: String].self, from: XCTUnwrap(request.httpBody))
        if url.path.hasSuffix("/device"), request.httpMethod == "DELETE" {
            XCTAssertNotNil(body["installationID"])
            XCTAssertNil(body["keyID"])
            return (Data(#"{"unregistered":true}"#.utf8),
                    try XCTUnwrap(HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)))
        }
        let keyId = try XCTUnwrap(body["keyID"])
        var data = Data(), status = 201
        if url.path.hasSuffix("/app-attest/challenge") {
            count += 1
            let id = UUID().uuidString
            challengeIDs[id] = body["purpose"]
            let challenge = Data("apnw-challenge-\(count)".utf8).base64EncodedString()
                .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
            data = try JSONSerialization.data(withJSONObject: [
                "challengeID": id, "challenge": challenge, "registered": registered.contains(keyId),
                "serviceStatus": expiredReceipts.contains(keyId) ? "receipt_expired" : "ready",
                // The verifier switches to strict after issuing the first challenge.
                "buildPolicyId": denyBuild && count > 1 ? "strict" : "default",
            ])
        } else if url.path.hasSuffix("/app-attest/keys") {
            XCTAssertEqual(challengeIDs[try XCTUnwrap(body["challengeID"])], "attest_key")
            if denyBuild {
                registered.insert(keyId)
                status = 403
                data = Data(#"{"error":{"code":"build_not_allowed","message":"App build not allowed","buildPolicyId":"strict","registered":true}}"#.utf8)
            } else if enrollmentUnavailable {
                enrollmentUnavailable = false
                status = 503
            } else {
                registered.insert(keyId)
                if loseEnrollmentResponse { loseEnrollmentResponse = false; throw URLError(.networkConnectionLost) }
                status = 204
            }
        } else if url.path.hasSuffix("/channel") || url.path.hasSuffix("/inbox") {
            XCTAssertEqual(request.httpMethod, "PUT")
            let inbox = url.path.hasSuffix("/inbox")
            XCTAssertEqual(challengeIDs[try XCTUnwrap(body["challengeID"])], inbox ? "provision_inbox" : "provision_channel")
            XCTAssertTrue(registered.contains(keyId))
            if denyBuild { status = 403 }
            if inbox { data = Data("{\"registered\":true,\"recipientID\":\"\(String(repeating: "a", count: 64))\"}".utf8) }
            try await sending()
            if failProvision { failProvision = false; throw URLError(.networkConnectionLost) }
        } else { XCTFail("Unexpected route \(url.path)") }
        return (data, try XCTUnwrap(HTTPURLResponse(url: url, statusCode: status, httpVersion: nil, headerFields: nil)))
    }
}

@available(iOS 16, macOS 12, tvOS 15, watchOS 9, *)
final class APNWProvisioningClientTests: XCTestCase {
    private let baseURL = URL(string: "https://apnw.example")!
    private var channel: String { Data(repeating: 1, count: 32).base64EncodedString().replacingOccurrences(of: "=", with: "") }
    private var administrator: String { Data(repeating: 2, count: 32).base64EncodedString().replacingOccurrences(of: "=", with: "") }
    private var installationCapability: String { Data(repeating: 3, count: 32).base64EncodedString().replacingOccurrences(of: "=", with: "") }
    private var installationID: String { Data(repeating: 4, count: 32).base64EncodedString().replacingOccurrences(of: "=", with: "") }

    private func identity(_ device: Device, store: MemoryStore = MemoryStore()) throws -> AppAttestIdentity {
        try AppAttestIdentity(appId: "chain_of_custody", scope: "test", service: device, keyStore: store)
    }
    private func client(_ identity: AppAttestIdentity, _ backend: Backend) throws -> APNWProvisioningClient {
        try APNWProvisioningClient(baseURL: baseURL, identity: identity, environment: .development,
                                   transport: { try await backend.send($0) })
    }
    private func gateway(_ backend: Backend) -> AppAttestEndpoint {
        AppAttestEndpoint(id: "https://gateway.example/_gateway/auth", challenge: { keyId, _ in
            await backend.gatewayChallenge(keyId)
        }, attest: { keyId, _, _ in await backend.gatewayEnroll(keyId) })
    }

    func testEnrollsOnceAndBindsAssertionsToCapabilitiesUsingTheWorkerVector() async throws {
        let device = Device(), backend = Backend()
        let client = try client(identity(device), backend)
        _ = try await client.provision(channelCapability: channel, administratorCapability: administrator)
        _ = try await client.provision(channelCapability: channel, administratorCapability: administrator)
        let counts = await device.counts(), requests = await backend.recorded(), hashes = await device.assertionHashes()
        XCTAssertEqual(counts, [1, 1, 2])
        // Node's SHA-256(challenge UTF-8 || provisioningBindingDigest), with 32-byte capabilities 0x01 and 0x02.
        XCTAssertEqual(hashes[0].map { String(format: "%02x", $0) }.joined(), "04440a6dfdb9fffff6fa348df279cbbe6fefe3563ffea385c69346dd18289dd0")
        for request in requests {
            let body = try JSONDecoder().decode([String: String].self, from: XCTUnwrap(request.httpBody))
            let carriesCapabilities = request.url?.path.hasSuffix("/channel") == true || body["purpose"] == "provision_channel"
            XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), carriesCapabilities ? "Bearer \(channel)" : nil)
            XCTAssertEqual(request.value(forHTTPHeaderField: "X-Channel-Admin-Authorization"), carriesCapabilities ? "Bearer \(administrator)" : nil)
        }
    }

    func testPrivateInboxBindsOwnerAndTokenAndReusesEnrollmentForRotation() async throws {
        let device = Device(), backend = Backend()
        let client = try client(identity(device), backend)
        let result = try await client.registerInbox(channelCapability: channel, administratorCapability: administrator,
            installationID: installationID, installationCapability: installationCapability, deviceToken: Data([0xaa, 0xbb, 0xcc, 0xdd]))
        XCTAssertEqual(result.recipientID, String(repeating: "a", count: 64))
        _ = try await client.registerInbox(channelCapability: channel, administratorCapability: administrator,
            installationID: installationID, installationCapability: installationCapability, deviceToken: Data([1, 2, 3, 4]))
        let hashes = await device.assertionHashes(), counts = await device.counts(), requests = await backend.recorded()
        XCTAssertEqual(counts, [1, 1, 2])
        XCTAssertEqual(hashes[0].map { String(format: "%02x", $0) }.joined(), "97ed0b187f12f255674ad6e4da6b348ca7a110ee7f0e24bacf9574b221f90711")
        XCTAssertNotEqual(hashes[0], hashes[1])
        for request in requests {
            let body = try JSONDecoder().decode([String: String].self, from: XCTUnwrap(request.httpBody))
            let carriesCredentials = request.url?.path.hasSuffix("/inbox") == true || body["purpose"] == "provision_inbox"
            XCTAssertEqual(request.value(forHTTPHeaderField: "X-Installation-Authorization"), carriesCredentials ? "Bearer \(installationCapability)" : nil)
            if carriesCredentials {
                XCTAssertEqual(body["installationID"], installationID)
                XCTAssertNotNil(body["deviceToken"])
            } else {
                XCTAssertNil(body["installationID"])
                XCTAssertNil(body["deviceToken"])
            }
        }
    }

    func testPrivateInboxUnregisterUsesOnlyItsInstallationCredential() async throws {
        let device = Device(), backend = Backend()
        await device.disable()
        let client = try client(identity(device), backend)
        try await client.unregisterInbox(channelCapability: channel, installationID: installationID,
                                         installationCapability: installationCapability)
        let requests = await backend.recorded(), counts = await device.counts()
        XCTAssertEqual(requests.count, 1)
        XCTAssertEqual(counts, [0, 0, 0])
        XCTAssertEqual(requests[0].httpMethod, "DELETE")
        XCTAssertEqual(requests[0].value(forHTTPHeaderField: "Authorization"), "Bearer \(channel)")
        XCTAssertEqual(requests[0].value(forHTTPHeaderField: "X-Installation-Authorization"), "Bearer \(installationCapability)")
        XCTAssertNil(requests[0].value(forHTTPHeaderField: "X-Channel-Admin-Authorization"))
    }

    func testInboxUnregistrationWaitsForPendingChallenge() async throws {
        try await assertInboxUnregistrationWaits(pauseDuringChallenge: true, separateClients: false)
    }

    func testInboxUnregistrationWaitsForRegistrationFromAnotherClient() async throws {
        try await assertInboxUnregistrationWaits(pauseDuringChallenge: false, separateClients: true)
    }

    func testCancelledInboxUnregistrationReleasesQueueWithoutSending() async throws {
        try await assertInboxUnregistrationWaits(pauseDuringChallenge: true, separateClients: false, cancelRemoval: true)
    }

    func testFailedInboxUnregistrationReleasesQueue() async throws {
        let device = Device(), backend = Backend()
        let client = try APNWProvisioningClient(baseURL: baseURL, identity: identity(device),
            environment: .development, transport: { request in
                if request.httpMethod == "DELETE" {
                    return (Data(#"{"error":{"code":"unavailable"}}"#.utf8),
                        try XCTUnwrap(HTTPURLResponse(url: XCTUnwrap(request.url), statusCode: 503,
                            httpVersion: nil, headerFields: nil)))
                }
                return try await backend.send(request)
            })
        do {
            try await client.unregisterInbox(channelCapability: channel, installationID: installationID,
                installationCapability: installationCapability)
            XCTFail("Expected unregistration to fail")
        } catch let error as AppAttestError {
            XCTAssertEqual(error, .server(status: 503, code: "unavailable"))
        }
        _ = try await client.registerInbox(channelCapability: channel, administratorCapability: administrator,
            installationID: installationID, installationCapability: installationCapability, deviceToken: Data([1, 2, 3, 4]))
    }

    private func assertInboxUnregistrationWaits(pauseDuringChallenge: Bool, separateClients: Bool,
                                               cancelRemoval: Bool = false) async throws {
        let device = Device(), backend = Backend(), store = MemoryStore(), gate = RequestGate()
        let paused = expectation(description: "Registration suspended")
        let deleteSent = expectation(description: "Unregistration sent")
        let transport: @Sendable (URLRequest) async throws -> (Data, URLResponse) = { request in
            let body = try JSONDecoder().decode([String: String].self, from: XCTUnwrap(request.httpBody))
            let shouldPause = pauseDuringChallenge
                ? body["purpose"] == "provision_inbox"
                : request.url?.path.hasSuffix("/inbox") == true
            if shouldPause {
                paused.fulfill()
                await gate.wait()
            }
            if request.httpMethod == "DELETE" { deleteSent.fulfill() }
            return try await backend.send(request)
        }
        let client = try APNWProvisioningClient(baseURL: baseURL, identity: identity(device, store: store),
            environment: .development, transport: transport)
        let removalClient = separateClients
            ? try APNWProvisioningClient(baseURL: baseURL, identity: identity(device, store: store),
                environment: .development, transport: transport)
            : client
        let channel = self.channel, administrator = self.administrator
        let installationID = self.installationID, installation = installationCapability
        let registration = Task {
            try await client.registerInbox(channelCapability: channel, administratorCapability: administrator,
                installationID: installationID, installationCapability: installation, deviceToken: Data([1, 2, 3, 4]))
        }
        await fulfillment(of: [paused], timeout: 5)
        let removal = Task {
            try await removalClient.unregisterInbox(channelCapability: channel, installationID: installationID,
                installationCapability: installation)
        }
        let result = await XCTWaiter.fulfillment(of: [deleteSent], timeout: 0.1)
        XCTAssertEqual(result, .timedOut, "DELETE must wait until the earlier registration completes")
        if cancelRemoval { removal.cancel() }
        await gate.open()
        _ = try await registration.value
        if cancelRemoval {
            do {
                try await removal.value
                XCTFail("Expected queued unregistration to be cancelled")
            } catch is CancellationError { }
            let requests = await backend.recorded()
            XCTAssertFalse(requests.contains { $0.httpMethod == "DELETE" })
            // A cancelled waiter must release the queue so revocation can be retried.
            try await removalClient.unregisterInbox(channelCapability: channel, installationID: installationID,
                installationCapability: installation)
        } else {
            try await removal.value
        }
        let mutations = await backend.recorded().filter { ["PUT", "DELETE"].contains($0.httpMethod ?? "") }
        XCTAssertEqual(mutations.map(\.httpMethod), ["PUT", "DELETE"])
        XCTAssertEqual(mutations.last?.url?.lastPathComponent, "device")
    }

    func testPrivateInboxRejectsInvalidTokensAndCredentialsBeforeNetworkAccess() async throws {
        let device = Device(), backend = Backend()
        let client = try client(identity(device), backend)
        for token in [Data(), Data(repeating: 0, count: 257)] {
            do {
                _ = try await client.registerInbox(channelCapability: channel, administratorCapability: administrator,
                    installationID: installationID, installationCapability: installationCapability, deviceToken: token)
                XCTFail("Expected invalid token")
            } catch let error as APNWProvisioningError { XCTAssertEqual(error, .invalidDeviceToken) }
        }
        do {
            _ = try await client.registerInbox(channelCapability: channel, administratorCapability: administrator,
                installationID: "bad", installationCapability: installationCapability, deviceToken: Data([1, 2, 3, 4]))
            XCTFail("Expected invalid installation ID")
        } catch let error as APNWProvisioningError { XCTAssertEqual(error, .invalidCapability) }
        let requests = await backend.recorded()
        XCTAssertTrue(requests.isEmpty)
    }

    func testExistingGatewayEnrollmentIsReusedWithoutAttestingAgain() async throws {
        let device = Device(), backend = Backend()
        let identity = try identity(device)
        let key = try await identity.withAssertion(using: gateway(backend), payload: { Data($0.utf8) }, send: { try await backend.gatewaySend($0) })
        let client = try client(identity, backend)
        _ = try await client.provision(channelCapability: channel, administratorCapability: administrator)
        let requests = await backend.recorded(), counts = await device.counts()
        XCTAssertEqual(counts, [1, 1, 2])
        XCTAssertFalse(requests.contains { $0.url?.path.hasSuffix("/app-attest/keys") == true })
        let provision = try XCTUnwrap(requests.last?.httpBody)
        XCTAssertEqual(try JSONDecoder().decode([String: String].self, from: provision)["keyID"], key)
    }

    func testConcurrentServicesSerializeTheirSignedSends() async throws {
        let device = Device(), backend = Backend(), store = MemoryStore()
        let identity = try identity(device, store: store)
        let client = try client(identity, backend)
        let endpoint = gateway(backend), channel = self.channel, administrator = self.administrator
        async let one = identity.withAssertion(using: endpoint, payload: { Data($0.utf8) }, send: { try await backend.gatewaySend($0) })
        async let two = client.provision(channelCapability: channel, administratorCapability: administrator)
        _ = try await (one, two)
        let counts = await device.counts(), concurrency = await backend.maximumConcurrentSends()
        XCTAssertEqual(counts, [1, 1, 2])
        XCTAssertEqual(concurrency, 1)
    }

    func testExpiredAPNWReceiptRetainsSharedIdentityUntilExplicitRenewal() async throws {
        let device = Device(), backend = Backend(), store = MemoryStore()
        let identity = try identity(device, store: store)
        let endpoint = gateway(backend)
        let original = try await identity.withAssertion(using: endpoint, payload: { Data($0.utf8) }, send: { try await backend.gatewaySend($0) })
        await backend.expireReceipt(original)
        let apnw = try client(identity, backend)
        do {
            _ = try await apnw.provision(channelCapability: channel, administratorCapability: administrator)
            XCTFail("Expected an explicit receipt renewal requirement")
        } catch let error as AppAttestError { XCTAssertEqual(error, .enrollmentRenewalRequired) }
        let retained = try await identity.withAssertion(using: endpoint, payload: { Data($0.utf8) }, send: { try await backend.gatewaySend($0) })
        XCTAssertEqual(retained, original)
        let beforeRenewal = await device.counts()
        XCTAssertEqual(beforeRenewal, [1, 1, 2])
        try await identity.resetEnrollment()
        _ = try await apnw.provision(channelCapability: channel, administratorCapability: administrator)
        let relaunched = try self.identity(device, store: store)
        let replacement = try await relaunched.withAssertion(using: endpoint, payload: { Data($0.utf8) }, send: { try await backend.gatewaySend($0) })
        XCTAssertNotEqual(original, replacement)
        let counts = await device.counts(), requests = await backend.recorded(), gatewayEnrollments = await backend.enrollmentCount()
        XCTAssertEqual(counts, [2, 2, 4])
        XCTAssertEqual(requests.filter { $0.url?.path.hasSuffix("/app-attest/keys") == true }.count, 1)
        XCTAssertEqual(gatewayEnrollments, 1)
    }

    func testNestedBuildDenialRetainsEnrollmentAcrossRelaunchAndPolicyChanges() async throws {
        let device = Device(), backend = Backend(), store = MemoryStore()
        await backend.setBuildDenied(true)
        for _ in 0..<3 {
            let apnw = try client(identity(device, store: store), backend)
            do {
                let (_, response) = try await apnw.provision(channelCapability: channel, administratorCapability: administrator)
                XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 403)
            } catch AppAttestError.server(let status, let code) {
                XCTAssertEqual(status, 403)
                XCTAssertEqual(code, "build_not_allowed")
            }
        }
        let counts = await device.counts(), requests = await backend.recorded()
        XCTAssertEqual(counts, [1, 1, 3])
        XCTAssertEqual(requests.filter { $0.url?.path.hasSuffix("/app-attest/keys") == true }.count, 1)

        let persisted = await store.keys.values.first
        XCTAssertEqual(persisted?.registered, true)
        await backend.setBuildDenied(false)
        let updated = try client(identity(device, store: store), backend)
        _ = try await updated.provision(channelCapability: channel, administratorCapability: administrator)
        let recovered = await device.counts()
        XCTAssertEqual(recovered, [1, 1, 4])
    }

    func testLostEnrollmentResponseRetainsItsHardwareKey() async throws {
        let device = Device(), backend = Backend()
        let client = try client(identity(device), backend)
        await backend.configure(loseResponse: true)
        do { _ = try await client.provision(channelCapability: channel, administratorCapability: administrator); XCTFail("Expected network error") }
        catch let error as URLError { XCTAssertEqual(error.code, .networkConnectionLost) }
        _ = try await client.provision(channelCapability: channel, administratorCapability: administrator)
        let counts = await device.counts()
        XCTAssertEqual(counts, [1, 1, 1])
    }

    func testEnrollmentOutageRetainsOriginalChallengeAndProofAcrossRelaunch() async throws {
        let device = Device(), backend = Backend(), store = MemoryStore()
        let first = try client(identity(device, store: store), backend)
        await backend.configure(enrollmentUnavailable: true)
        do {
            _ = try await first.provision(channelCapability: channel, administratorCapability: administrator)
            XCTFail("Expected enrollment to be unavailable")
        } catch AppAttestError.server(let status, _) {
            XCTAssertEqual(status, 503)
        }
        let relaunched = try client(identity(device, store: store), backend)
        _ = try await relaunched.provision(channelCapability: channel, administratorCapability: administrator)
        let requests = await backend.recorded()
        let submissions = try requests.filter { $0.url?.path.hasSuffix("/app-attest/keys") == true }.map {
            try JSONDecoder().decode([String: String].self, from: XCTUnwrap($0.httpBody))
        }
        XCTAssertEqual(submissions.count, 2)
        XCTAssertEqual(submissions.first, submissions.last)
        let counts = await device.counts()
        XCTAssertEqual(counts, [1, 1, 1])
    }

    func testProvisionTransportFailureIsNotRetried() async throws {
        let device = Device(), backend = Backend()
        let client = try client(identity(device), backend)
        await backend.configure(failProvision: true)
        do { _ = try await client.provision(channelCapability: channel, administratorCapability: administrator); XCTFail("Expected network error") }
        catch let error as URLError { XCTAssertEqual(error.code, .networkConnectionLost) }
        let requests = await backend.recorded()
        XCTAssertEqual(requests.filter { $0.url?.path.hasSuffix("/channel") == true }.count, 1)
    }

    func testUnsupportedDeviceFailsBeforeSending() async throws {
        let device = Device(), backend = Backend()
        await device.disable()
        let client = try client(identity(device), backend)
        do { _ = try await client.provision(channelCapability: channel, administratorCapability: administrator); XCTFail("Expected unsupported device") }
        catch let error as AppAttestError { XCTAssertEqual(error, .unsupported) }
        do {
            _ = try await client.registerInbox(channelCapability: channel, administratorCapability: administrator,
                installationID: installationID, installationCapability: installationCapability, deviceToken: Data([1, 2, 3, 4]))
            XCTFail("Expected unsupported device")
        } catch let error as AppAttestError { XCTAssertEqual(error, .unsupported) }
        let requests = await backend.recorded()
        XCTAssertTrue(requests.isEmpty)
    }

    func testInvalidOriginAndCapabilitiesFailBeforeSending() async throws {
        let device = Device(), backend = Backend()
        let identity = try identity(device)
        for url in ["http://apnw.example", "https://user:pass@apnw.example", "https://apnw.example/path", "https://apnw.example?query=yes"] {
            XCTAssertThrowsError(try APNWProvisioningClient(baseURL: URL(string: url)!, identity: identity, environment: .production)) {
                XCTAssertEqual($0 as? APNWProvisioningError, .invalidBaseURL)
            }
        }
        let client = try client(identity, backend)
        for invalid in ["", "bad", channel + "=", String(repeating: "_", count: 43)] {
            do { _ = try await client.provision(channelCapability: invalid, administratorCapability: administrator); XCTFail("Expected invalid capability") }
            catch let error as APNWProvisioningError { XCTAssertEqual(error, .invalidCapability) }
        }
        let requests = await backend.recorded()
        XCTAssertTrue(requests.isEmpty)
    }
}
