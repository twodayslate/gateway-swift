import XCTest
import CryptoKit
@testable import SwiftGateway

@available(iOS 16, macOS 12, tvOS 15, watchOS 9, *)
private actor Device: AppAttestService {
    var supported = true
    var generated = 0, attested = 0, asserted = 0
    var invalidNextAssertion = false
    var invalidNextAttestation = false
    var hashes: [Data] = []
    func isSupported() -> Bool { supported }
    func setSupported(_ value: Bool) { supported = value }
    func invalidateNextAssertion() { invalidNextAssertion = true }
    func invalidateNextAttestation() { invalidNextAttestation = true }
    func generateKey() -> String {
        generated += 1
        return Data(repeating: UInt8(generated), count: 32).base64EncodedString()
    }
    func attestKey(_ keyId: String, clientDataHash: Data) throws -> Data {
        attested += 1
        if invalidNextAttestation { invalidNextAttestation = false; throw AppAttestError.invalidKey }
        return Data("attestation".utf8)
    }
    func generateAssertion(_ keyId: String, clientDataHash: Data) throws -> Data {
        asserted += 1
        if invalidNextAssertion { invalidNextAssertion = false; throw AppAttestError.invalidKey }
        hashes.append(clientDataHash)
        return Data("assertion".utf8)
    }
    func counts() -> [Int] { [generated, attested, asserted] }
    func assertionHashes() -> [Data] { hashes }
}

private actor MemoryStore: AppAttestKeyStore {
    var keys: [String: AppAttestKey] = [:]
    func roundTrip() throws {
        keys = try JSONDecoder().decode([String: AppAttestKey].self, from: JSONEncoder().encode(keys))
    }
    func load(namespace: String) -> AppAttestKey? { keys[namespace] }
    func save(_ key: AppAttestKey?, namespace: String) { keys[namespace] = key }

}

@available(iOS 16, macOS 12, tvOS 15, watchOS 9, *)
private actor Backend {
    var registered: Set<String> = []
    var challenges: [String: String] = [:]
    var challengeIDs: [String: String] = [:]
    var enrollments: [String] = []
    var count = 0
    var buildPolicyId: String?
    var denyBuild = false
    func setPolicy(_ id: String?, deny: Bool) {
        buildPolicyId = id
        denyBuild = deny
    }
    var failBeforeEnrollment = false
    var loseEnrollmentResponse = false
    var rejectCommittedEnrollment = false
    var active = 0, maxActive = 0, sendCount = 0
    var failSend = false

    func challenge(keyId: String, purpose: AppAttestChallengePurpose, audience: String) -> AppAttestChallenge {
        count += 1
        let value = "\(audience)-\(count)"
        challenges[value] = "\(audience):\(keyId):\(purpose.rawValue)"
        challengeIDs[value] = "id-\(count)"
        return AppAttestChallenge(challenge: value, registered: registered.contains(keyId), id: "id-\(count)",
                                  buildPolicyId: purpose == .attestation ? buildPolicyId : nil)
    }
    func attest(keyId: String, challenge: AppAttestChallenge, audience: String) throws {
        enrollments.append(audience)
        if failBeforeEnrollment { failBeforeEnrollment = false; throw URLError(.notConnectedToInternet) }
        guard challenges[challenge.challenge] == "\(audience):\(keyId):attestation",
              challengeIDs[challenge.challenge] == challenge.id else {
            throw AppAttestError.server(status: 401, code: "invalid_challenge")
        }
        registered.insert(keyId)
        if denyBuild {
            challenges[challenge.challenge] = nil
            throw AppAttestBuildRejection(buildPolicyId: buildPolicyId, registered: true)
        }
        if rejectCommittedEnrollment { rejectCommittedEnrollment = false; throw AppAttestError.server(status: 401, code: "invalid_challenge") }
        if loseEnrollmentResponse { loseEnrollmentResponse = false; throw URLError(.networkConnectionLost) }
    }
    func send(_ proof: AppAttestAssertion?) async throws -> String {
        if let proof { XCTAssertEqual(proof.challengeId, challengeIDs[proof.challenge]) }
        if denyBuild { throw AppAttestError.server(status: 403, code: "build_not_allowed") }
        sendCount += 1
        active += 1
        maxActive = max(maxActive, active)
        do { try await Task.sleep(nanoseconds: 2_000_000) }
        catch { active -= 1; throw error }
        active -= 1
        if failSend { failSend = false; throw URLError(.networkConnectionLost) }
        return proof?.keyId ?? "unsigned"
    }
    func configure(failBefore: Bool = false, loseResponse: Bool = false, failSend: Bool = false, rejectCommitted: Bool = false) {
        failBeforeEnrollment = failBefore
        loseEnrollmentResponse = loseResponse
        self.failSend = failSend
        rejectCommittedEnrollment = rejectCommitted
    }
    func reset() { registered = [] }
    func expireChallenges() { challenges = [:]; challengeIDs = [:] }
    func enrolledAudiences() -> [String] { enrollments }
    func maximumConcurrentSends() -> Int { maxActive }
    func sends() -> Int { sendCount }
}

@available(iOS 16, macOS 12, tvOS 15, watchOS 9, *)
final class AppAttestIdentityTests: XCTestCase {
    private func endpoint(_ backend: Backend, _ audience: String) -> AppAttestEndpoint {
        AppAttestEndpoint(id: "https://\(audience).example/auth", challenge: { keyId, purpose in
            await backend.challenge(keyId: keyId, purpose: purpose, audience: audience)
        }, attest: { keyId, challenge, _ in
            try await backend.attest(keyId: keyId, challenge: challenge, audience: audience)
        })
    }
    private func send(_ identity: AppAttestIdentity, _ endpoint: AppAttestEndpoint, _ backend: Backend,
                      policy: AppAttestFailurePolicy = .fail) async throws -> String {
        try await identity.withAssertion(using: endpoint, failurePolicy: policy,
                                        payload: { Data("test-v1\n\($0)".utf8) },
                                        send: { try await backend.send($0) })
    }

    func testDeniedEnrollmentRetainsOneKeyAcrossRelaunchAudiencesAndPolicyChanges() async throws {
        for firstAudience in ["gateway", "apnw"] {
            let device = Device(), backend = Backend(), store = MemoryStore()
            func client() throws -> AppAttestIdentity {
                try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: store)
            }
            await backend.setPolicy("strict", deny: true)
            for audience in [firstAudience, "gateway", "apnw", firstAudience] {
                do {
                    _ = try await send(client(), endpoint(backend, audience), backend)
                    XCTFail("Denied request succeeded")
                } catch let error as AppAttestError {
                    XCTAssertEqual(error, .server(status: 403, code: "build_not_allowed"))
                }
                try await store.roundTrip()
            }
            let deniedCounts = await device.counts(), completed = await backend.sends()
            XCTAssertEqual(deniedCounts, [1, 1, 4])
            XCTAssertEqual(completed, 0)
            let saved = await store.keys.values.first
            XCTAssertTrue(try XCTUnwrap(saved).registered)
            await backend.setPolicy("allowed", deny: false)
            let one = try await send(client(), endpoint(backend, "gateway"), backend)
            let two = try await send(client(), endpoint(backend, "apnw"), backend)
            XCTAssertEqual(one, two)
            let counts = await device.counts(), enrollments = await backend.enrolledAudiences()
            XCTAssertEqual(counts, [1, 1, 6])
            XCTAssertEqual(enrollments, [firstAudience])
        }
    }

    func testLegacyServerPolicyDenialWaitsForExplicitRenewalWithoutKeyChurn() async throws {
        let device = Device(), backend = Backend(), store = MemoryStore()
        let identity = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: store)
        let legacy = AppAttestEndpoint(id: "legacy", challenge: { key, purpose in
            await backend.challenge(keyId: key, purpose: purpose, audience: "legacy")
        }, attest: { _, _, _ in
            throw AppAttestBuildRejection(buildPolicyId: "old-policy")
        })
        for _ in 0..<3 {
            do {
                _ = try await send(identity, legacy, backend)
                XCTFail("Expected a denial from the legacy server")
            } catch let error as AppAttestError {
                XCTAssertEqual(error, .server(status: 403, code: "build_not_allowed"))
            }
            try await store.roundTrip()
        }
        let counts = await device.counts()
        XCTAssertEqual(counts, [1, 1, 0])
        try await identity.resetEnrollment()
        _ = try await send(identity, endpoint(backend, "gateway"), backend)
        let renewed = await device.counts()
        XCTAssertEqual(renewed, [2, 2, 1])
    }

    func testReceiptExpiryPreservesSharedKeyUntilExplicitReset() async throws {
        let device = Device(), backend = Backend(), store = MemoryStore()
        let identity = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: store)
        let gateway = endpoint(backend, "gateway")
        let original = try await send(identity, gateway, backend)
        let expired = AppAttestEndpoint(id: "apnw", challenge: { key, _ in
            AppAttestChallenge(challenge: "receipt-expired", registered: true, serviceStatus: .receiptExpired)
        }, attest: { _, _, _ in XCTFail("Registered keys must not be enrolled again") })
        for _ in 0..<3 {
            do {
                _ = try await send(identity, expired, backend)
                XCTFail("Expired receipts must deny the service operation")
            } catch let error as AppAttestError { XCTAssertEqual(error, .enrollmentRenewalRequired) }
        }
        let retained = try await send(identity, gateway, backend)
        XCTAssertEqual(retained, original)
        let counts = await device.counts()
        XCTAssertEqual(counts, [1, 1, 2])
        try await identity.resetEnrollment()
        let replacement = try await send(identity, endpoint(backend, "apnw"), backend)
        let reused = try await send(identity, gateway, backend)
        XCTAssertNotEqual(replacement, original)
        XCTAssertEqual(replacement, reused)
        let renewedCounts = await device.counts()
        XCTAssertEqual(renewedCounts, [2, 2, 4])
    }

    func testRevocationDoesNotCauseAutomaticKeyReplacement() async throws {
        let device = Device(), backend = Backend()
        let identity = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: MemoryStore())
        let gateway = endpoint(backend, "gateway")
        let original = try await send(identity, gateway, backend)
        let revoked = AppAttestEndpoint(id: "revoked", challenge: { _, _ in
            AppAttestChallenge(challenge: "revoked", registered: true, keyStatus: .revoked)
        }, attest: { _, _, _ in XCTFail("Revoked registrations must remain revoked") })
        do {
            _ = try await send(identity, revoked, backend)
            XCTFail("Expected revocation")
        } catch let error as AppAttestError { XCTAssertEqual(error, .server(status: 403, code: "key_not_allowed")) }
        let restored = try await send(identity, gateway, backend)
        XCTAssertEqual(original, restored)
        let counts = await device.counts()
        XCTAssertEqual(counts, [1, 1, 2])
    }

    func testEnrollmentStateMigrationAndRoundTrip() throws {
        let records = [
            #"{"keyId":"old","registered":true}"#,
            #"{"keyId":"old","registered":false,"pendingAttestation":"cHJvb2Y=","pendingChallenge":"original","pendingEndpointId":"gateway"}"#,
            #"{"keyId":"old","registered":false,"rejectedBuild":"42/55","rejectedPolicyId":"A","policyRetry":{"previous":"A","advertised":"B"}}"#,
            #"{"keyId":"old","registered":false}"#,
        ]
        for (index, json) in records.enumerated() {
            let saved = try JSONDecoder().decode(AppAttestKey.self, from: Data(json.utf8))
            let encoded = try JSONEncoder().encode(saved)
            let recovered = try JSONDecoder().decode(AppAttestKey.self, from: encoded)
            XCTAssertEqual(recovered.keyId, "old")
            switch (index, recovered.state) {
            case (0, .registered), (2, .needsReplacement), (3, .created): break
            case (1, .pending(let proof)):
                XCTAssertEqual(proof.challenge, "original")
                XCTAssertEqual(proof.endpointId, "gateway")
                XCTAssertEqual(proof.attestation, Data("proof".utf8))
            default: XCTFail("Unexpected migrated enrollment state")
            }
        }
        let unsupported = Data(#"{"keyId":"old","schemaVersion":99}"#.utf8)
        XCTAssertThrowsError(try JSONDecoder().decode(AppAttestKey.self, from: unsupported))
    }

    func testOneEnrollmentAcrossGatewayAndAPNWWithDifferentChallenges() async throws {
        let device = Device(), backend = Backend()
        let identity = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: MemoryStore())
        let gateway = endpoint(backend, "gateway"), apnw = endpoint(backend, "apnw")
        let first = try await send(identity, gateway, backend)
        let second = try await send(identity, apnw, backend)
        XCTAssertEqual(first, second)
        let counts = await device.counts(), enrollments = await backend.enrolledAudiences()
        XCTAssertEqual(counts, [1, 1, 2])
        XCTAssertEqual(enrollments, ["gateway"])
        let hashes = await device.assertionHashes()
        XCTAssertEqual(hashes[0], Data(SHA256.hash(data: Data("test-v1\ngateway-2".utf8))))
        XCTAssertEqual(hashes[1], Data(SHA256.hash(data: Data("test-v1\napnw-3".utf8))))
    }

    func testIdentityStateSurvivesClientRecreation() async throws {
        let device = Device(), backend = Backend(), store = MemoryStore()
        let first = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: store)
        _ = try await send(first, endpoint(backend, "gateway"), backend)
        let second = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: store)
        _ = try await send(second, endpoint(backend, "apnw"), backend)
        let counts = await device.counts()
        XCTAssertEqual(counts, [1, 1, 2])
    }

    func testAppAndBackendScopesRemainIsolated() async throws {
        let device = Device(), backend = Backend(), store = MemoryStore()
        var keys: [String] = []
        for (appId, scope) in [("one", "production"), ("two", "production"), ("one", "development")] {
            let identity = try AppAttestIdentity(appId: appId, scope: scope, service: device, keyStore: store)
            keys.append(try await send(identity, endpoint(backend, "gateway"), backend))
        }
        XCTAssertEqual(Set(keys).count, 3)
        let counts = await device.counts()
        XCTAssertEqual(counts, [3, 3, 3])
    }

    func testConcurrentOriginsAndIdentityInstancesSerializeThroughTransmission() async throws {
        let device = Device(), backend = Backend(), store = MemoryStore()
        let first = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: store)
        let second = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: store)
        let gateway = endpoint(backend, "gateway"), apnw = endpoint(backend, "apnw")
        async let one = first.withAssertion(using: gateway, payload: { Data($0.utf8) }, send: { try await backend.send($0) })
        async let two = second.withAssertion(using: apnw, payload: { Data($0.utf8) }, send: { try await backend.send($0) })
        let keys = try await [one, two]
        XCTAssertEqual(keys[0], keys[1])
        let counts = await device.counts(), concurrency = await backend.maximumConcurrentSends()
        XCTAssertEqual(counts, [1, 1, 2])
        XCTAssertEqual(concurrency, 1)
    }

    func testPendingEnrollmentResumesThroughItsOriginalAudience() async throws {
        let device = Device(), backend = Backend()
        let identity = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: MemoryStore())
        await backend.configure(failBefore: true)
        do {
            _ = try await send(identity, endpoint(backend, "gateway"), backend)
            XCTFail("Expected interrupted enrollment")
        } catch let error as URLError { XCTAssertEqual(error.code, .notConnectedToInternet) }
        _ = try await send(identity, endpoint(backend, "apnw"), backend)
        let counts = await device.counts(), enrollments = await backend.enrolledAudiences()
        XCTAssertEqual(counts, [1, 1, 1])
        XCTAssertEqual(enrollments, ["gateway", "gateway"])
    }

    func testLostEnrollmentResponseRecoversThroughAnotherAudience() async throws {
        let device = Device(), backend = Backend()
        let identity = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: MemoryStore())
        await backend.configure(loseResponse: true)
        do {
            _ = try await send(identity, endpoint(backend, "gateway"), backend)
            XCTFail("Expected lost response")
        } catch let error as URLError { XCTAssertEqual(error.code, .networkConnectionLost) }
        _ = try await send(identity, endpoint(backend, "apnw"), backend)
        let counts = await device.counts()
        XCTAssertEqual(counts, [1, 1, 1])
    }

    func testRejectedCommittedEnrollmentIsReconciledWithoutReplacingTheKey() async throws {
        let device = Device(), backend = Backend()
        let identity = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: MemoryStore())
        await backend.configure(rejectCommitted: true)
        _ = try await send(identity, endpoint(backend, "gateway"), backend)
        let counts = await device.counts()
        XCTAssertEqual(counts, [1, 1, 1])
    }

    func testExpiredPendingEnrollmentIsReplacedOnlyAfterCheckingServerRegistration() async throws {
        let device = Device(), backend = Backend()
        let identity = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: MemoryStore())
        await backend.configure(failBefore: true)
        do { _ = try await send(identity, endpoint(backend, "gateway"), backend); XCTFail("Expected network error") }
        catch is URLError {}
        await backend.expireChallenges()
        _ = try await send(identity, endpoint(backend, "apnw"), backend)
        let counts = await device.counts(), enrollments = await backend.enrolledAudiences()
        XCTAssertEqual(counts, [2, 2, 1])
        XCTAssertEqual(enrollments, ["gateway", "gateway", "apnw"])
    }

    func testPendingEnrollmentSurvivesRelaunchWithoutSendingProofToAnotherAudience() async throws {
        let device = Device(), backend = Backend(), store = MemoryStore()
        let first = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: store)
        await backend.configure(failBefore: true)
        do { _ = try await send(first, endpoint(backend, "gateway"), backend); XCTFail("Expected network error") }
        catch is URLError {}
        let relaunched = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: store)
        do { _ = try await send(relaunched, endpoint(backend, "apnw"), backend); XCTFail("Expected original endpoint requirement") }
        catch let error as AppAttestError {
            XCTAssertEqual(error, .pendingEnrollmentEndpointUnavailable("https://gateway.example/auth"))
        }
        _ = try await send(relaunched, endpoint(backend, "gateway"), backend)
        _ = try await send(relaunched, endpoint(backend, "apnw"), backend)
        let counts = await device.counts(), enrollments = await backend.enrolledAudiences()
        XCTAssertEqual(counts, [1, 1, 2])
        XCTAssertEqual(enrollments, ["gateway", "gateway"])
    }

    func testServerKeyLossAndInvalidDeviceKeysRecover() async throws {
        let device = Device(), backend = Backend()
        let identity = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: MemoryStore())
        let gateway = endpoint(backend, "gateway")
        _ = try await send(identity, gateway, backend)
        await backend.reset()
        _ = try await send(identity, gateway, backend)
        await device.invalidateNextAssertion()
        _ = try await send(identity, gateway, backend)
        let counts = await device.counts()
        XCTAssertEqual(counts, [3, 3, 4])
    }

    func testFallbackDoesNotRetryFailedSignedSendsAndReleasesTheQueue() async throws {
        let device = Device(), backend = Backend()
        let identity = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: MemoryStore())
        let gateway = endpoint(backend, "gateway")
        await backend.configure(failSend: true)
        do { _ = try await send(identity, gateway, backend, policy: .allowUnauthenticated); XCTFail("Expected send failure") }
        catch let error as URLError { XCTAssertEqual(error.code, .networkConnectionLost) }
        let sentAfterFailure = await backend.sends()
        XCTAssertEqual(sentAfterFailure, 1)
        _ = try await send(identity, gateway, backend)
        let sentAfterRecovery = await backend.sends()
        XCTAssertEqual(sentAfterRecovery, 2)
    }

    func testUnsupportedDevicesHonorFallbackAndStrictPolicies() async throws {
        let device = Device(), backend = Backend()
        await device.setSupported(false)
        let identity = try AppAttestIdentity(appId: "one", scope: "production", service: device, keyStore: MemoryStore())
        let gateway = endpoint(backend, "gateway")
        let result = try await send(identity, gateway, backend, policy: .allowUnauthenticated)
        XCTAssertEqual(result, "unsigned")
        do { _ = try await send(identity, gateway, backend); XCTFail("Expected unsupported-device error") }
        catch let error as AppAttestError { XCTAssertEqual(error, .unsupported) }
        let sends = await backend.sends(), counts = await device.counts()
        XCTAssertEqual(sends, 1)
        XCTAssertEqual(counts, [0, 0, 0])
    }
}
