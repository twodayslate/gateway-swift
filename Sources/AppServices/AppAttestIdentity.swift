import Foundation
import CryptoKit
#if canImport(DeviceCheck)
import DeviceCheck
#endif

@available(iOS 16, macOS 12, tvOS 15, watchOS 9, *)
private actor IdentityRequestQueue {
    static let shared = IdentityRequestQueue()
    private var active: Set<String> = []
    private var waiters: [String: [CheckedContinuation<Void, Never>]] = [:]

    func acquire(_ namespace: String) async {
        if active.insert(namespace).inserted { return }
        await withCheckedContinuation { waiters[namespace, default: []].append($0) }
    }

    func release(_ namespace: String) {
        if var pending = waiters[namespace], !pending.isEmpty {
            let next = pending.removeFirst()
            waiters[namespace] = pending.isEmpty ? nil : pending
            next.resume()
        } else { active.remove(namespace) }
    }
}

/// A persistent app/key identity shared by trusted clients using the same App Attest backend.
@available(iOS 16, macOS 12, tvOS 15, watchOS 9, *)
public actor AppAttestIdentity {
    public nonisolated let appId: String
    public nonisolated let scope: String
    private let namespace: String

    private let service: any AppAttestService
    private let keyStore: any AppAttestKeyStore
    private var endpoints: [String: AppAttestEndpoint] = [:]

    /// Use the same scope for gateway and APNW; use distinct scopes for independent backends/environments.
    public init(appId: String, scope: String, service: any AppAttestService = SystemAppAttestService(),
                keyStore: any AppAttestKeyStore = KeychainAppAttestKeyStore.shared) throws {
        guard !appId.isEmpty, appId.utf8.allSatisfy({
            (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || [45, 46, 95].contains($0)
        }) else { throw AppAttestError.invalidAppId }
        guard !scope.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, scope.utf8.count <= 2048 else {
            throw AppAttestError.invalidScope
        }
        self.appId = appId
        self.scope = scope
        self.namespace = "v1:\(scope.utf8.count):\(scope):\(appId)"
        self.service = service
        self.keyStore = keyStore
    }

    /// Holds the identity's process-wide queue through enrollment, signing, and the send closure.
    /// Return from send after response headers for streaming responses. Send failures are never retried.
    public func withAssertion<Result: Sendable>(
        using endpoint: AppAttestEndpoint,
        failurePolicy: AppAttestFailurePolicy = .fail,
        payload: @Sendable (String) throws -> Data,
        send: @Sendable (AppAttestAssertion?) async throws -> Result
    ) async throws -> Result {
        endpoints[endpoint.id] = endpoint
        await IdentityRequestQueue.shared.acquire(namespace)
        do {
            try Task.checkCancellation()
            let assertion: AppAttestAssertion?
            do { assertion = try await prepare(using: endpoint, payload: payload) }
            catch {
                if error is CancellationError { throw error }
                try Task.checkCancellation()
                guard failurePolicy == .allowUnauthenticated else { throw error }
                assertion = nil
            }
            try Task.checkCancellation()
            let result = try await send(assertion)
            await IdentityRequestQueue.shared.release(namespace)
            return result
        } catch {
            await IdentityRequestQueue.shared.release(namespace)
            throw error
        }
    }

    /// Orders capability-only requests with signed sends without enrolling or signing.
    /// Shares the process-wide queue across identities with the same app and scope.
    func withExclusiveRequest<Result: Sendable>(
        _ send: @Sendable () async throws -> Result
    ) async throws -> Result {
        await IdentityRequestQueue.shared.acquire(namespace)
        do {
            try Task.checkCancellation()
            let result = try await send()
            await IdentityRequestQueue.shared.release(namespace)
            return result
        } catch {
            await IdentityRequestQueue.shared.release(namespace)
            throw error
        }
    }

    /// Explicitly starts a new shared enrollment on the next request. Use this only
    /// after an unrecoverable key or receipt condition. All services reuse the replacement.
    public func resetEnrollment() async throws {
        await IdentityRequestQueue.shared.acquire(namespace)
        do {
            try Task.checkCancellation()
            try await keyStore.save(nil, namespace: namespace)
            await IdentityRequestQueue.shared.release(namespace)
        } catch {
            await IdentityRequestQueue.shared.release(namespace)
            throw error
        }
    }

    private func prepare(using endpoint: AppAttestEndpoint,
                         payload: @Sendable (String) throws -> Data) async throws -> AppAttestAssertion {
        guard await service.isSupported() else { throw AppAttestError.unsupported }
        for attempt in 0..<2 {
            do {
                var key: AppAttestKey
                if let saved = try await keyStore.load(namespace: namespace) { key = saved }
                else {
                    key = AppAttestKey(keyId: try await service.generateKey())
                    try await keyStore.save(key, namespace: namespace)
                }
                let purpose: AppAttestChallengePurpose = key.registered ? .assertion : .attestation
                var challenge = try await endpoint.challenge(keyId: key.keyId, purpose: purpose)
                try checkKeyStatus(challenge)
                if challenge.registered {
                    key.state = .registered
                    try await keyStore.save(key, namespace: namespace)
                } else {
                    switch key.state {
                    case .registered, .needsReplacement:
                        try await keyStore.save(nil, namespace: namespace)
                        continue
                    case .rejected:
                        // Older servers discard policy-denied enrollments. Keep their
                        // consumed key until the caller explicitly requests renewal.
                        throw AppAttestError.server(status: 403, code: "build_not_allowed")
                    case .created:
                        let proof = try await service.attestKey(key.keyId, clientDataHash: hash(Data(challenge.challenge.utf8)))
                        key.state = .pending(.init(attestation: proof, challenge: challenge.challenge,
                                                   challengeId: challenge.id, endpointId: endpoint.id))
                        try await keyStore.save(key, namespace: namespace)
                    case .pending:
                        break
                    }
                    guard case .pending(let pending) = key.state else { throw AppAttestError.invalidServerResponse }
                    guard let enrollmentEndpoint = endpoints[pending.endpointId] else {
                        throw AppAttestError.pendingEnrollmentEndpointUnavailable(pending.endpointId)
                    }
                    do {
                        try await enrollmentEndpoint.attest(keyId: key.keyId,
                            challenge: AppAttestChallenge(challenge: pending.challenge, registered: false, id: pending.challengeId),
                            attestation: pending.attestation)
                    } catch let denial as AppAttestBuildRejection {
                        let registered: Bool
                        if denial.registered { registered = true }
                        else {
                            let status = try await enrollmentEndpoint.challenge(keyId: key.keyId, purpose: .assertion)
                            try checkKeyStatus(status)
                            registered = status.registered
                        }
                        key.state = registered ? .registered : .rejected
                        try await keyStore.save(key, namespace: namespace)
                        if !registered { throw AppAttestError.server(status: 403, code: "build_not_allowed") }
                    } catch AppAttestError.server(let status, let code)
                        where attempt == 0 && status == 401 && ["invalid_challenge", "invalid_attestation"].contains(code ?? "") {
                        // Resolve an ambiguous outcome before replacing a hardware key.
                        let status = try await enrollmentEndpoint.challenge(keyId: key.keyId, purpose: .assertion)
                        try checkKeyStatus(status)
                        if !status.registered {
                            try await keyStore.save(nil, namespace: namespace)
                            continue
                        }
                    }
                    key.state = .registered
                    try await keyStore.save(key, namespace: namespace)
                }
                // A new assertion challenge is required after enrollment or recovery.
                if purpose == .attestation || !challenge.registered {
                    challenge = try await endpoint.challenge(keyId: key.keyId, purpose: .assertion)
                    try checkKeyStatus(challenge)
                    guard challenge.registered else { throw AppAttestError.invalidServerResponse }
                }
                if challenge.serviceStatus == .receiptExpired { throw AppAttestError.enrollmentRenewalRequired }
                let assertion = try await service.generateAssertion(key.keyId, clientDataHash: hash(try payload(challenge.challenge)))
                return AppAttestAssertion(keyId: key.keyId, challenge: challenge.challenge, assertion: assertion, challengeId: challenge.id)
            } catch {
                if attempt == 0 && invalidKey(error) {
                    try await keyStore.save(nil, namespace: namespace)
                    continue
                }
                throw error
            }
        }
        throw AppAttestError.invalidServerResponse
    }

    private func checkKeyStatus(_ challenge: AppAttestChallenge) throws {
        if challenge.keyStatus == .revoked { throw AppAttestError.server(status: 403, code: "key_not_allowed") }
    }

    private func hash(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

    private func invalidKey(_ error: Error) -> Bool {
        if error as? AppAttestError == .invalidKey { return true }
        #if canImport(DeviceCheck)
        if let error = error as? DCError, error.code == .invalidKey { return true }
        #endif
        return false
    }
}
