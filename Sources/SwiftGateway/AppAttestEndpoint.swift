import Foundation

public enum AppAttestError: Error, Equatable {
    case invalidAppId
    case invalidScope
    case unsupported
    case invalidKey
    case invalidServerResponse
    case server(status: Int, code: String?)
    case keychain(Int32)
    case pendingEnrollmentEndpointUnavailable(String)
    case enrollmentRenewalRequired
}

/// Throw from an enrollment adapter for HTTP 403 build_not_allowed.
/// The revision comes from the rejection response, which may differ from the challenge.
public struct AppAttestBuildRejection: Error, Sendable {
    public let buildPolicyId: String?
    public let registered: Bool

    public init(buildPolicyId: String?, registered: Bool = false) {
        self.buildPolicyId = buildPolicyId?.isEmpty == false ? buildPolicyId : nil
        self.registered = registered
    }
}

public enum AppAttestFailurePolicy: Sendable {
    case fail
    /// Calls the send closure without a proof when authentication preparation fails.
    case allowUnauthenticated
}

public enum AppAttestChallengePurpose: String, Sendable {
    case attestation, assertion
}

public enum AppAttestKeyStatus: String, Codable, Sendable {
    case unknown, registered, revoked
}

public enum AppAttestServiceStatus: String, Codable, Sendable {
    case ready
    case receiptExpired = "receipt_expired"
}

public struct AppAttestChallenge: Sendable {
    public let challenge: String
    public let registered: Bool
    public let id: String?
    public let keyStatus: AppAttestKeyStatus
    public let serviceStatus: AppAttestServiceStatus?

    /// Opaque revision shared by enrollment endpoints for this app.
    public let buildPolicyId: String?

    public init(challenge: String, registered: Bool, id: String? = nil, buildPolicyId: String? = nil,
                keyStatus: AppAttestKeyStatus? = nil, serviceStatus: AppAttestServiceStatus? = nil) {
        self.challenge = challenge
        self.registered = registered
        self.id = id
        self.buildPolicyId = buildPolicyId
        self.keyStatus = keyStatus ?? (registered ? .registered : .unknown)
        self.serviceStatus = serviceStatus
    }
}

/// Adapts a trusted public service's enrollment routes to the shared private Worker.
public struct AppAttestEndpoint: Sendable {
    /// A stable identifier unique to this origin, enrollment route, and audience.
    public let id: String
    private let challengeHandler: @Sendable (String, AppAttestChallengePurpose) async throws -> AppAttestChallenge
    private let attestationHandler: @Sendable (String, AppAttestChallenge, Data) async throws -> Void

    public init(id: String,
                challenge: @escaping @Sendable (String, AppAttestChallengePurpose) async throws -> AppAttestChallenge,
                attest: @escaping @Sendable (String, AppAttestChallenge, Data) async throws -> Void) {
        self.id = id
        self.challengeHandler = challenge
        self.attestationHandler = attest
    }

    func challenge(keyId: String, purpose: AppAttestChallengePurpose) async throws -> AppAttestChallenge {
        let value = try await challengeHandler(keyId, purpose)
        guard !value.challenge.isEmpty, value.challenge.utf8.count <= 100,
              !value.challenge.contains("\n"), !value.challenge.contains("\r"),
              value.registered == (value.keyStatus != .unknown) else {
            throw AppAttestError.invalidServerResponse
        }
        return value
    }

    func attest(keyId: String, challenge: AppAttestChallenge, attestation: Data) async throws {
        do {
            try await attestationHandler(keyId, challenge, attestation)
        } catch AppAttestError.server(status: 403, code: "build_not_allowed") {
            // Older adapters carry only the status and code.
            throw AppAttestBuildRejection(buildPolicyId: nil)
        }
    }
}

public struct AppAttestAssertion: Sendable {
    public let keyId: String
    public let challenge: String
    public let assertion: Data
    public let challengeId: String?
}
