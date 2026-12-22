import Foundation
import Security

/// Enrollment facts are persisted independently of service authorization policy.
public struct AppAttestKey: Codable, Sendable {
    public struct PendingEnrollment: Codable, Sendable {
        public let attestation: Data
        public let challenge: String
        public let challengeId: String?
        public let endpointId: String
    }

    public enum State: Codable, Sendable {
        case created
        case pending(PendingEnrollment)
        case registered
        // A consumed proof from an older server needs explicit renewal.
        case rejected
        // Legacy records can have an attested key without a reusable proof.
        case needsReplacement
    }

    public var keyId: String
    public var state: State
    public var registered: Bool {
        if case .registered = state { return true }
        return false
    }

    public init(keyId: String, state: State = .created) {
        self.keyId = keyId
        self.state = state
    }

    private enum CodingKeys: String, CodingKey {
        case schemaVersion, keyId, state, registered, pendingAttestation, pendingChallenge
        case pendingChallengeId, pendingEndpointId, rejectedBuild
    }

    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        keyId = try values.decode(String.self, forKey: .keyId)
        if let version = try values.decodeIfPresent(Int.self, forKey: .schemaVersion) {
            guard version == 2 else {
                throw DecodingError.dataCorruptedError(forKey: .schemaVersion, in: values,
                                                       debugDescription: "Unsupported enrollment schema")
            }
            state = try values.decode(State.self, forKey: .state)
        } else if try values.decodeIfPresent(Bool.self, forKey: .registered) == true {
            state = .registered
        } else if let proof = try values.decodeIfPresent(Data.self, forKey: .pendingAttestation),
                  let challenge = try values.decodeIfPresent(String.self, forKey: .pendingChallenge),
                  let endpoint = try values.decodeIfPresent(String.self, forKey: .pendingEndpointId) {
            state = .pending(PendingEnrollment(attestation: proof, challenge: challenge,
                             challengeId: try values.decodeIfPresent(String.self, forKey: .pendingChallengeId),
                             endpointId: endpoint))
        } else if values.contains(.pendingAttestation) || values.contains(.rejectedBuild) {
            state = .needsReplacement
        } else {
            state = .created
        }
    }

    public func encode(to encoder: Encoder) throws {
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(2, forKey: .schemaVersion)
        try values.encode(keyId, forKey: .keyId)
        try values.encode(state, forKey: .state)
        // Keep the previous wire fields readable during an app-version rollback.
        try values.encode(registered, forKey: .registered)
        if case .pending(let pending) = state {
            try values.encode(pending.attestation, forKey: .pendingAttestation)
            try values.encode(pending.challenge, forKey: .pendingChallenge)
            try values.encodeIfPresent(pending.challengeId, forKey: .pendingChallengeId)
            try values.encode(pending.endpointId, forKey: .pendingEndpointId)
        }
    }
}

public protocol AppAttestKeyStore: Sendable {
    func load(namespace: String) async throws -> AppAttestKey?
    func save(_ key: AppAttestKey?, namespace: String) async throws
}

public actor KeychainAppAttestKeyStore: AppAttestKeyStore {
    public static let shared = KeychainAppAttestKeyStore()

    public init() {}

    private func query(namespace: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: "AppAttest.Identity.v1",
         kSecAttrAccount as String: namespace]
    }

    public func load(namespace: String) throws -> AppAttestKey? {
        var query = query(namespace: namespace)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else {
            throw AppAttestError.keychain(status)
        }
        return try JSONDecoder().decode(AppAttestKey.self, from: data)
    }

    public func save(_ key: AppAttestKey?, namespace: String) throws {
        let query = query(namespace: namespace)
        guard let key else {
            let status = SecItemDelete(query as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw AppAttestError.keychain(status)
            }
            return
        }
        let data = try JSONEncoder().encode(key)
        let status = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecItemNotFound {
            var item = query
            item[kSecValueData as String] = data
            item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            let added = SecItemAdd(item as CFDictionary, nil)
            guard added == errSecSuccess else { throw AppAttestError.keychain(added) }
        } else if status != errSecSuccess {
            throw AppAttestError.keychain(status)
        }
    }
}
