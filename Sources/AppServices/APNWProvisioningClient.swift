import Foundation
import CryptoKit

public enum APNWEnvironment: String, Sendable {
    case development, production
}

public enum APNWProvisioningError: Error, Equatable {
    case invalidBaseURL
    case invalidAppId
    case invalidCapability
    case invalidDeviceToken
    case invalidServerResponse
}

/// An opaque support address. Possession does not authorize sending notifications.
public struct APNWInboxRegistration: Decodable, Sendable, Equatable {
    public let registered: Bool
    public let recipientID: String
}

private final class APNWRedirectDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    static let shared = APNWRedirectDelegate()
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

/// Provisions channels with a shared App Attest identity. Other APNW operations use capabilities directly.
@available(iOS 16, macOS 12, tvOS 15, watchOS 9, *)
public actor APNWProvisioningClient {
    private let baseURL: URL
    private let identity: AppAttestIdentity
    private let environment: APNWEnvironment
    private let endpointId: String
    private let transport: @Sendable (URLRequest) async throws -> (Data, URLResponse)

    public init(baseURL: URL, identity: AppAttestIdentity, environment: APNWEnvironment,
                session: URLSession = .shared) throws {
        try self.init(baseURL: baseURL, identity: identity, environment: environment,
                      transport: { try await session.data(for: $0, delegate: APNWRedirectDelegate.shared) })
    }

    init(baseURL: URL, identity: AppAttestIdentity, environment: APNWEnvironment,
         transport: @escaping @Sendable (URLRequest) async throws -> (Data, URLResponse)) throws {
        guard let components = URLComponents(url: baseURL, resolvingAgainstBaseURL: false),
              let host = components.host, !host.isEmpty, components.user == nil, components.password == nil,
              components.query == nil, components.fragment == nil, components.path.isEmpty || components.path == "/",
              components.scheme == "https" || (components.scheme == "http" && ["localhost", "127.0.0.1", "[::1]"].contains(host)) else {
            throw APNWProvisioningError.invalidBaseURL
        }
        guard identity.appId.range(of: "^[a-z0-9_]{1,64}$", options: .regularExpression) != nil else {
            throw APNWProvisioningError.invalidAppId
        }
        self.baseURL = baseURL
        self.identity = identity
        self.environment = environment
        self.endpointId = "\(components.scheme!)://\(host.lowercased()):\(components.port ?? (components.scheme == "https" ? 443 : 80))/v1/apps/\(identity.appId)/app-attest"
        self.transport = transport
    }

    /// No unauthenticated fallback. HTTP responses from the provision operation are returned normally.
    public func provision(channelCapability: String, administratorCapability: String) async throws -> (Data, URLResponse) {
        try await signedProvision(channelCapability: channelCapability, administratorCapability: administratorCapability)
    }

    /// Creates or updates one private notification inbox. Persist all four independent
    /// credentials in ThisDeviceOnly Keychain items; repeat when APNs supplies a token.
    public func registerInbox(channelCapability: String, administratorCapability: String,
                              installationID: String, installationCapability: String,
                              deviceToken: Data) async throws -> APNWInboxRegistration {
        guard (1...256).contains(deviceToken.count) else { throw APNWProvisioningError.invalidDeviceToken }
        _ = try Self.capabilityBytes(installationID)
        _ = try Self.capabilityBytes(installationCapability)
        let (bytes, _) = try await signedProvision(channelCapability: channelCapability,
            administratorCapability: administratorCapability,
            inbox: ["installationID": installationID,
                    "deviceToken": deviceToken.map { String(format: "%02x", $0) }.joined()],
            installationCapability: installationCapability)
        let registration = try JSONDecoder().decode(APNWInboxRegistration.self, from: bytes)
        guard registration.registered,
              registration.recipientID.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else {
            throw APNWProvisioningError.invalidServerResponse
        }
        return registration
    }

    /// Revokes delivery to this installation without releasing its inbox ownership.
    /// Waits for earlier requests using the shared identity; stop scheduling new
    /// registrations for the old identity context before calling this on logout.
    public func unregisterInbox(channelCapability: String, installationID: String,
                                installationCapability: String) async throws {
        _ = try Self.capabilityBytes(channelCapability)
        _ = try Self.capabilityBytes(installationID)
        _ = try Self.capabilityBytes(installationCapability)
        let baseURL = self.baseURL, appId = identity.appId, transport = self.transport
        try await identity.withExclusiveRequest {
            _ = try await Self.call(baseURL: baseURL, appId: appId, resource: "device", method: "DELETE",
                body: ["installationID": installationID],
                headers: ["Authorization": "Bearer \(channelCapability)",
                          "X-Installation-Authorization": "Bearer \(installationCapability)"], transport: transport)
        }
    }

    private func signedProvision(channelCapability: String, administratorCapability: String,
                                 inbox: [String: String]? = nil, installationCapability: String? = nil) async throws -> (Data, URLResponse) {
        let channel = try Self.capabilityBytes(channelCapability)
        let administrator = try Self.capabilityBytes(administratorCapability)
        let appId = identity.appId
        let baseURL = self.baseURL
        let transport = self.transport
        let endpointId = self.endpointId
        let purpose = inbox == nil ? "provision_channel" : "provision_inbox"
        let resource = inbox == nil ? "channel" : "inbox"
        var requestHeaders = ["Authorization": "Bearer \(channelCapability)", "X-Channel-Admin-Authorization": "Bearer \(administratorCapability)"]
        var binding = ["apnw-provision-binding-v1", "PUT", purpose, environment.rawValue, appId,
                       Self.hexDigest(channel), Self.hexDigest(administrator)]
        if let inbox, let installationCapability {
            requestHeaders["X-Installation-Authorization"] = "Bearer \(installationCapability)"
            binding[0] = "apnw-inbox-binding-v1"
            binding += [Self.hexDigest(try Self.capabilityBytes(installationCapability)),
                        inbox["installationID"]!, inbox["deviceToken"]!]
        }
        let headers = requestHeaders
        let digest = Data(SHA256.hash(data: Data(binding.joined(separator: "\n").utf8)))
        let endpoint = AppAttestEndpoint(id: endpointId,
                                        challenge: { keyId, challengePurpose in
            var body = ["keyID": keyId, "purpose": challengePurpose == .attestation ? "attest_key" : purpose]
            if challengePurpose == .assertion, let inbox { body.merge(inbox) { _, new in new } }
            let (data, _) = try await Self.call(baseURL: baseURL, appId: appId, resource: "app-attest/challenge", method: "POST",
                                               body: body, headers: challengePurpose == .assertion ? headers : [:], transport: transport)
            struct Challenge: Decodable {
                let challengeID: String
                let challenge: String
                let registered: Bool
                let buildPolicyId: String?
                let keyStatus: AppAttestKeyStatus?
                let serviceStatus: AppAttestServiceStatus?
            }
            let value = try JSONDecoder().decode(Challenge.self, from: data)
            guard UUID(uuidString: value.challengeID) != nil,
                  let bytes = Data(base64Encoded: Self.paddedBase64(value.challenge)),
                  let challenge = String(data: bytes, encoding: .utf8) else { throw APNWProvisioningError.invalidServerResponse }
            return AppAttestChallenge(challenge: challenge, registered: value.registered, id: value.challengeID,
                                      buildPolicyId: value.buildPolicyId, keyStatus: value.keyStatus, serviceStatus: value.serviceStatus)
        }, attest: { keyId, challenge, proof in
            guard let id = challenge.id else { throw APNWProvisioningError.invalidServerResponse }
            do {
                _ = try await Self.call(baseURL: baseURL, appId: appId, resource: "app-attest/keys", method: "POST",
                                        body: ["keyID": keyId, "challengeID": id, "attestationObject": proof.base64EncodedString()],
                                        headers: [:], transport: transport)
            } catch AppAttestError.server(let status, _) where status == 404 {
                // APNW deliberately uses an opaque rejection for invalid enrollment evidence.
                throw AppAttestError.server(status: 401, code: "invalid_attestation")
            }
        })
        return try await identity.withAssertion(using: endpoint, payload: { Data($0.utf8) + digest }, send: { proof in
            guard let proof, let id = proof.challengeId else { throw APNWProvisioningError.invalidServerResponse }
            var body = ["keyID": proof.keyId, "challengeID": id, "assertion": proof.assertion.base64EncodedString()]
            if let inbox { body.merge(inbox) { _, new in new } }
            return try await Self.call(baseURL: baseURL, appId: appId, resource: resource, method: "PUT",
                                       body: body, headers: headers, transport: transport, requireSuccess: inbox != nil)
        })
    }

    private nonisolated static func call(baseURL: URL, appId: String, resource: String, method: String, body: [String: String],
                                         headers: [String: String], transport: @Sendable (URLRequest) async throws -> (Data, URLResponse),
                                         requireSuccess: Bool = true) async throws -> (Data, URLResponse) {
        guard let url = URL(string: "/v1/apps/\(appId)/\(resource)", relativeTo: baseURL)?.absoluteURL else {
            throw APNWProvisioningError.invalidBaseURL
        }
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.allHTTPHeaderFields = headers
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(body)
        let (data, response) = try await transport(request)
        guard let http = response as? HTTPURLResponse else { throw APNWProvisioningError.invalidServerResponse }
        if requireSuccess && !(200..<300).contains(http.statusCode) {
            let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
            let error = object?["error"] as? [String: Any]
            let code = error?["code"] as? String ?? object?["code"] as? String
            if resource == "app-attest/keys", http.statusCode == 403, code == "build_not_allowed" {
                let revision = error?["buildPolicyId"] as? String ?? object?["buildPolicyId"] as? String
                let registered = error?["registered"] as? Bool ?? object?["registered"] as? Bool ?? false
                throw AppAttestBuildRejection(buildPolicyId: revision, registered: registered)
            }
            throw AppAttestError.server(status: http.statusCode, code: code)
        }
        return (data, response)
    }

    private nonisolated static func paddedBase64(_ value: String) -> String {
        let text = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        return text.padding(toLength: ((text.count + 3) / 4) * 4, withPad: "=", startingAt: 0)
    }

    private nonisolated static func capabilityBytes(_ value: String) throws -> Data {
        guard value.utf8.count == 43, value.range(of: "^[A-Za-z0-9_-]{43}$", options: .regularExpression) != nil,
              let bytes = Data(base64Encoded: paddedBase64(value)), bytes.count == 32,
              bytes.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") == value else {
            throw APNWProvisioningError.invalidCapability
        }
        return bytes
    }

    private nonisolated static func hexDigest(_ value: Data) -> String {
        SHA256.hash(data: value).map { String(format: "%02x", $0) }.joined()
    }
}
