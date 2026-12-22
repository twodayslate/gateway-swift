import Foundation
import AppAttest
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

public enum GatewayAuthentication: Sendable {
    case appAttest
    case developerKey(String)
    case unauthenticated
}

public enum GatewayAuthenticationFailurePolicy: Sendable {
    /// Send the request unsigned if attestation is unavailable. Use during observation rollout.
    case allowUnauthenticated
    /// Surface authentication failures to the caller before sending the proxied request.
    case fail
}

public enum GatewayAuthenticationError: Error, Equatable {
    case invalidGatewayURL
    case invalidAppId
    case identityAppIdMismatch
    case requestOutsideGateway
    case appAttestUnsupported
    case streamingBodyUnsupported
    case invalidServerResponse
    case server(status: Int, code: String?)
    case keychain(Int32)
}

private final class GatewayRedirectDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    static let shared = GatewayRedirectDelegate()
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        // Every target needs a fresh assertion, and credentials must stay on the gateway origin.
        completionHandler(nil)
    }
}

@available(iOS 15, macOS 12, tvOS 15, watchOS 9, *)
public actor GatewayClient {
    private let gateway: URL
    private let appId: String
    private let authentication: GatewayAuthentication
    private let failurePolicy: GatewayAuthenticationFailurePolicy
    private let identity: AppAttestIdentity
    private let endpoint: AppAttestEndpoint
    private let transport: @Sendable (URLRequest) async throws -> (Data, URLResponse)
    private let streamingTransport: (@Sendable (URLRequest) async throws -> (URLSession.AsyncBytes, URLResponse))?

    public init(gateway: URL, appId: String, authentication: GatewayAuthentication = .appAttest,
                failurePolicy: GatewayAuthenticationFailurePolicy = .allowUnauthenticated,
                identity: AppAttestIdentity? = nil, session: URLSession = .shared) throws {
        try self.init(gateway: gateway, appId: appId, authentication: authentication, failurePolicy: failurePolicy,
                      identity: identity,
                      transport: { try await session.data(for: $0, delegate: GatewayRedirectDelegate.shared) },
                      streamingTransport: { try await session.bytes(for: $0, delegate: GatewayRedirectDelegate.shared) })
    }

    init(gateway: URL, appId: String, authentication: GatewayAuthentication,
         failurePolicy: GatewayAuthenticationFailurePolicy, identity: AppAttestIdentity? = nil,
         transport: @escaping @Sendable (URLRequest) async throws -> (Data, URLResponse),
         streamingTransport: (@Sendable (URLRequest) async throws -> (URLSession.AsyncBytes, URLResponse))? = nil) throws {
        guard let components = URLComponents(url: gateway, resolvingAgainstBaseURL: false),
              let host = components.host, !host.isEmpty, components.user == nil, components.password == nil,
              components.query == nil, components.fragment == nil,
              components.scheme == "https" || (components.scheme == "http" && ["localhost", "127.0.0.1", "[::1]"].contains(host)) else {
            throw GatewayAuthenticationError.invalidGatewayURL
        }
        guard !appId.isEmpty, appId.utf8.allSatisfy({
            (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || [45, 46, 95].contains($0)
        }) else { throw GatewayAuthenticationError.invalidAppId }
        self.gateway = gateway
        self.appId = appId
        self.authentication = authentication
        self.failurePolicy = failurePolicy
        self.transport = transport
        self.streamingTransport = streamingTransport
        if let identity, identity.appId != appId { throw GatewayAuthenticationError.identityAppIdMismatch }
        let origin = "\(components.scheme!)://\(host.lowercased()):\(components.port ?? (components.scheme == "https" ? 443 : 80))"
        self.identity = try identity ?? AppAttestIdentity(appId: appId, scope: "gateway:\(origin)")
        self.endpoint = AppAttestEndpoint(id: origin + "/_gateway/auth", challenge: { keyId, purpose in
            let data = try await Self.call("challenge", body: ["appId": appId, "keyId": keyId, "purpose": purpose.rawValue],
                                           gateway: gateway, transport: transport)
            struct Response: Decodable {
                let challenge: String
                let registered: Bool
                let buildPolicyId: String?
                let keyStatus: AppAttestKeyStatus?
            }
            let value = try JSONDecoder().decode(Response.self, from: data)
            return AppAttestChallenge(challenge: value.challenge, registered: value.registered,
                                      buildPolicyId: value.buildPolicyId, keyStatus: value.keyStatus)
        }, attest: { keyId, challenge, proof in
            _ = try await Self.call("attest", body: ["appId": appId, "keyId": keyId, "challenge": challenge.challenge,
                                                    "attestation": proof.base64EncodedString()],
                                    gateway: gateway, transport: transport)
        })
    }

    /// Sends an existing gateway URLRequest, enrolling and signing with App Attest when configured.
    public func data(for original: URLRequest) async throws -> (Data, URLResponse) {
        try await send(original, using: transport)
    }

    /// Authenticates a request and returns response bytes as they arrive, including SSE responses.
    public func bytes(for original: URLRequest) async throws -> (URLSession.AsyncBytes, URLResponse) {
        guard let streamingTransport else { throw GatewayAuthenticationError.invalidServerResponse }
        return try await send(original, using: streamingTransport)
    }

    private func send<Result: Sendable>(_ original: URLRequest,
                              using operation: @Sendable (URLRequest) async throws -> Result) async throws -> Result {
        guard let url = original.url, sameOrigin(url, gateway), url.user == nil, url.password == nil else {
            throw GatewayAuthenticationError.requestOutsideGateway
        }
        try Task.checkCancellation()
        var prepared = original
        for header in ["x-gateway-developer-key", "x-gateway-app-attest-key-id", "x-gateway-app-attest-challenge", "x-gateway-app-attest-assertion"] {
            prepared.setValue(nil, forHTTPHeaderField: header)
        }
        prepared.setValue(appId, forHTTPHeaderField: "x-gateway-app-id")
        if prepared.httpBody != nil && prepared.value(forHTTPHeaderField: "Content-Type") == nil {
            prepared.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        }
        switch authentication {
        case .unauthenticated:
            return try await operation(prepared)
        case .developerKey(let key):
            prepared.setValue(key, forHTTPHeaderField: "x-gateway-developer-key")
            return try await operation(prepared)
        case .appAttest:
            let request = prepared
            let appId = self.appId
            do {
                return try await identity.withAssertion(
                    using: endpoint, failurePolicy: failurePolicy == .fail ? .fail : .allowUnauthenticated,
                    payload: { try GatewayRequestPayload.data(for: request, appId: appId, challenge: $0) },
                    send: { proof in
                        var signed = request
                        if let proof {
                            signed.setValue(proof.keyId, forHTTPHeaderField: "x-gateway-app-attest-key-id")
                            signed.setValue(proof.challenge, forHTTPHeaderField: "x-gateway-app-attest-challenge")
                            signed.setValue(proof.assertion.base64EncodedString(), forHTTPHeaderField: "x-gateway-app-attest-assertion")
                        }
                        return try await operation(signed)
                    })
            } catch AppAttestError.unsupported { throw GatewayAuthenticationError.appAttestUnsupported }
            catch AppAttestError.invalidServerResponse { throw GatewayAuthenticationError.invalidServerResponse }
            catch AppAttestError.server(let status, let code) { throw GatewayAuthenticationError.server(status: status, code: code) }
            catch AppAttestError.keychain(let status) { throw GatewayAuthenticationError.keychain(status) }
        }
    }

    private func sameOrigin(_ left: URL, _ right: URL) -> Bool {
        left.scheme?.lowercased() == right.scheme?.lowercased() && left.host?.lowercased() == right.host?.lowercased()
            && (left.port ?? (left.scheme == "https" ? 443 : 80)) == (right.port ?? (right.scheme == "https" ? 443 : 80))
    }

    private nonisolated static func call(_ operation: String, body: [String: String], gateway: URL,
                                         transport: @Sendable (URLRequest) async throws -> (Data, URLResponse)) async throws -> Data {
        guard let url = URL(string: "/_gateway/auth/" + operation, relativeTo: gateway)?.absoluteURL else {
            throw GatewayAuthenticationError.invalidGatewayURL
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(body)
        let (data, response) = try await transport(request)
        guard let response = response as? HTTPURLResponse else { throw AppAttestError.invalidServerResponse }
        guard (200..<300).contains(response.statusCode) else {
            let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
            let code = object?["code"] as? String
            if operation == "attest", response.statusCode == 403, code == "build_not_allowed" {
                throw AppAttestBuildRejection(buildPolicyId: object?["buildPolicyId"] as? String,
                                              registered: object?["registered"] as? Bool ?? false)
            }
            throw AppAttestError.server(status: response.statusCode, code: code)
        }
        return data
    }

}
