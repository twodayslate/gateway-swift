import Foundation
import CryptoKit
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

@available(iOS 15, macOS 12, tvOS 15, watchOS 9, *)
enum GatewayRequestPayload {
    // Must match src/auth/payload.ts in the gateway.
    static let signedHeaders = [
        "x-gateway-service-host",
        "x-gateway-service-type",
        "x-gateway-service-proxy",
        "x-gateway-service-auth-key",
        "x-gateway-service-auth-type",
        "x-gateway-service-auth-prefix",
        "x-gateway-service-token",
        "x-gateway-service-id",
        "x-gateway-bundle-identifier",
        "content-type",
    ]

    static func data(for request: URLRequest, appId: String, challenge: String) throws -> Data {
        guard request.httpBodyStream == nil else { throw GatewayAuthenticationError.streamingBodyUnsupported }
        guard let url = request.url,
              let components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            throw GatewayAuthenticationError.invalidGatewayURL
        }
        let path = components.percentEncodedPath.isEmpty ? "/" : components.percentEncodedPath
        let target = path + (components.percentEncodedQuery.map { "?" + $0 } ?? "")
        let bodyHash = SHA256.hash(data: request.httpBody ?? Data()).map { String(format: "%02x", $0) }.joined()
        let values = ["gateway-v1", appId, challenge, (request.httpMethod ?? "GET").uppercased(), target]
            + signedHeaders.map { request.value(forHTTPHeaderField: $0)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "" }
            + [bodyHash]
        return Data(values.joined(separator: "\n").utf8)
    }
}
