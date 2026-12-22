import Foundation
#if canImport(DeviceCheck)
import DeviceCheck
#endif

@available(iOS 15, macOS 12, tvOS 15, watchOS 9, *)
public protocol AppAttestService: Sendable {
    func isSupported() async -> Bool
    func generateKey() async throws -> String
    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data
    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data
}

@available(iOS 15, macOS 12, tvOS 15, watchOS 9, *)
public struct SystemAppAttestService: AppAttestService {
    public init() {}

    public func isSupported() async -> Bool {
        #if canImport(DeviceCheck)
        return DCAppAttestService.shared.isSupported
        #else
        return false
        #endif
    }

    public func generateKey() async throws -> String {
        #if canImport(DeviceCheck)
        return try await DCAppAttestService.shared.generateKey()
        #else
        throw AppAttestError.unsupported
        #endif
    }

    public func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data {
        #if canImport(DeviceCheck)
        return try await DCAppAttestService.shared.attestKey(keyId, clientDataHash: clientDataHash)
        #else
        throw AppAttestError.unsupported
        #endif
    }

    public func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data {
        #if canImport(DeviceCheck)
        return try await DCAppAttestService.shared.generateAssertion(keyId, clientDataHash: clientDataHash)
        #else
        throw AppAttestError.unsupported
        #endif
    }
}
