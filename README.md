# App Services for Swift

Swift clients for [Gateway](https://github.com/twodayslate/gateway) requests,
[APNW](https://github.com/twodayslate/apnw) notification provisioning, and shared
[App Attest](https://github.com/twodayslate/app-attest) identity.
The `AppServices` product and module have no external package dependencies.
The [App Attest Worker](https://github.com/twodayslate/app-attest) is a separate
service with a versioned HTTP API; it is not a Swift package dependency.

The package requires iOS 16+, macOS 12+, tvOS 15+, or watchOS 9+.

## Installation

Add [app-services-swift](https://github.com/twodayslate/app-services-swift) in
Xcode and select the **AppServices** library product. For a SwiftPM manifest, add
this package dependency:

```swift
.package(url: "https://github.com/twodayslate/app-services-swift.git", branch: "main")
```

Add the product to your target's dependencies:

```swift
.product(name: "AppServices", package: "app-services-swift")
```

When migrating from `SwiftGateway`, update the repository URL and product, then
replace `import SwiftGateway` with `import AppServices`. Existing client types
keep their names. Keep the same logical app ID and identity scope to reuse the
stored App Attest enrollment; the package rename does not require a reset.

## Gateway requests

The existing `URLRequest(gateway:url:...)` initializer remains available. Client
authentication is opt-in; legacy callers continue to work while the gateway is
in observation mode.

## App Attest

Actual App Attest availability is checked at runtime; simulators are unsupported,
and native Mac support requires macOS 27+. Enable the **App Attest** capability in
each host application and register its Apple App ID in the
[shared App Attest Worker](https://github.com/twodayslate/app-attest). Configure
that app's allowed services in the gateway. The gateway calls the shared Worker
through a private binding; clients continue to use the gateway URL.

```swift
import AppServices

let gateway = URL(string: "https://gateway.example.com")!
let client = try GatewayClient(
    gateway: gateway,
    appId: "app-one"
)

var request = URLRequest(
    gateway: gateway,
    url: URL(string: "https://api.openai.com/v1/chat/completions")!,
    serviceName: "OpenAI",
    serviceId: "openai",
    token: nil,
    authenticationType: .header,
    authenticationKey: "Authorization",
    authenticationPrefix: "Bearer"
)!
request.httpMethod = "POST"
request.setValue("application/json", forHTTPHeaderField: "Content-Type")
request.httpBody = Data(#"{"model":"gpt-4.1-mini","messages":[{"role":"user","content":"Hello"}]}"#.utf8)

let (data, response) = try await client.data(for: request)
```

For streaming responses, including server-sent events, use the same authenticated
client without buffering the complete response:

```swift
let (bytes, response) = try await client.bytes(for: request)
for try await line in bytes.lines {
    // Process each event line.
}
```

The client enrolls a Secure Enclave key, stores its identifier and enrollment
state in the Keychain, obtains one-time challenges, and signs each request's
method, path/query, routing headers, content type, and body. Enrollment is reused
across client instances, app updates, and services for the same app and gateway.
By default, state is isolated by gateway origin and logical app ID. Keys are regenerated
when the server loses its enrollment or Apple reports an invalid local key.
Interrupted enrollment retains its pending proof rather than re-attesting a key
that Apple already attested.

The shared Worker retains a verified enrollment even when its build is denied.
The client preserves that key and sends a signed operation, which is checked
against the server's current policy. Policy changes and app updates reuse the
same enrollment. A protected operation's policy denial is returned as its normal
HTTP response. Observation mode can still permit unsigned traffic.

Registration is separate from service eligibility. APNW receipt expiry leaves
Gateway's shared key intact. If fresh evidence requires a replacement, the
shared identity reports `enrollmentRenewalRequired`. Call
`try await identity.resetEnrollment()` explicitly, then enroll once through
either service. Both services reuse the replacement. Deploy the updated shared
Worker before these clients. Older servers that discard denied enrollments
require explicit reset after a policy denial.

Signing and transmission are serialized per identity within the process to
preserve assertion counter order. Reuse clients for requests. The client returns
redirect responses without following them; construct and sign a new gateway
request for a redirected destination. Requests outside the configured gateway
origin are rejected before credentials are attached. Only HTTPS gateways and
HTTP loopback development gateways are accepted.

## Sharing enrollment with APNW

Pass one persistent identity to both clients, using a stable scope for your
trusted backend and environment:

```swift
import AppServices

let identity = try AppAttestIdentity(
    appId: "chain_of_custody",
    scope: "twodayslate.production"
)
let gatewayClient = try GatewayClient(
    gateway: URL(string: "https://gateway.example.com")!,
    appId: identity.appId,
    identity: identity
)
let notifications = try APNWProvisioningClient(
    baseURL: URL(string: "https://apnw.example.com")!,
    identity: identity,
    environment: .production
)
```

`APNWProvisioningClient` is included in the `AppServices` product. See the
[notification integration guide](docs/notifications.md). Both servers must bind to the same App Attest
Worker/database, with both audiences enabled for the logical app. Enrollment
happens once; subsequent requests use service-specific challenges and payloads.
Signing and sending are serialized across both clients to preserve the shared
assertion counter. APNW still enforces its own fraud and distribution policy.

Keep development and production scopes separate. Sharing applies to one app
installation, not different apps or devices. See
[identity and recovery documentation](docs/app-attest.md).

## Backwards-compatible rollout

The default `failurePolicy: .allowUnauthenticated` sends the original request
without a proof if attestation is unsupported or fails. This is intended for
the gateway's observation phase; the server still controls access. An enforced
service rejects unsigned requests regardless of the client setting.

To surface attestation failures in the app before sending the proxy request:

```swift
let client = try GatewayClient(
    gateway: gateway,
    appId: "app-one",
    failurePolicy: .fail
)
```

Inspect the returned `HTTPURLResponse.statusCode` for gateway rejection; HTTP
401/503 responses are returned normally by `data(for:)`, like `URLSession`.
Network/attestation failures throw in `.fail` mode. Request body streams cannot
be attested; provide exact `httpBody` bytes. With the default fallback policy,
streaming requests are sent unsigned. Explicitly set the intended content type;
buffered bodies without one receive `application/octet-stream` before signing.

## Simulators and developer keys

Configure app-scoped developer keys in the shared Worker's
`APP_ATTEST_DEVELOPER_KEYS` secret, then inject the developer credential into
development runs:

```swift
let client = try GatewayClient(
    gateway: gateway,
    appId: "app-one",
    authentication: .developerKey(developerKey)
)
let (data, response) = try await client.data(for: request)
```

For clients that only need developer authentication, the synchronous initializer
also accepts optional `appId` and `developerKey` arguments. App Attest requires
`GatewayClient` because enrollment and signing are asynchronous. Do not distribute
developer keys in release binaries. A developer key authenticates access to its
app's allowed services without proving hardware authenticity.

## Tests

```sh
swift test
```

Tests exercise shared identity persistence and ordering, enrollment, signing,
fallback, developer credentials, lost enrollment responses, key recovery, and
concurrent requests using an injected App Attest service. Shared request-signing
and request-target fixtures verify wire compatibility with the gateway. Live Apple enrollment must additionally be tested in a signed
host app on a physical supported device.
