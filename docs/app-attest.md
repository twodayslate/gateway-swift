# Shared Swift identity

`SwiftGateway` includes `AppAttestIdentity`, which owns a persistent Apple key
and enrollment state. Import `SwiftGateway` to use it with Gateway, APNW, or
another service adapter. No separate App Attest Swift package is required.
Service clients supply their public challenge/enrollment routes and exact
request payload; the private [App Attest Worker](https://github.com/twodayslate/app-attest)
remains accessible only through service bindings. Its versioned HTTP API is
independent of Swift package releases.

Pass the same identity to GatewayClient and APNWProvisioningClient:

```swift
import SwiftGateway
import APNW

let identity = try AppAttestIdentity(
    appId: "chain_of_custody",
    scope: "twodayslate.production"
)
let gateway = try GatewayClient(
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

Both services must bind to the same shared Worker/database and the app registry
must permit both `gateway` and `apnw` audiences. Whichever service enrolls first
registers the key once. Each service still issues its own single-use challenge
and validates the payload for its operation. APNW also applies its distribution
and signed fraud-receipt policy before provisioning a channel.

Use a stable scope for one trusted backend and environment. Development and
production need different scopes and separate Worker databases. Logical app IDs
also separate key state. Sharing applies within one app installation; keys are
not shared between different apps or devices. GatewayClient's default identity
remains scoped to its gateway origin unless an identity is supplied explicitly.

## Persistence and ordering

The default Keychain store uses
`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`. It stores the Apple key ID,
enrollment status, and any pending enrollment proof. The hardware private key
stays with Apple's App Attest service. Recreating clients with the same scope
and app ID reuses the stored key.

The identity serializes enrollment, assertion generation, and transmission per
scope/app ID within the process, including separate identity instances. For a
streaming response, return from the send closure after response headers arrive.
This preserves global assertion-counter ordering across service audiences.
Use the main app for App Attest; this queue does not coordinate separate
processes or extensions.

A lost enrollment response does not immediately replace the key. Pending
proofs retain their original endpoint and optional challenge ID, and are retried
through that endpoint. After relaunch, if another service is used first while
enrollment is still pending, the identity throws
`pendingEnrollmentEndpointUnavailable`; use the original client to resume.
Server registration loss, an expired pending challenge, or Apple's invalid-key
error triggers bounded key recovery. Ordinary network failures preserve state.

Enrollment is independent of permission to use a service. The shared Worker
retains an authentic key even when its build is denied. A verified enrollment
may return HTTP 403 with `registered: true`. The identity keeps that key and signs
the operation, whose server applies its current policy to the signed proof.
Policy changes and app updates therefore reuse the enrollment. Requests denied
by policy have no protected business effect and are never replayed automatically.

The Keychain record has a versioned enrollment state: created, pending,
registered, rejected, or requiring replacement. Pending state contains the
original proof, challenge, and endpoint together. Older records migrate without
losing a registered key or a complete pending proof. Old consumed proofs without
usable evidence get one replacement after checking server registration.

Challenges distinguish `keyStatus` from service eligibility. A revoked key stays
registered and reports a denial without automatic replacement. APNW reports
`serviceStatus: "receipt_expired"` when a receipt can no longer be refreshed.
The identity throws `AppAttestError.enrollmentRenewalRequired` and preserves the
key so Gateway can continue using it.

For that explicit recovery condition, call `try await identity.resetEnrollment()`.
The next request enrolls one replacement key, shared by both services. Reset is
serialized with signed requests. It does not replay a protected operation.
APNW refreshes usable receipts on the server before expiry.

Older servers that discard policy-denied enrollments remain supported with
bounded behavior. The identity reconciles registration after a denial. If no
registration exists, it keeps a rejected state until an explicit reset. Deploy
the updated shared Worker before rolling out clients. No local executable
identifier, build fingerprint, policy-pair history, or cooldown is required.

## Other service adapters

`AppAttestEndpoint` takes a stable endpoint ID and asynchronous challenge and
attestation closures. Challenge adapters return the exact UTF-8 challenge used
by the shared Worker and may attach a service-specific challenge ID.
Forward the optional `buildPolicyId` from enrollment challenges. For a 403
`build_not_allowed`, throw `AppAttestBuildRejection(buildPolicyId: revision, registered: registered)`
using the revision on the **denial response** and pass its `registered` field.
The policy may have changed since the challenge. Legacy `AppAttestError.server(status: 403, code: "build_not_allowed")`
errors trigger registration reconciliation. A confirmed registration proceeds
to a signed request. The operation returns its normal HTTP response, including
any policy denial. An unregistered legacy denial throws `AppAttestError.server`.

```swift
let result = try await identity.withAssertion(
    using: endpoint,
    payload: { challenge in /* exact canonical bytes */ Data(challenge.utf8) },
    send: { proof in
        // Attach proof.keyId, proof.challenge, proof.assertion and, if needed,
        // proof.challengeId to the service request. Return its response.
        try await sendRequest(proof)
    }
)
```

The identity hashes the payload with SHA-256 before asking Apple to generate
the assertion. The server must bind those same bytes to its operation. See the
gateway and APNW adapters for their complete wire formats.

The default failure policy is `.fail`. `.allowUnauthenticated` calls the send
closure with `nil` only when preparation fails; it never retries a failed signed
send. Cancellation always propagates. APNW uses `.fail`; gateway's rollout
policy permits unsigned traffic while its server policy remains in observation.
Unsupported devices and simulators cannot produce App Attest proofs. Gateway
developer credentials remain a separate, app-scoped development option.

## Verification

Run `swift test -Xswiftc -strict-concurrency=complete` on macOS. Tests inject
`AppAttestService` and `AppAttestKeyStore` implementations and cover sharing,
ordering, persistence, audience-specific recovery, and failure policies. A
signed host app on a supported physical device is still required to verify
live Apple enrollment and entitlements.
