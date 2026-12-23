# Notification service integration

App Attest provisioning belongs in the main app. Notification Service, Share,
Messages, and other extensions must not attempt App Attest setup.

## Local secrets

Generate independent 32-byte random values using `SecRandomCopyBytes` for:

- channel capability;
- channel administrator capability;
- installation ID;
- installation capability.

Encode them as unpadded base64url. Store installation values and the App Attest
key ID with a ThisDeviceOnly Keychain accessibility class such as
`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`. Store channel values only
for active collaborations.

Never put an APNW capability in `UserDefaults`, a URL, logs, analytics,
notifications, or plaintext CloudKit fields.

## App Attest lifecycle

Import `AppServices` and use its `APNWProvisioningClient` with a persistent
`AppAttestIdentity`. The SDK requires iOS 16+, macOS 12+, tvOS 15+, or watchOS 9+.
Pass that same identity to `GatewayClient` when both
services use the shared backend. This enrolls once and serializes signed sends
across services. See [shared identity example](../README.md#sharing-enrollment-with-apnw).

For a custom client, the lifecycle is:

1. Call `DCAppAttestService.shared.generateKey()` once and immediately persist
   the returned key ID. The private key cannot be rediscovered.
2. Obtain an `attest_key` challenge. If `registered` is true, reuse the shared
   enrollment and proceed to provisioning. Otherwise, call
   `attestKey(_:clientDataHash:)` using `SHA256(challengeBytes)`.
3. Register the attestation with APNW.
4. For each new channel, obtain a `provision_channel` challenge while presenting
   the channel and administrator capabilities.
5. Calculate the exact binding in [notification API](https://github.com/twodayslate/apnw/blob/main/docs/api.md), serialize assertion
   generation and transmission per key across all services, and call
   `generateAssertion(_:clientDataHash:)`.
6. Submit the assertion and retain the channel only after APNW confirms
   provisioning.

Keep development and production key IDs separate. Development App Attest
evidence is rejected by production. A missing/unsupported App Attest service has
no anonymous fallback in v1; show a recoverable setup error instead of creating
an unprotected channel.

If the server rejects a stored key because it was lost during restore,
reinstallation, or device transfer, generate and attest a new key. Do not loop
key generation on ordinary network failures.

## Capability distribution

Place the channel capability in the collaboration's end-to-end encrypted
CloudKit pairing payload. Distribute the administrator capability only to the
role that may close/rotate the channel. Never distribute an installation
capability.

App Attest does not decide who belongs to a collaboration. Confirm CloudKit
membership changes before distributing a replacement channel capability.

## APNs registration

After notification authorization, call
`registerForRemoteNotifications()`. In the application delegate token callback:

1. Convert the APNs token bytes to lowercase hexadecimal.
2. Register it for each active APNW channel with the stable installation ID and
   installation capability.
3. Repeat after every app launch/token callback; APNs tokens can change.

On logout, leave, block, iCloud-account change, or collaboration removal,
unregister the installation from affected channels. Treat an already-absent
response as success.

## Private support notifications

For notifications sent by an authorized operator to this installation, use a
dedicated private inbox instead of a shared collaboration channel. Generate and
persist a separate set of all four credentials above in ThisDeviceOnly Keychain
items. Do not distribute them to collaborators or embed them in app source.

After APNs supplies its token bytes in the main app:

```swift
let registration = try await notifications.registerInbox(
    channelCapability: inboxChannelCapability,
    administratorCapability: inboxAdministratorCapability,
    installationID: inboxInstallationID,
    installationCapability: inboxInstallationCapability,
    deviceToken: deviceToken
)
// An opaque support address, safe to show to the person requesting support.
let supportRecipientID = registration.recipientID
```

`notifications` is the `APNWProvisioningClient` from the shared identity example.
The four credential variables above come from your persistent Keychain store;
`deviceToken` is the `Data` passed to the APNs registration callback. Repeat with
the same credentials for every token callback, including after relaunch. The
client binds the entire registration to a fresh App Attest assertion and
serializes it with Gateway requests. It never falls back to unsigned
registration. HTTP rejections throw `AppAttestError.server`.

The returned `recipientID` does not authorize sending or reveal the token.
Gateway Explorer validates an authorized operator's Cloudflare Access identity
and calls APNW through a private service binding. Keep APNs provider credentials
and inbox capabilities out of Explorer and browser storage.

On logout or account switching, stop scheduling registrations for the old
identity context, then stop delivery before discarding local secrets:

```swift
try await notifications.unregisterInbox(
    channelCapability: inboxChannelCapability,
    installationID: inboxInstallationID,
    installationCapability: inboxInstallationCapability
)
```

Unregistration waits for earlier requests in the shared identity queue,
including registrations through other clients using the same app and scope in
this process. It requires only the inbox capabilities, without App Attest setup
or an assertion. Unregistration is idempotent and reserves the old owner. If
revocation fails, retain the credentials and retry; do not claim it succeeded.
APNs can still deliver a push it previously accepted. Start a fresh inbox when changing the
installation's identity context. There is no user-account or multi-device
directory: authenticated account-to-recipient mapping belongs to your app's
backend. This API targets one installation.

Deploy the corresponding [APNW private-inbox backend](https://github.com/twodayslate/apnw/blob/main/docs/private-inboxes.md)
before calling this API. Current shared App Attest enrollment and APNW fraud
policy are required; a simulator does not get an unsigned registration path.

## Durable client outbox

Create an outbox row in the same local transaction that records the
CloudKit-bound app event:

- one random lowercase UUIDv4;
- one RFC3339 creation timestamp;
- application-defined APNW event name;
- canonical JSON data, preferably only opaque local identifiers;
- channel reference;
- optional sender installation ID;
- retry state.

Every retry must reuse the exact UUID, timestamp, event, data, and exclusion.
Delete the outbox row only after APNW accepts it. Retry transport failures and
`429`, `5xx`, or queued acceptance with exponential backoff and jitter. Expire
the row at 72 hours; never mint a new UUID for the same logical event.

The Messages extension may write the local/CloudKit mutation and outbox row.
The main app or an existing background synchronization path performs APNW
network delivery.

## Notification handling

APNW alerts contain generic fallback copy and set `mutable-content`. The
versioned `apnw` envelope contains the event name and publisher-supplied data.
A Notification Service Extension may use an opaque identifier from that data
to resolve authorized App Group or CloudKit state, decrypt it locally, and
replace the fallback copy or add an attachment.

The extension must tolerate missing, stale, revoked, or unavailable records and
complete with the generic fallback before its execution deadline. Apply local
privacy settings before decrypting or attaching sensitive media. Treat CloudKit
as authoritative; notification data is an untrusted hint from a channel member.
