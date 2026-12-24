# ChainSdk Interface Contract

| Item | Value |
|---|---|
| Package | `chain-sdk` `0.6.0` |
| Base | single `did-sdk` `0.7.0` |
| Nature | server-side Rust library (`ChainSdk` contract over Mock/Centralized backends) |
| Backends | `Mock`, `Centralized`; the `Chain` backend is not implemented |
| Normative | This document is the normative source for the chain-sdk public interface, role/capability gates, key namespaces, backend boundary behavior, attestation policy and service-issuance/verification integration. did-sdk-owned types, hashing, proof formats and key storage are defined by the did-sdk contract. |
| Trust model | [Trusted-Service-Environment.md](https://github.com/metercai/chain-owner/blob/main/docs/guides/Trusted-Service-Environment.md) is authoritative for the cross-contract concepts of Principal, Key, Role, Credential, Anchor, VC and Proof. This contract remains authoritative for the chain-sdk interface. |

## Related contract

[DidSdk Interface Contract](https://github.com/metercai/did-sdk/blob/main/docs/DidSdk-Interface-Contract.md) is the normative contract for the `did-sdk` base that this library builds on: DID methods, VC wallet/storage, `VerifiableCredential`/`VerifiablePresentation`/`Disclosure`, `VerificationReason`, VC/SD hashing and signing inputs, `KeyVault`/`keyvault-core`, `self-identity` (`SelfIdentityManager`), the did-sdk `SelfIdentityBindingProvider`, and the shared anchor evidence verification layer (`AnchorRecord`/`AttestedAnchor`/`TrustAnchorStore` and the G8 proof, lifecycle and VC-binding checks).

**Trust-model position.** `ServiceID` and `participant_id` are stable Principal identifiers in
the chain-owner model; a `ServiceDID`, `IssuerDID` or `controller_did` is a key expression. Anchor
records are public minimal Credentials, service/participant records are authoritative state, and
G8 attestations are Proofs. This contract consumes those model inputs through explicit APIs but
does not redefine their cross-contract meaning.

---

## 1. Position and boundaries

`chain-sdk` is a server-side Rust library built on the **single** `did-sdk` base. It re-exports `did_sdk` and `did_sdk::keyvault_core` and adds the service-side chain capability: the `ChainSdk` trait, anchor/participant/DID-record access, anchor writes, participant assertion signing, event subscription, `did:web` resolution, service-identity runtime helpers, and coordination of did-sdk VC issuance/verification with chain records. Anchor evidence types and G8 proof, lifecycle and VC-binding verification come from the shared did-sdk layer; chain-sdk only re-exports types and adapts errors.

Dependency direction:

```text
service application -> chain-sdk -> did-sdk -> keyvault-core (internal to did-sdk)
```

There is one did-sdk base for both user-side and service-side use. chain-sdk is not a second DID base SDK and does not introduce a client/server did-sdk split.

| Concern | Owner |
|---|---|
| DID methods (`did:key`/`did:peer`), VC wallet/storage, VC/VP/disclosure verification mechanics, SD hashing, VC/VP signing inputs and proofs | did-sdk |
| Anchor evidence types (`AnchorRecord`, `AnchorSubject`, `AnchorType`, `AnchorProfileClass`, `AnchorProof`, `AttestedAnchor`), G8 attestation verification, anchor lifecycle/VC-binding checks and `TrustAnchorStore` | did-sdk; chain-sdk re-exports the types and delegates verification |
| Anchor and participant reads/writes, self-management, chain DID-record resolution, assertion signing, event subscription | chain-sdk |
| VC selective-disclosure issuance/verification coordination with chain anchors, issuer authorization and credential status | chain-sdk (delegating the VC/SD mechanics to did-sdk) |
| Service DIDs (`ServiceDID`/`IssuerDID`) and binding records; local DID lifecycle and state | did-sdk `SelfIdentityManager`, exposed through chain-sdk `LocalServiceIdentity`/`ServiceIdentityManager` |
| Service-registry state | consumed by chain-sdk; registry administration is outside this API |
| Private keys | `keyvault-core`; chain-sdk selects `KeyId`s and enforces namespaces |
| Anchor-attestation signer | external service-side key; chain-sdk pins its `did:key` as `attestation_trust_root` and delegates proof verification to did-sdk |
| Centralized chain service transport and protocol | a separate service contract; this document defines only the SDK-visible boundary |

**Non-goals.** chain-sdk is not a user-side application SDK and not a DID base replacement; it does not administer service-registry records; it does not implement the `Chain` backend; it provides no Python/Node/WASM bindings, hardware HSM integration, or BBS+ selective disclosure. The Centralized chain service's endpoint layout is not part of this document.

---

## 2. Roles, backends and capabilities

### 2.1 Service role: `SdkRole`

| Variant | Capabilities | Loads `KeyVault` |
|---|---|---|
| `Verifier` | all reads (anchors, participants, DIDs, events); SD verification | no |
| `Issuer` | every `Verifier` read, plus anchor writes, self-management, participant assertion signing, and SD issuance | yes; `chain-account/` plus `participant-did/` (or `issuer-did/`) |

`Verifier ⊂ Issuer`: there is no signing-capable role that cannot verify. The configured `role` accepts `verifier` and `issuer` only.

`SdkRole` is a local runtime capability selection, not a Principal class and not a W3C
Credential issuer/verifier role. `ChainRole` below is registry data about a Participant;
`ServiceDidRole` is a binding role. The context of each Role is defined in the trust model.

### 2.2 Chain-derived role: `ChainRole`

`ParticipantRecord.chain_role` is a chain-derived enum with literal values `Verifier`, `Issuer`, and `ChainOwner`. It is record data, not a local instantiation choice; `SdkRole` alone decides which keys and local capabilities are loaded. chain-sdk's SD verification accepts `ChainRole::Issuer` or `ChainRole::ChainOwner` as an authorized issuer participant (subject to the other issuer checks), and Mock permits the submitter, or a participant whose chain record is `ChainRole::ChainOwner`, to revoke or renew an anchor.

### 2.3 Backends

`ChainSdkMode` has two values, `Mock` and `Centralized`. `Mock` is fully in-process. `Centralized` uses the configured chain service over HTTP, plus a WebSocket event stream. The `Chain` backend is **not implemented**: there is no `Chain` mode value, no chain-node dependency, and the `chain_endpoint`, `require_finalized_node`, and `valid_until_refresh_window_secs` configuration fields are reserved with no runtime effect.

| Backend | `Verifier` | `Issuer` |
|---|---|---|
| `Mock` | in-process reads; no `KeyVault`; assertion signing returns `SignerUnavailable` | in-process reads/writes; two configured keys |
| `Centralized` | reads through the configured chain service; no `KeyVault` | signed writes through the configured chain service; assertion signing |
| `Chain` | not implemented | not implemented |

Privilege violations are identical across backends:

| Call | `Verifier` | `Issuer` |
|---|---|---|
| write methods (`create_anchor`, `revoke_anchor`, `renew_anchor`) | `Unauthorized` | allowed |
| `update_*` for another participant | `Unauthorized` | `Unauthorized` |
| `sign_participant_assertion` | `SignerUnavailable` | allowed when `issuer_signing` is enabled |

### 2.4 Capabilities

`ChainSdk::capabilities()` returns the effective `Capabilities` after role convergence (`Capabilities::effective_for(role)`). `issuer_signing` is forced to `false` for `Verifier`; the other flags are unchanged.

| Flag | Default | Effect when disabled |
|---|---|---|
| `did_resolution` | `true` | `resolve_did`, `resolve_did_key`, `resolve_did_web`, and `verify_sd_presentation` return `Unsupported` |
| `vc_wallet` | `true` | `issue_sd_credential` and `verify_sd_presentation` return `Unsupported`; `preflight` skips the Centralized trust-root requirement for this capability |
| `issuer_signing` | `true` | `sign_participant_assertion` and `issue_sd_credential` return `SignerUnavailable`; reads and Issuer writes are unaffected |

---

## 3. Public API

### 3.1 `ChainSdk` trait

```rust
#[async_trait]
pub trait ChainSdk: SelectiveDisclosure + Send + Sync {
    fn participant_did(&self) -> &str;
    fn capabilities(&self) -> Capabilities;
    fn set_request_handler(&self, handler: Arc<dyn did_sdk::RequestHandler>);

    async fn preflight(&self) -> Result<(), ChainSdkError>;
    async fn health_check(&self) -> Result<HealthStatus, ChainSdkError>;

    async fn get_anchor(&self, anchor_id: &str) -> Result<AnchorRecord, ChainSdkError>;
    async fn get_anchor_fresh(&self, anchor_id: &str) -> Result<AnchorRecord, ChainSdkError>;
    async fn get_anchor_for_verification(
        &self,
        anchor_id: &str,
    ) -> Result<AnchorRecord, ChainSdkError>;
    async fn get_anchor_attested(
        &self,
        anchor_id: &str,
        nonce: &str,
    ) -> Result<AttestedAnchor, ChainSdkError>;
    // default implementation; see §7.4
    async fn get_host_identity_status(
        &self,
        host_id: &str,
        nonce: &str,
    ) -> Result<AttestedHostIdentityStatus, ChainSdkError>;
    async fn list_anchors(
        &self,
        anchor_type: Option<AnchorType>,
        submitter_id: Option<u32>,
    ) -> Result<Vec<AnchorRecord>, ChainSdkError>;
    async fn list_anchors_by_subject(
        &self,
        subject: &str,
        anchor_type: Option<AnchorType>,
    ) -> Result<Vec<AnchorSummary>, ChainSdkError>;
    // default implementation; see §7.4
    async fn check_credential_status(
        &self,
        vc: &did_sdk::VerifiableCredential,
    ) -> Result<Option<did_sdk::CredentialStatus>, ChainSdkError>;

    async fn get_participant(&self, participant_id: u32) -> Result<ParticipantRecord, ChainSdkError>;
    async fn get_participant_by_did(&self, did: &str) -> Result<Option<ParticipantRecord>, ChainSdkError>;
    async fn get_participant_attested(&self, participant_id: u32, nonce: &str) -> Result<AttestedParticipant, ChainSdkError>;
    async fn get_participant_by_did_attested(&self, did: &str, nonce: &str) -> Result<Option<AttestedParticipant>, ChainSdkError>;
    async fn get_participant_for_verification(&self, participant_id: u32) -> Result<ParticipantRecord, ChainSdkError>;
    async fn get_participant_by_did_for_verification(&self, did: &str) -> Result<Option<ParticipantRecord>, ChainSdkError>;
    async fn list_participants(&self) -> Result<Vec<ParticipantRecord>, ChainSdkError>;

    async fn resolve_did(&self, did: &str) -> Result<Option<DidRecord>, ChainSdkError>;
    fn resolve_did_key(&self, did: &str) -> Result<Ed25519PublicKey, ChainSdkError>;
    async fn resolve_did_web(&self, did: &str) -> Result<DidDocument, ChainSdkError>;

    async fn create_anchor(
        &self,
        anchor_type: AnchorType,
        payload_hash: &str,
        valid_until: u64,
    ) -> Result<String, ChainSdkError>;
    async fn create_anchor_with_options(
        &self,
        anchor_type: AnchorType,
        payload_hash: &str,
        valid_until: u64,
        options: AnchorCreateOptions,
    ) -> Result<String, ChainSdkError>;
    // default implementation; see §7.4
    async fn register_host_identity_anchor(
        &self,
        anchor: &HostIdentityAnchor,
    ) -> Result<HostIdentityAnchorRegistration, ChainSdkError>;
    async fn offer_service_host_binding(
        &self,
        service_id: &str,
        host_id: &str,
        initial_host_key_binding_hash: &str,
        initial_hkb_generation: u64,
    ) -> Result<HostBindingClaims, ChainSdkError>;
    async fn issue_service_host_binding(
        &self,
        claims: &HostBindingClaims,
        host_acceptance: &HostExecutionProof,
    ) -> Result<PrincipalHostBinding, ChainSdkError>;
    async fn revoke_anchor(&self, anchor_id: &str) -> Result<(), ChainSdkError>;
    async fn renew_anchor(&self, anchor_id: &str, new_valid_until: u64) -> Result<(), ChainSdkError>;

    async fn update_controller_did(
        &self,
        participant_id: u32,
        new_controller_did: &str,
        new_did_signature: &[u8],
    ) -> Result<(), ChainSdkError>;

    async fn sign_participant_assertion(
        &self,
        payload: &[u8],
        purpose: AssertionPurpose,
    ) -> Result<Ed25519Signature, ChainSdkError>;

    fn subscribe_event(
        &self,
        event_name: &str,
        callback: Box<dyn Fn(EventData) + Send + Sync>,
    ) -> Result<Unsubscribe, ChainSdkError>;
}

pub type Unsubscribe = Box<dyn FnOnce() + Send + Sync>;
```

Semantics:

- `participant_did()` returns the local controller DID and is the issuer DID for issued VCs. A successful local `update_controller_did` updates it for later operations; a change made outside the instance requires a rebuild/restart.
- `valid_until == 0` means permanent. Replacing a permanent anchor returns `AnchorPermanent`; revoking an already revoked anchor returns `AnchorRevoked`. `create_anchor` is `create_anchor_with_options(..., AnchorCreateOptions::default())`.
- `update_controller_did` may address only the instance's own `participant_id`; otherwise `Unauthorized`. Other participant-record administration, including root-managed `authorized_domains` updates, is outside this API. `update_controller_did` requires the new-controller governance proof envelope in `new_did_signature`; it is sent as lowercase hex alongside `controller_did`. The Centralized service verifies the proof and its did:key/did:web controller binding. The Mock backend requires a non-empty value but does not implement chain-owner governance proof verification.
- `subscribe_event` is synchronous and `Unsubscribe` is `FnOnce`. The `"*"` event name subscribes to all events. Implementations never hold the callback table lock across an `await`. A panicking subscriber is caught and does not block other subscribers.
- `set_request_handler` installs the host policy that did-sdk calls for confirmation. chain-sdk wraps that handler so every callback is bounded by a 30-second timeout. There is no default handler; a confirmation-required operation without one fails closed with `ConfirmationUnavailable`.
- `preflight` fails with `ConfigError` when `mode = centralized`, `vc_wallet` is enabled, and `attestation_trust_root` is absent. For an `Issuer` it then loads both configured keys; for a `Verifier` it loads no keys and otherwise returns `Ok`.
- `health_check` reports the active backend mode. Centralized health failures are returned as `HealthStatus { healthy: false, .. }` rather than as an error.
- `get_anchor` may be backed by a per-anchor cache (Centralized) and is **not** the authenticated read for security decisions. `get_anchor_fresh` bypasses that cache. `get_anchor_for_verification` is the authenticated verification read; see §6.2–§6.3. `get_anchor_attested` returns the anchor together with a nonce-bound attestation; Mock does not support it.
- `list_anchors_by_subject` requires a non-empty subject and returns the public `AnchorSummary` projection. Both implementations apply a client-side filter for non-revoked, unexpired entries, the requested anchor type, and case-insensitive subject equality. The unscoped `list_anchors` method is deprecated: the chain-owner service requires a subject and rejects unscoped listing, so chain-owner callers must use `list_anchors_by_subject`. No unscoped enumeration is added to the service.
- `get_participant` and `get_participant_by_did` are discovery/admin reads; they are **not** attested and must not be used for an authorization decision. `get_participant_attested` / `get_participant_by_did_attested` return chain-owner participant attestations and fail closed without `attestation_trust_root`; `get_participant_for_verification` / `get_participant_by_did_for_verification` use a fresh nonce and verify the attestation before returning a parsed record. `get_participant_by_did` returns `Ok(None)` for an unknown DID; `resolve_did` returns the backend's on-chain DID record and is not delegated to did-sdk. `resolve_did_key` is an offline `did:key` decode. `resolve_did_web` is the chain-sdk service extension described in §5.4.
- `AssertionPurpose` is advisory and is not part of the signed bytes (did-sdk's VC signing input already carries domain separation). Callers must add their own domain separation inside `payload`.
- The `chain_sdk::config::Capabilities` value is available both from `capabilities()` and from the configuration types in §8.

### 3.2 `SelectiveDisclosure` (supertrait)

```rust
#[async_trait]
pub trait SelectiveDisclosure: Send + Sync {
    async fn issue_sd_credential(
        self: Arc<Self>,
        request: SdIssueRequest,
    ) -> Result<SdIssuedCredential, ChainSdkError>;

    async fn verify_sd_presentation(
        &self,
        presentation: &SdPresentation,
        expected: &SdExpected,
    ) -> Result<SdVerificationReport, ChainSdkError>;
}
```

`SdPresentation` is `did_sdk::VerifiablePresentation`; `SdDisclosure` is `did_sdk::Disclosure`. Issuance and verification semantics are in §7.

### 3.3 Public data types

| Type | Fields / values |
|---|---|
| `ParticipantRecord` | `participant_id: u32`, `controller_did: String`, `operator: String` (SS58), `chain_role: ChainRole`, `business_types: Vec<BusinessType>`, `authorized_domains: Vec<String>`, `active: bool` |
| `AnchorRecord` | `anchor_id`, `anchor_type: AnchorType`, `submitter_id: u32`, `issuer_did: String`, `delegated_by_did: Option<String>`, `payload_hash: String`, `revoked: bool`, `created_at: u64`, `valid_until: u64`, `subject: Option<AnchorSubject>`, `public_payload: Option<serde_json::Value>`, `service_id: Option<String>`, and optional host-grounded profile evidence (`profile`, `issuer_host`, `issuer_host_proof`, `subject_host`) |
| `AnchorSummary` | public subject-scoped projection: `anchor_id`, `anchor_type`, `issuer_did`, `payload_hash`, `revoked`, `created_at`, `valid_until`, `subject`, `public_payload` (no submitter/delegation/service fields) |
| `AnchorCreateOptions` | `subject: Option<AnchorSubject>`, `public_payload: Option<serde_json::Value>`, `service_id: Option<String>`, `idempotency_key: Option<String>`, `profile: Option<String>`, `issuer_host: Option<HostRef>`, `issuer_host_proof: Option<HostExecutionProof>`, `subject_host: Option<String>` |
| `AnchorSubject` | `Email(String)`, `Domain(String)`, or `Host(String)`; JSON `{"kind":"Email|Domain|Host","value":"..."}`; Host carries a HostID |
| `HostIdentityAnchor` | did-sdk Host-signed Host currentness/capability evidence; re-exported for `register_host_identity_anchor` |
| `HostIdentityAnchorRegistration` | chain-sdk result: `anchor_id` plus chain-owner G8 `AttestedAnchor` over the stored record |
| `HostBindingClaims` | did-sdk Service/HostedPrincipal HostBinding claim set; re-exported for Service HostBinding authority requests |
| `HostExecutionProof` | did-sdk Host execution proof; the target Host signs `host_acceptance` locally |
| `PrincipalHostBinding` | did-sdk authority-signed HostBinding credential returned by chain-owner |
| `HostContext` | did-sdk process-level Host signing context; re-exported for host adapters. chain-sdk never creates a Host or HostContext itself. |
| `HostRuntime` | did-sdk Host main/child runtime used by product adapters to establish a HostContext; re-exported for those adapters. |
| `AttestedHostIdentityStatus` | chain-owner G8 currentness evidence returned by `get_host_identity_status`; re-exported but not trusted by the proxy |
| `AnchorProof` | `version: u8`, `nonce: String`, `attested_at: u64`, `signer: String`, `signature: String` |
| `AttestedAnchor` | `anchor_json: String`, `proof: AnchorProof` |
| `AttestedParticipant` | `participant_json: String`, `proof: AnchorProof` (participant domain) |
| `AttestedService` | `service_json: String`, `proof: AnchorProof` (service domain) |
| `SdIssueRequest` | `credential_type`, `subject_did`, `mandatory_claims`, `disclosable_claims`, `anchor_type: AnchorType` (must be `IssuedVc`), `valid_until`, `anchor_options: AnchorCreateOptions`, `idempotency_key: Option<String>`, `expiration_date: Option<String>`, `credential_status: Option<serde_json::Value>` |
| `SdIssuedCredential` | `credential: did_sdk::VerifiableCredential`, `disclosures: Vec<SdDisclosure>`, `anchor_id: String`, `payload_hash: String` |
| `SdExpected` | `challenge: String`, `domain: String` |
| `SdVerificationReport` | `verified: bool`, `anchor_id: String` (first credential), `disclosed: BTreeMap<String, Value>`, `undisclosed_count: usize`, `credential_anchor_ids: Vec<String>`, `credential_disclosures: Vec<BTreeMap<String, Value>>` |
| `DidRecord` | `did: String`, `doc_hash: Option<String>`, `owner: Option<String>`, `block_number: Option<u64>` |
| `DidDocument` | `id: String`, `verification_methods: Vec<VerificationMethod>` |
| `VerificationMethod` | `id`, `controller`, `public_key_bytes: Vec<u8>` |
| `EventData` | `event_name: String`, `anchor_id: Option<String>`, `participant_id: Option<u32>`, `block_number: Option<u64>`, `payload: serde_json::Value` |
| `HealthStatus` | `healthy: bool`, `mode: String`, `detail: Option<String>`, `block_number: Option<u64>` |
| `Ed25519Signature` / `Sr25519Signature` | newtype over `Vec<u8>` |
| `Ed25519PublicKey` | newtype over `[u8; 32]` |
| `AnchorType` | `EmailBinding`, `DomainControl`, `KeyEncryption`, `HostIdentityAnchor`, `DidDocument`, `Warrant`, `Delegation`, `OrgMembership`, `IssuedVc`, `GatewayAccess`, `Custom(String)`; JSON `{"kind":"EmailBinding"}` or `{"kind":"Custom","name":"..."}` |
| `BusinessType` | `ChainOwner`, `LegalAnchor`, `CarrierWitness`, `AppMembership`, `EmailBinding`, `DomainControl`, `EmailGateway`, `RelyingParty`, `Warrant`, `Delegation`; descriptive metadata only, never authorization input |
| `AssertionPurpose` | `ParticipantRegistration`, `VcIssuance`, `DelegationAck` |

All records serialize with snake_case field names. Enum names are payload literals and carry no additional semantics in this contract.

`AnchorType::profile_class()` follows the owner-approved profile catalog: core types are
`EmailBinding`, `KeyEncryption`, `DomainControl`, and `HostIdentityAnchor`; `IssuedVc` is an
explicit extension; `DidDocument`, `Warrant`, `Delegation`, `OrgMembership`, `GatewayAccess`, and
`Custom` are removed and remain decodable only for historical records. chain-owner rejects new
registration, creation, and renewal of removed types with 422 `ANCHOR_TYPE_UNSUPPORTED`; chain-sdk
maps that code to `ChainSdkError::InvalidArgument`.

`AnchorRecord`, `AnchorSubject`, `AnchorType`, `AnchorProof`, `AttestedAnchor`,
`AnchorProfileClass`, `HostIdentityAnchor`, `HostIdentityAnchorRegistration`, `HostBindingClaims`,
`HostExecutionProof`, `HostRef`, `PrincipalHostBinding`, `AttestedHostIdentityStatus`,
`HostContext` and `HostRuntime` are re-exported from did-sdk and have one owner. `AnchorSummary` and
`AnchorCreateOptions` remain chain-sdk service-side types.

For the host-grounded core Anchor profiles (`anchor.email-binding/v1`,
`anchor.key-encryption/v1`, `anchor.domain-control/v1`), callers MUST set the four host evidence
options. Chain-sdk forwards them unchanged to chain-owner, which stores them in `AnchorRecord` and
includes them in the G8 attestation. Chain-owner does not decide their trust; clients verify the
stored Host proof/profile with did-sdk `verify_hosted_anchor_claim`.

The opt-in `development-chain-owner-roots` Cargo feature forwards
`did-sdk/development-chain-owner-roots`, compiling the public chain-owner fixture root for
development/test builds only. Production builds must not enable it.

The opt-in `test-host-provider` Cargo feature forwards `did-sdk/test-host-provider`, allowing
test/development adapters to initialize a HostRuntime with injected fingerprint providers and
HostSeed storage. Production builds must not enable it.

### 3.4 Errors

`ChainSdkError`:

| Group | Variants |
|---|---|
| Anchor | `AnchorNotFound`, `AnchorTypeNotRegistered`, `AnchorPermanent`, `AnchorRevoked`, `AnchorExpired`, `AnchorPayloadMismatch` |
| Host identity | `HostIdentityNotFound`, `HostIdentityInvalid`, `HostIdentityConflict`, `HostIdentityAuthorityRejected` |
| Participant | `ParticipantNotFound`, `ParticipantDidNotFound`, `ParticipantInactive` |
| Access | `Unauthorized`, `KeyNamespaceViolation`, `SignerUnavailable` |
| Transport / configuration | `ChainUnavailable`, `NetworkError`, `ConfigError`, `Unsupported` |
| Input / signing | `InvalidArgument`, `SigningFailed`, `UserRejected`, `ConfirmationUnavailable`, `Timeout` |
| Selective disclosure | `DisclosureHashMismatch`, `DisclosureDuplicate`, `DisclosureAmbiguous`, `DisclosureMissing`, `SdAlgUnsupported` |
| Verification | `VerificationFailed(did_sdk::VerificationReason)` |
| Attestation | `AttestationInvalid` |
| Service identity | `ServiceIdentityNotFound`, `ServiceIdentityBindingInvalid` |

A did-sdk verification outcome with `verified = false` is exposed as `VerificationFailed(reason)` using the stable `did_sdk::VerificationReason`; other did-sdk errors map to a `ChainSdkError` variant. Confirmation failures map from did-sdk as `ConfirmationUnavailable`, `UserRejected`, or `Timeout`; disclosure verification failures use the dedicated SD variants.

Shared `AnchorVerificationError` values are mapped as follows: proof/attestation failures become
`AttestationInvalid`; revoked/expired anchors become `AnchorRevoked`/`AnchorExpired`; payload-hash
mismatch becomes `AnchorPayloadMismatch`; wrong `IssuedVc` type, issuer mismatch, anchor-id
mismatch and credential-hash failures become `InvalidArgument`; missing top-level `anchor_id`
becomes `DisclosureMissing`.

`KeyVaultError` is mapped through one function; no variant is string-matched:

| `KeyVaultError` | `ChainSdkError` |
|---|---|
| `UserRejected` | `UserRejected` (1:1) |
| `KeyNotFound`, `InvalidPassword`, `Locked` | `SignerUnavailable` |
| `NamespaceViolation` | `KeyNamespaceViolation` |
| `SigningFailed`, `DecryptionFailed`, `DerivationFailed` | `SigningFailed` |
| `IoError` | `ChainUnavailable` |
| `KeyAlreadyExists`, `InvalidKeyFormat`, `SerializationError`, `Unsupported`, `AlgorithmMismatch` | `InvalidArgument` |

---

## 4. Keys and role gates

### 4.1 Key namespaces and signing entry points

| Namespace | Algorithm | Use in chain-sdk | Signing entry point |
|---|---|---|---|
| `chain-account/` | sr25519 | Issuer's configured `key_vault.keys.operator`; Centralized write-body signing (and any chain-account protocol work) | `keys::sign_extrinsic` |
| `participant-did/` | ed25519 | Issuer's configured `key_vault.keys.participant_did`; participant assertion and VC issuer signing | `keys::sign_participant_assertion_inner` |
| `issuer-did/` | ed25519 | allowed as the configured `participant_did`; managed as the `IssuerDID` identity by did-sdk `SelfIdentityManager` | same assertion entry point; did-sdk for identity lifecycle |
| `service-did/` | ed25519 | `ServiceDID` identity managed by did-sdk `SelfIdentityManager` through `LocalServiceIdentity` | did-sdk identity lifecycle |

`keys::sign_extrinsic` and `keys::sign_participant_assertion_inner` validate the namespace prefix **before** calling the vault and return `KeyNamespaceViolation` on mismatch; `keyvault-core` independently validates namespace and algorithm. Their return types (`Sr25519Signature` versus `Ed25519Signature`) prevent mixing at the type level. `validate_configured_keys` is public and performs the same configured-prefix checks.

The anchor-attestation signer is separate: its `did:key` is pinned by `attestation_trust_root`, and chain-sdk verifies proofs but does not load or sign with it.

### 4.2 Key provisioning and passwords

Key generation and storage belong to `keyvault-core`; `KeyId`s are derived from keys and chain-sdk never silently creates identity keys. The configured `key_vault.keys.operator` MUST be in `chain-account/`, and `key_vault.keys.participant_did` MUST be in `participant-did/` or `issuer-did/`; both must name existing keys. Use `preflight` at startup to load them and fail fast.

Password resolution applies only to an `Issuer` with `scheme = "file-keystore"`:

```text
explicit key_vault_password override
  -> environment variable named by key_vault.password_env (default CHAIN_KEYSTORE_PASSWORD)
  -> password_file
  -> allow_auto_generate_password
  -> ConfigError
```

`scheme = "memory-keystore"` needs no password. `scheme` accepts `file-keystore` and `memory-keystore`; any other value is a `ConfigError`.

### 4.3 Role gates

Every write and assertion-signing path checks the gate before backend logic or a vault call:

| Method | Gate |
|---|---|
| `create_anchor`, `create_anchor_with_options`, `register_host_identity_anchor`, `offer_service_host_binding`, `issue_service_host_binding`, `revoke_anchor`, `renew_anchor` | `ensure_issuer()` |
| `update_controller_did` | `ensure_self(participant_id)` (Issuer, then own participant id) |
| `sign_participant_assertion` | `ensure_signer()` (Issuer, and `issuer_signing` enabled) |

`business_types` is never consulted for authorization; `authorized_domains` are root-managed by chain-owner governance and chain-sdk does not use them to authorize operations. `ChainRole` is used only by the checks described in §2.2 and §7.3.

### 4.4 Vault injection and host integration

| API | Behavior |
|---|---|
| `resolve_config(overrides)` | Resolve TOML, environment, and explicit overrides into `ChainSdkConfig` |
| `build_key_vault(&config)` | Opens or constructs the vault described by configuration (`file-keystore` requires a resolved password; `memory-keystore` is fresh) |
| `build_chain_sdk`, `build_mock_chain_sdk`, `build_centralized_chain_sdk` | Build the trait object or concrete backend from configuration |
| `build_chain_sdk_with_vault`, `build_centralized_chain_sdk_with_vault`, `build_mock_chain_sdk_with_vault` | Build with a caller-provided vault; the vault is used as-is and no second keystore is opened |
| `build_mock_chain_sdk_with_state`, `build_mock_chain_sdk_with_state_handle`, `build_mock_chain_sdk_with_state_handle_and_vault` | Mock constructors over caller state and/or shared state handle |
| `chain_sdk::{resolve_did_key, verify_ed25519, verify_did_key_signature}` | Offline `did:key` decode and Ed25519 verification helpers |
| `canonical_json(&value)` | Public canonical JSON used by Centralized write signing |
| `ChainDidWebResolver::{new, with_cache_ttl}` | The `did:web` resolver extension (§5.4) |

Rules:

- Vault injection requires `role = Issuer`; a `Verifier` plus injected vault returns `ConfigError`.
- The configured `key_vault.keys` still select and prefix-validate the two `KeyId`s. The `scheme`/`path`/`password_file` settings are not used to open storage in injection mode.
- The injected vault is used unchanged; namespace checks and the two signing entry points remain in force.

---

## 5. Backend behavior

### 5.1 `Mock`

`MockChainSdk` is fully in-process and does not contact a chain service.

- **State.** `MockState` contains anchors, participants, `did_participant` and `account_participant` indexes, registered anchor types, DID records, internal `current_time`, and the anchor sequence. `MockStateHandle` shares an `Arc<RwLock<MockState>>` (`snapshot`, `update`, and the builder constructors); mutations made through the handle do not emit events. If `mock.state_path` is set, existing JSON is loaded and each state-changing SDK write persists atomically (temp file, `sync_all`, rename); external handle mutations require an explicit `persist()`.
- **Fault injection.** `add_failure` accepts `FailureRule::{Latency { op, millis }, Unavailable, Specific { op, error }}`; `set_chain_unavailable(bool)` disables the backend. Injected `Unavailable`/`Specific` failures use the backend error path and are visible to callers.
- **Reads.** `get_anchor`, `get_anchor_fresh`, and `get_anchor_for_verification` read the in-process record; `get_anchor_attested` and `get_host_identity_status` return `Unsupported`. Participant, list, DID-record and subject-scoped anchor reads follow the trait semantics; `list_anchors` sorts by anchor id. `list_anchors_by_subject` requires a non-empty subject.
- **Writes.** `create_anchor_with_options` requires a registered anchor type and a non-empty payload hash, records the caller's `subject`, `public_payload`, and `service_id`, and ignores `idempotency_key`. It creates `anchor:<sequence>` with the current internal time, the current participant DID as `issuer_did`, the instance's participant id as `submitter_id`, and `delegated_by_did = None`. There is no retry in Mock. `register_host_identity_anchor` returns `Unsupported`. `revoke_anchor` rejects an already revoked anchor with `AnchorRevoked`; `renew_anchor` rejects permanent anchors with `AnchorPermanent` and rejects a zero new expiry with `InvalidArgument`. Revoke/renew may address anchors submitted by the instance, or by another submitter when the instance's `chain_role` is `ChainRole::ChainOwner`. Self-updates require that participant to be active and reject a controller DID already bound to another participant.
- **Events.** Successful SDK writes emit `AnchorCreated`, `AnchorRevoked`, `AnchorRenewed`, and `ParticipantUpdated`; `block_number` is the Mock internal time.
- **Test helpers.** `MockChainSdk` exposes `state_handle`, `snapshot`, `persist`, `advance_time`, `add_failure`, and `set_chain_unavailable`.

### 5.2 `Centralized`

The Centralized backend speaks to the configured chain service. This contract defines the SDK boundary; the chain service's endpoint layout and error-code catalogue belong to its own contract.

- **Endpoint and transport.** `centralized_endpoint` is required. The endpoint must use `https`, except that loopback `http` is allowed (`localhost` or a loopback IP). The HTTP client has a 10-second timeout; the event stream uses a WebSocket derived from the configured endpoint.
- **Reads.** `get_anchor` caches successful anchor reads for `cache_ttl_secs` (0 disables; at most 1024 entries, stale/oldest entries evicted). `revoke_anchor` and `renew_anchor` invalidate the affected cache entry. `get_anchor_fresh` bypasses the cache. Optional lookups return `Ok(None)` for a missing participant-by-DID or chain DID record; missing required anchors/participants return `AnchorNotFound`/`ParticipantNotFound`.
- **Authenticated verification reads.** `get_anchor_for_verification` generates a fresh 32-byte nonce (base64url, no padding) and uses the attested read; it never uses the cache. `get_anchor_attested` requires `attestation_trust_root`, validates that the nonce is 1–256 characters, reads the attested anchor, and verifies the proof before returning. A present but unverifiable response fails with `AttestationInvalid`; a 404 fails with `AnchorNotFound`. Both paths fail closed with `ConfigError` when the trust root is not configured, regardless of capability flags. `preflight` reports the missing trust root for `Centralized` with `vc_wallet` enabled.
- **Host identity proxy.** `get_host_identity_status` validates the caller nonce (1–256 characters), calls `GET /hosts/{host_id}/identity-status?nonce=...`, and returns the raw `AttestedHostIdentityStatus`; it does not assert a trust root or accept/reject the G8 proof. Clients must verify it locally with did-sdk's preloaded chain-owner roots and generation pin. `register_host_identity_anchor` is Issuer-only, posts the exact Host-signed `HostIdentityAnchor` JSON to `POST /host-identity-anchors` with op `register_host_identity_anchor`, and returns `HostIdentityAnchorRegistration` containing the anchor id and the chain-owner G8 `AttestedAnchor` issued for the write request. chain-sdk does not validate HostBindings, Host proofs or current pointers; chain-owner and client verification remain authoritative. Mock inherits the default `Unsupported` implementations.
- **Service HostBinding authority proxy.** `offer_service_host_binding` calls
  `POST /service-host-bindings/offer` with op `offer_service_host_binding` and returns the
  unsigned `HostBindingClaims`; `issue_service_host_binding` calls
  `POST /service-host-bindings` with op `issue_service_host_binding` and returns the authority-signed
  `PrincipalHostBinding`. Both are Issuer-only transport calls to chain-owner's Service HostBinding
  authority surface. The caller must be root or an approved platform authority for the service.
  chain-sdk signs only the request-authentication envelope; it never signs the authority proof or
  the target Host's acceptance proof. Mock inherits the default `Unsupported` implementations.
- **Write authentication v2.** Issuer writes are signed with the configured `chain-account/` key. The signed preimage is `ChainOwnerRequest-v2\n{method}\n{path_and_query}\n{op}\n{timestamp}\n{nonce}\n{canonical_json(body)}` (the final line has no trailing newline). `method` is uppercase HTTP method, `path_and_query` is the exact request path plus query, `timestamp` is Unix seconds (client generated current time), and `nonce` is a 32-lowercase-hex-character 128-bit value generated with `getrandom`. Headers are `x-chain-version: 2`, `x-chain-timestamp`, `x-chain-nonce`, `x-chain-signer: <KeyId>`, `x-chain-signature: <lowercase hex sr25519 signature>`, and `x-chain-op: <op>`. `canonical_json` sorts object keys recursively, preserves array order, uses compact separators and UTF-8, and rejects floating-point numbers (`InvalidArgument`). v1 (`op || "\n" || canonical_json(body)`) is no longer emitted or accepted after this breaking change.
- **Error mapping.** The service's structured error body is `{ code, message, request_id?, details }`, read with a 16 KiB limit. `request_id` is optional and not required from the service. Known not-found, anchor-lifecycle, participant, authorization, conflict/validation, and internal/unavailable conditions map to the corresponding `ChainSdkError`; an absent, oversized, malformed, or unknown body falls back to status mapping: 401/403 → `Unauthorized`, 409 → `InvalidArgument`, 5xx → `ChainUnavailable`, otherwise `NetworkError`. Read response bodies are limited to 16 MiB. Revoke/renew conflicts that identify an already revoked/permanent anchor map to `AnchorRevoked`/`AnchorPermanent`. Host identity codes map to typed variants: `HOST_IDENTITY_NOT_FOUND` → `HostIdentityNotFound`, `INVALID_HOST_IDENTITY_ANCHOR`/`HOST_IDENTITY_KEY_NOT_ACTIVE` → `HostIdentityInvalid`, `HOST_IDENTITY_CONFLICT`/`HOST_IDENTITY_POINTER_CHANGED`/`HOST_IDENTITY_AUTHORITY_CHANGED` → `HostIdentityConflict`, and `HOST_IDENTITY_AUTHORITY_NOT_ACTIVE` → `HostIdentityAuthorityRejected`. HostBinding codes map as follows: `INVALID_HOST_BINDING`/`HOST_BINDING_OFFER_STALE` → `HostIdentityInvalid`, `HOST_BINDING_REVOKED`/`HOST_BINDING_HASH_CONFLICT` → `HostIdentityConflict`, `HOST_BINDING_NOT_FOUND` → `HostIdentityNotFound`, and `HOST_BINDING_AUTHORITY_DISABLED`/`HOST_AUTHORITY_UNAVAILABLE` → `ChainUnavailable` (the former `SERVICE_HOST_BINDING_AUTHORITY_DISABLED` is also accepted).
- **Idempotency and retry.** `create_anchor_with_options` (and therefore `create_anchor`) performs at most **3 total attempts** on `NetworkError` or `ChainUnavailable`, and only when an anchor idempotency key is present. No other write is retried, and 4xx/validation/authorization failures are not retried. `AnchorCreateOptions.idempotency_key` is an opaque string at this layer: it is included as a signed field in the create body, is not generated or validated by chain-sdk for direct creates, and is required for retry to be enabled. Retrying is safe only if **the configured chain service implements idempotent create** for the supplied key; against a service that ignores the key, an ambiguous retry can create a duplicate anchor. Mock ignores the key and never retries.
- **Events.** A WebSocket connection is opened lazily on the first `subscribe_event`; each text frame is parsed as one `EventData` JSON value, malformed frames are ignored, and the reader reconnects after one second. `Unsubscribe` removes only the callback; the connection remains for the process lifetime. The connection subscribes to all events exposed by the service's event stream.
- **Service identity registry.** `CentralizedChainSdk` implements `ServiceIdentityRegistry` over the configured chain service (§6.1). `service_identity` is discovery-only; `service_identity_for_verification` and `verify_delegation` use the attested service read (§6.3).

### 5.3 `Chain` (not implemented)

The `Chain` backend is not implemented. There is no chain-node/substrate dependency; `chain_endpoint` and `require_finalized_node` are reserved configuration fields and have no runtime effect. Any future backend must preserve the trait, role gates, and error semantics above.

### 5.4 `did:web` resolution

`resolve_did_web` accepts only `did:web` DIDs and fetches the did:web document over HTTPS. `ChainDidWebResolver` enforces a 10-second timeout, disables redirects and environment proxies, rejects literal localhost/private/non-global hosts and DNS results that resolve only to private/non-global addresses, limits response bodies to 1 MiB, and checks that the returned document id equals the requested DID. Successful documents are cached for 60 seconds (at most 256 entries); `with_cache_ttl(Duration::ZERO)` disables caching. Both roles can resolve; the `did_resolution` capability gates this method. `ChainDidWebResolver::resolve_document` exposes the same hardened policy to service/host callers that need the raw did-sdk document (for example controller verification-method checks); it requires no ChainSdk role or key material.

### 5.5 Consistency

Mock and Centralized implement the same trait and role gates and must agree on the result or error variant for the same logical operation, except where one backend is explicitly documented as unsupported (for example, Mock `get_anchor_attested`). Backend-specific behavior is limited to persistence/fault injection (Mock), network transport/caching/attestation (Centralized), and event transport.

---

## 6. Service identity and attestation

### 6.1 Service identity types and consumption

`ServiceKind` is `BaseGateway`, `AdvancedPlatform`, or `ChainOwner` (wire values snake_case); `ServiceKind::scope_kind` maps them to `system`, `platform`, and `chain_owner` respectively. `ServiceDidRole` is `Service` or `Issuer`; `ServiceDidState` is `Active`, `Revoked`, or `Expired`; `ServiceIdentityState` is `Active`, `Suspended`, or `Revoked`.

| Type | Fields |
|---|---|
| `ServiceDidBinding` | `service_id`, `did`, `role`, `state`, `authority` (SS58), `epoch`, `valid_from`, `valid_until: Option<u64>` |
| `ServiceIdentity` | `service_id`, `service_kind`, `service_dids: Vec<ServiceDidBinding>`, `issuer_did: Option<ServiceDidBinding>`, `state` |
| `ServiceBindingVerification` | `valid: bool`, `reason: Option<String>` |
| `SelfIdentityBinding` | `version: u8`, `binding_id`, `service_id`, `subject_did`, `subject_kind`, `roles: Vec<String>`, `scope_kind`, `scope_id`, `authority_kind`, `authority`, `issued_at`, `valid_from`, `valid_until: Option<u64>`, `epoch`, `signature` |

Service-identity APIs:

| API | Purpose |
|---|---|
| `LocalServiceIdentity::open(vault, service_state, issuer_state)` | Opens did-sdk `SelfIdentityManager`s for `service-did/` and `issuer-did/` over the host vault and state stores |
| `LocalServiceIdentity::{generate_service_did(service_id, label), generate_issuer_did(service_id, label), rotate_service_did(service_id), rotate_issuer_did(service_id), list_service_dids, list_issuer_dids, find_active_service_did, find_active_issuer_did, adopt_service_did_key(service_id, key_id, label), adopt_issuer_did_key(service_id, key_id, label)}` | Local DID lifecycle helpers using stable ServiceID as self_id; explicit key adoption, no implicit import, and no registry write |
| `ServiceIdentityManager::new(service_dids, issuer_dids, registry)` | Runtime manager over two did-sdk identity managers; requires the correct namespaces |
| `ServiceIdentityManager::from_vault(vault, service_state, issuer_state, registry)` | Opens both managers and wires the manager as their `SelfIdentityBindingProvider` |
| `ServiceIdentityManager::{service_identity, active_service_dids, issuer_did}` | Read registry state; active filters require service state `Active`, binding state `Active`, role match, and current validity |
| `ServiceIdentityManager::{verify_service_binding, local_bindings, local_verify_binding}` | Parse/verify a binding credential and its registry state; read/verify local bindings through did-sdk |
| `ServiceIdentityManager::{generate_local_service_did(service_id, label), generate_local_issuer_did(service_id, label), rotate_local_service_did(service_id), rotate_local_issuer_did(service_id), adopt_local_service_did_key(service_id, key_id, label), adopt_local_issuer_did_key(service_id, key_id, label)}` | Generate/rotate local DIDs under stable ServiceID or explicitly adopt one existing key; no registry write |
| `ServiceIdentityRegistry` | discovery `service_identity(service_id)`, attested `service_identity_attested(service_id, nonce)`, authenticated `service_identity_for_verification(service_id)`, and `verify_delegation(credential)` used by the manager |
| `IssuerInstanceRole`, `IssuerInstance`, `IssuerSigner` | Integration types for an issuer instance; chain-sdk declares them but implements no leader election, fencing, forwarding, or issuer-signing transport |
| `ServiceBindingState`, `ServiceInstanceBinding`, `ClientServiceBinding` | Declared binding types that are not used by the current runtime |

- `ServiceIdentityManager::verify_service_binding(service_id, did, credential)` parses the JSON credential, rejects mismatched `service_id`/`subject_did`, validates the signature and time window, then delegates to the registry. Invalid JSON/fields/signature/time yield `ServiceIdentityBindingInvalid`. `CentralizedChainSdk` implements the registry: it reads the service identity from the chain service and checks active service state, binding scope, registered DID, role, authority, epoch, and validity; mismatches return `valid = false` with a reason. `ServiceIdentityNotFound` is returned for an unknown service.
- Local ServiceDID/IssuerDID generation, rotation and adoption require a non-empty stable ServiceID; an empty ServiceID is rejected and there is no local fallback to a DID-derived identity.
- Local `SelfIdentity` records use the stable ServiceID as `self_id`; `active_did` is the current rotatable ServiceDID or IssuerDID. The did-sdk `SelfIdentityBindingProvider` is queried with that stable ServiceID. `ServiceIdentityBinding` fields and registry semantics are unchanged. No ID=DID local-state compatibility is provided; old did-sdk SelfIdentity state must be recreated (and the service re-registered/adopted as needed).
- Service-registry administration (registration, revocation, and authority changes) is outside chain-sdk; the manager reads and verifies what the registry provides.

In trust-model terms, `ServiceID` is the stable Service/Principal identifier; `ServiceDID` and
`IssuerDID` are current key expressions. `ServiceIdentity` and service-binding records are
authority state; `SelfIdentityBinding` is a non-W3C Credential verified by the registry; G8
attestations are Proofs over those records, not Credentials. Chain-sdk does not become a
Principal or authority by verifying them.

`SelfIdentityBinding` is the service-binding credential. Its canonical preimage is:

```text
SelfIdentityBinding-v1
{binding_id}
{service_id}
{subject_did}
{subject_kind}
{roles}
{scope_kind}
{scope_id}
{authority_kind}
{authority}
{issued_at}
{valid_from}
{valid_until}
{epoch}
```

The fields are joined by `\n` and the preimage ends with a trailing `\n`; `valid_until` is written as `0` when absent, and `roles` is comma-joined. Verification enforces version 1, `authority_kind = "chain_account"`, `subject_kind` in `service_did`/`issuer_did`, `scope_kind` in `system`/`platform`/`chain_owner`, no line breaks in textual fields, non-empty roles containing no commas or line breaks, a valid SS58 authority, and a valid Sr25519 signature over the preimage. The credential's `signature` field is that signature encoded as hex (produced lowercase).

### 6.2 Anchor attestation

`verify_attested_anchor(attested, expected_anchor_id, expected_nonce, trust_root)` is a thin
chain-sdk adapter over `did_sdk::anchor::verify_attested_anchor`; it maps all shared
`AnchorVerificationError` values to `ChainSdkError::AttestationInvalid`. The shared verifier is
the single implementation. It verifies:

- `proof.version == 1`;
- `proof.nonce` equals the caller's expected nonce;
- `proof.signer` equals the pinned `trust_root`;
- `anchor_json` parses as `AnchorRecord` and its `anchor_id` equals the requested id;
- Ed25519 proof over `AnchorAttestation-v1\n{nonce}\n{attested_at}\n{anchor_json}` with the pinned `did:key` public key and the hex-encoded signature.

Failures are `AttestationInvalid` at this service-side adapter. The trust root is a `did:key`
configured as `attestation_trust_root`; when present it must decode as a did:key, and rotation
requires updating the pinned value. The signer is external to chain-sdk. The shared did-sdk
verifier also exposes a source-bound multi-root `TrustAnchorStore` for client hosts; chain-sdk's
single-endpoint service configuration continues to use one configured root in this release.

`AnchorRecord` is the Anchor Credential and `proof` is the G8 Proof over its exact JSON;
verification of the proof, lifecycle and VC binding is not by itself complete VC acceptance.
Issuer-participant authority, service binding and any `credentialStatus`/policy checks remain
separate steps.

Centered on this:

- `get_anchor_attested` requires a configured trust root and a non-empty, at most 256-character nonce. It requests and verifies the attestation; Mock returns `Unsupported`.
- `get_anchor_for_verification` uses the attested path with a fresh nonce on Centralized and the trusted in-process record on Mock.
- `get_anchor` (including cached reads), `get_anchor_fresh`, the list methods, and discovery participant/service reads do **not** carry attestations.

**CS-2 participant and service attestations.** Chain-owner signs participant and service records with the same G8 attestation signer but distinct domains:

- `ParticipantAttestation-v1\n{nonce}\n{attested_at}\n{participant_json}`
- `ServiceAttestation-v1\n{nonce}\n{attested_at}\n{service_json}`

`verify_attested_participant` and `verify_attested_service` verify `proof.version == 1`, the expected nonce, the pinned signer (`attestation_trust_root`), `proof.attested_at` within ±300 seconds, the Ed25519 signature over the exact returned JSON string, the parsed record, and the requested participant id/controller DID or service id. They return `AttestationInvalid` on any mismatch. Raw attested reads require a configured trust root; the `*_for_verification` methods generate a fresh nonce on every call and fail closed when the trust root is absent or the proof cannot be verified. Mock returns `Unsupported` for raw participant attestations and uses its trusted in-process record for the verification methods.

**No fallback to unsigned reads on security paths.** SD verification uses `get_participant_by_did_for_verification`; the service-identity registry manager and `verify_delegation` use `service_identity_for_verification`. `get_participant`, `get_participant_by_did`, `list_participants`, and `ServiceIdentityRegistry::service_identity` remain discovery/admin reads and must not be used for issuer authorization, service authorization, VC acceptance, or any other authorization decision.

### 6.3 Trust boundaries for reads

For Centralized, anchor reads used for verification, participant verification reads and service-identity verification reads are nonce-bound and attestation-checked against `attestation_trust_root`. Unsigned discovery reads remain available for listing/admin UI but are not authorization inputs. Missing trust roots, missing signers, missing records, stale/forged proofs, and malformed responses fail closed. An operator/administrator that uses the unsigned discovery API still relies on the configured endpoint/service; security-critical consumers must use the `*_for_verification` methods.

This chain-sdk verification is for the service-side SDK and does not replace independent
client-side verification. A trusted client host that treats a service path as an external
proxy must still verify the raw anchor evidence with its own selected trust root (the shared
did-sdk verifier/trust store is designed for that use).

---

## 7. VC selective disclosure: issuance and verification

### 7.1 Ownership and credential shape

The VC body, `_sd`/`_sd_alg`, per-claim salts and disclosure hashes, the issuer proof (`IssuedVc-v1` signing input), the holder proof (`VP-SD-v1` signing input), and the VC/VP/disclosure verification rules are owned by did-sdk and referenced through did-sdk types (such as `VerifiableCredential`). chain-sdk supplies the issuer signer, the anchor provider, the host confirmation policy, and the chain-side checks; it does not define a second SD or proof format.

- `SdDisclosure` is `did_sdk::Disclosure`; `SdPresentation` is `did_sdk::VerifiablePresentation`; `_sd_alg` is did-sdk's `sha-256-v2`.
- A service-issued credential carries the top-level `anchor_id` for its `IssuedVc` credential anchor and may carry standard `credentialStatus` entries that reference fact anchors. chain-sdk passes `credential_status` through during issuance and never resolves it on the issuance path.
- The anchored `payload_hash` is `blake2b:` followed by lowercase hex of BLAKE2b-256 over the compact VC JSON excluding `proof` and top-level `anchor_id` (did-sdk's `anchor_payload_hash` convention).
- `sd::{SD_ALG, disclosure_digest, payload_hash, vc_signing_input, vp_signing_input, rfc3339_utc}` expose the wire primitives; the hash and signing-input helpers delegate to did-sdk, and `rfc3339_utc` formats Unix seconds as RFC 3339 UTC. Consumers that reproduce hashes or signing inputs must stay byte-identical to the did-sdk contract. chain-sdk does not store VCs or disclosures; did-sdk owns credential storage and delivery remains the application's responsibility.

### 7.2 Issuance

`issue_sd_credential` is available to an `Issuer` with `vc_wallet` and `issuer_signing` enabled; it fails with `Unsupported` or `SignerUnavailable` otherwise. The issuer DID is `participant_did()`; a missing participant DID is `ConfigError`. Validation before any anchor is created:

- `anchor_type` must be `IssuedVc`; at least one disclosable claim is required.
- `id`, `_sd`, and `_sd_alg` cannot be mandatory claims or selectively disclosed claims; a claim cannot be both mandatory and disclosable; duplicate disclosable names are rejected. `id` is always `subject_did`.
- The effective idempotency key is `SdIssueRequest.idempotency_key` or `anchor_options.idempotency_key`; if both are set they must be equal. It must be 1–128 visible ASCII characters. If neither is set, chain-sdk generates a 32-byte lowercase-hex key for the issuance attempt. The effective key is always placed in the `AnchorIntent` and is visible to the confirmation handler.

Ordering and ownership of the issuance path (did-sdk drives steps 2–5; chain-sdk supplies adapters and the handler wrapper):

1. chain-sdk maps `SdIssueRequest` to did-sdk's `ServiceCredentialRequest` and installs an issuer signer over `sign_participant_assertion` plus an anchor provider.
2. did-sdk builds the VC body, SD hashes/disclosures and the anchor payload hash (without `proof` or `anchor_id`), and asks the anchor provider for its side-effect-free `AnchorIntent`: `anchor_type`, `valid_until`, `subject`, `public_payload`, `service_id`, and `idempotency_key`.
3. **Before any anchor is created**, did-sdk calls the host confirmation handler with a did-sdk `VcIssueRequest` containing `anchor_intent` and `anchor_payload_hash`; `anchor_id` is absent because no anchor exists yet. chain-sdk wraps the handler with a 30-second timeout. A missing handler or timeout yields `ConfirmationUnavailable`/`Timeout` and a denied request yields `UserRejected`; none of these creates an anchor.
4. Only after approval does did-sdk call the anchor provider, which maps the approved `AnchorIntent` to `create_anchor_with_options` (subject, public payload, service id, idempotency key). The returned id becomes the VC's `anchor_id`.
5. did-sdk signs the credential (`IssuedVc-v1`) and returns it; chain-sdk returns `SdIssuedCredential` with the credential, disclosures, anchor id, and payload hash.

Failure handling: if issuance fails after an anchor was created (for example, the issuer signer fails), chain-sdk attempts to revoke the known anchor and returns the recorded chain-sdk or did-sdk error; a cancellation/panic is handled by a revocation guard. A failed compensation is logged. For Centralized, an ambiguous anchor create with an idempotency key is retried under the policy in §5.2; SD issuance always supplies a key, but safe retry still requires the chain service to implement idempotent create.

### 7.3 Verification

`verify_sd_presentation` first requires `vc_wallet` and `did_resolution` (else `Unsupported`). It then performs:

1. An expected `challenge` or `domain` mismatch returns `Unauthorized`. The presentation must have disclosures (else `DisclosureMissing`), a holder proof, at least one credential, and at most 8 credentials (else `InvalidArgument`).
2. did-sdk verification of the holder proof, challenge, VC proofs, disclosure digests, and `_sd_alg` runs through the assembled did-sdk base. A did-sdk verification result with `verified = false` becomes `VerificationFailed(reason)` (using `did_sdk::VerificationReason`; `CredentialInvalid` if the reason is absent); did-sdk disclosure errors retain their SD variants.
3. Each credential's `credentialSubject.id` must equal the presentation holder; otherwise the result is `Unauthorized`.
4. For each credential, the top-level `anchor_id` must exist (else `DisclosureMissing`) and is read with `get_anchor_for_verification` (authenticated/anchor-attested as described in §6.2–§6.3). The shared did-sdk checks then run: reject revoked (`AnchorRevoked`) and expired (`AnchorExpired`, where `valid_until != 0` and now is at or past it), require anchor type `IssuedVc` and `anchor.issuer_did == credential.issuer` (else `InvalidArgument`), and compare the recomputed anchor payload hash with `anchor.payload_hash` (`AnchorPayloadMismatch`). The issuer participant is looked up with `get_participant_by_did_for_verification`, must exist (`ParticipantDidNotFound`), be active (`ParticipantInactive`), and have `controller_did == credential.issuer` (`InvalidArgument` if not); its chain role must be `Issuer` or `ChainOwner` (else `Unauthorized`).
5. If `credentialStatus` is present, every `anchorId` is resolved through the authenticated read path. The limits are 8 status entries per credential and 32 status anchors across the presentation. In this verification path, a `Revoked` status, unknown status, missing/unresolvable status anchor, or more than 8 entries on a credential causes `InvalidArgument`; transport failures propagate. The fact anchor's payload hash is not compared with the VC hash. A presentation credential without top-level `anchor_id` is not accepted by this SD profile; it can be checked separately with did-sdk's VC verification and `check_credential_status`.
6. Success returns a report with per-credential `credential_anchor_ids` and `credential_disclosures`, the first credential's `anchor_id`, an aggregate `disclosed` map, and `undisclosed_count`. The method returns `verified = true` only on full success; failures are errors, not a report with `verified = false`.

The verification read path (`get_anchor_for_verification`) is the only anchor read used for these security decisions. Issuer participant checks use `get_participant_by_did_for_verification`; unsigned participant/service discovery reads are not used for this verification path (§6.3).

### 7.4 Credential status

`check_credential_status(vc)` is a default trait method:

- no `credentialStatus` → `Ok(None)`;
- a status with no resolvable `anchorId` (or an array with more than 8 entries) → `Ok(Some(CredentialStatus::Unknown))`;
- otherwise each referenced anchor is read with `get_anchor_for_verification`: a revoked anchor → `Some(Revoked)`; an expired anchor, a missing anchor, or an anchor whose issuer differs from the VC issuer → `Unknown`; transport errors propagate.

`check_credential_status` resolves fact anchors only; it never compares their payload hash with the VC hash and does not perform the top-level `IssuedVc` anchor check performed by `verify_sd_presentation`.

### 7.5 Privacy boundary

| Threat | Mitigated | Mechanism |
|---|---|---|
| Verifier sees undisclosed values | yes | only selected disclosures are sent |
| Forged or tampered disclosed values | yes | disclosure digest match plus issuer proof |
| Forged existence of an undisclosed claim | yes | the claim's hash is in `_sd` |
| Dictionary attack on a value | yes | random per-claim salt |
| Cross-VC correlation | yes | fresh independent salts per VC |
| Same-VC correlation across presentations | no | `_sd` hashes are fixed |
| Colluding verifiers assembling a profile | no | disclosure is not revocable |
| Verifier storing disclosed values | no | outside cryptographic scope |

These limits are part of the contract and must not be overstated. BBS+ is not implemented.

---

## 8. Configuration and build

### 8.1 Configuration model

TOML:

```toml
[chain_sdk]
mode = "centralized"              # mock | centralized
role = "issuer"                   # verifier | issuer
participant_id = 4
cache_ttl_secs = 300
# attestation_trust_root = "did:key:..."  # required for attested Centralized reads
# Reserved; no runtime effect:
# chain_endpoint = "wss://rpc.example.com:9944"
# require_finalized_node = true
# valid_until_refresh_window_secs = 86400

[chain_sdk.key_vault]
scheme = "file-keystore"          # file-keystore | memory-keystore
path = "./participant-keys"
password_env = "CHAIN_KEYSTORE_PASSWORD"
password_file = "./participant-keys/password"
allow_auto_generate_password = true

[chain_sdk.key_vault.keys]
operator = "chain-account/<SS58>"                     # sr25519
participant_did = "participant-did/did_key_<...>"     # or issuer-did/did_key_<...> (ed25519)

[chain_sdk.participant]
controller_did = "did:web:issuer.example.com"

[chain_sdk.did]
vc_storage_path = "./participant-vc-store"

[chain_sdk.mock]
# state_path = "./mock-state.json"  # optional persistence

[chain_sdk.capabilities]
did_resolution = true
vc_wallet = true
issuer_signing = true               # effective false for Verifier

[chain_sdk.centralized]
endpoint = "https://chain.example.com"
```

Defaults include `mode = "mock"`, `role = "verifier"`, `participant_id = 0`, `cache_ttl_secs = 300`, and all capability flags `true`. Config precedence is **explicit `ConfigOverrides` > environment > TOML > defaults**. Switching `mode` requires a process restart. `participant.controller_did` must be non-empty to build an SDK (both roles); `resolve_config` may be used for inspection without that requirement.

### 8.2 Environment variables

| Variable | Overrides |
|---|---|
| `CHAIN_SDK_HOME`, `CHAIN_SDK_CONFIG_FILE` | home directory and config file path |
| `CHAIN_SDK_MODE`, `CHAIN_SDK_ROLE` | mode and role |
| `CHAIN_SDK_PARTICIPANT_ID`, `CHAIN_SDK_CONTROLLER_DID` | participant id and controller DID |
| environment variable named by `key_vault.password_env` (default `CHAIN_KEYSTORE_PASSWORD`) | Issuer file-keystore password |
| `CHAIN_SDK_KEYVAULT_SCHEME`, `CHAIN_SDK_KEYVAULT_PATH`, `CHAIN_SDK_KEYVAULT_PASSWORD_FILE` | keystore settings |
| `CHAIN_SDK_OPERATOR_KEY_ID`, `CHAIN_SDK_PARTICIPANT_DID_KEY_ID` | configured `KeyId`s |
| `CHAIN_SDK_VC_WALLET`, `CHAIN_SDK_DID_RESOLUTION`, `CHAIN_SDK_ISSUER_SIGNING` | capability flags |
| `CHAIN_SDK_ATTESTATION_TRUST_ROOT` | pinned anchor-attestation `did:key` |
| `CHAIN_SDK_CENTRALIZED_ENDPOINT` | Centralized endpoint |
| `CHAIN_SDK_CHAIN_ENDPOINT`, `CHAIN_SDK_REQUIRE_FINALIZED` | reserved (no runtime effect) |
| `CHAIN_SDK_CACHE_TTL_SECS` | Centralized anchor-cache TTL |
| `CHAIN_SDK_DID_VC_STORAGE_PATH`, `CHAIN_SDK_MOCK_STATE_PATH` | did-sdk VC storage path and Mock persistence path |

### 8.3 Validation

- `Centralized` requires an endpoint that is `https`, except for loopback `http` (`localhost` or a loopback IP).
- `Issuer` configuration prefix-validates both key IDs; secrets are resolved only for `file-keystore`.
- If `attestation_trust_root` is present it must decode as a `did:key`. All attested reads fail closed if it is absent; `preflight` reports this for `Centralized` with `vc_wallet` enabled.
- The controller DID is required at build time.

### 8.4 Build

- Rust 1.88, edition 2024, `resolver = "3"`; `did-sdk` is pinned to `0.6.0` (tag `v0.6.0`). `chain-sdk` re-exports `did_sdk`, `did_sdk::keyvault_core`, and the did-sdk types named in its API.
- TLS uses `reqwest` with rustls and `tokio-tungstenite` with webpki roots; `native-tls`/`openssl` are not used.
- There is no chain/subxt dependency in this version.

---

## 9. Security considerations

- Private keys remain in `keyvault-core`; chain-sdk never exports them. Namespace checks occur in both chain-sdk and keyvault-core, and role gates precede backend and vault work.
- Centralized writes bind the operation name and canonical body. `canonical_json` is public so the chain service can reproduce the bytes exactly, and floating-point values are rejected.
- Centralized endpoints must be HTTPS (loopback HTTP excepted). Verification reads require a pinned `attestation_trust_root` and fail closed without it. The configured chain service must implement idempotent create before Centralized create retry can be used safely; otherwise a `NetworkError`/`ChainUnavailable` retry may create duplicate anchors.
- Centralized anchor, participant and service-identity verification reads are nonce-bound and attestation-checked. Discovery reads remain unsigned and must not be used for authorization decisions (§6.3).
- The attestation signer is external and pinned as a `did:key`; rotating it requires an explicit trust-root update.
- Mock is a test/diagnostic backend: raw attestations are `Unsupported`, while participant verification methods use trusted in-process state; it ignores idempotency keys and exposes fault injection and shared state. It must not be treated as a production verification authority.
- VC/SD proof and disclosure verification rules are did-sdk's; chain-sdk does not weaken them. Verification reuses the did-sdk base for holder/VC/disclosure checks and the shared did-sdk anchor verification layer for anchor proof, lifecycle, type/issuer and payload-hash checks; chain-sdk adds issuer-participant and service/status policy checks.
- The privacy limits in §7.5 are contractual and must not be overstated.

---

## 10. Conformance and change control

- This document is the single normative source for chain-sdk's public interface; code comments and examples must not be read as extending it. did-sdk mechanics are governed by the did-sdk contract.
- Any change to public traits, data types, error variants, configuration keys/environment variables, canonical JSON, attestation formats, the self-identity binding preimage, role/capability gates, or trust-root policy must update this document, the implementation, and the tests together.
- Conformance is exercised by the repository's tests (including Mock/Centralized consistency, role and capability gates, key namespaces, vault injection, shared Mock state, SD issuance/verification, credential status, attestation verification, service identity, and did-sdk hash parity). Write-signature vectors are in `tests/fixtures/centralized_wire.json`.
- did-sdk owns the VC/SD/VP, keyvault and anchor-evidence verification mechanics; where this document names them it defers to the did-sdk contract, and chain-sdk tests assert byte parity and shared-verifier behavior rather than redefining those formats.
