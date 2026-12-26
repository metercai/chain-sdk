# ChainSdk Interface Contract

> **Revision 2026-12-26 (v8).** This contract reflects chain-sdk 0.7.0 and the unified Host trust
> model. HostID is the Host's Ed25519 `did:key`, HostKeyBinding is single and self-signed, and
> HostExecutionProof is v2. Anchor proof trust roots come only from the Host-signed
> `host-trust-roots` document, supplied by callers as `AnchorProofRoots`; there is no scalar
> trust-root configuration. Authorization-capable verification requires explicit roots, and
> `ServiceSigner` requires a live Service HostBinding for its exact `HostRef`.

| Item | Value |
|---|---|
| Package | `chain-sdk` `0.7.0` |
| Contract date | 2026-12-26 |
| Base | single `did-sdk` `0.7.0` |
| Nature | server-side Rust library (`ChainSdk` contract over Mock/Centralized backends) |
| Backends | `Mock`, `Centralized`; the `Chain` backend is not implemented |
| Normative | This document is the normative source for the chain-sdk public interface, role/capability gates, key namespaces, backend boundary behavior, attestation/evidence policy and service-issuance/verification integration. did-sdk-owned types, hashing, proof formats and key storage are defined by the did-sdk contract. |
| Trust model | [Trusted-Service-Environment.md](https://github.com/metercai/chain-owner/blob/main/docs/guides/Trusted-Service-Environment.md) is authoritative for the cross-contract concepts of Principal, Key, Role, Credential, Anchor, VC and Proof. This contract remains authoritative for the chain-sdk interface. |

## Related contract

[DidSdk Interface Contract](https://github.com/metercai/did-sdk/blob/main/docs/DidSdk-Interface-Contract.md) is the normative contract for the `did-sdk` base that this library builds on: DID methods, VC wallet/storage, `VerifiableCredential`/`VerifiablePresentation`/`Disclosure`, `VerificationReason`, VC/SD hashing and signing inputs, `KeyVault`/`keyvault-core`, the Host runtime and its signed `host-trust-roots` document (`HostRuntime`/`HostContext`/`AnchorProofRoots`), HostKeyBinding and HostExecutionProof v2, HostKeyAgreement and license delivery, and the shared anchor evidence verification layer (`AnchorRecord`/`AnchorProof`/`AttestedAnchor`, `AnchorVerifier`, claim/lifecycle/VC-binding checks).

**Trust-model position.** `ServiceID` and `participant_id` are stable Principal identifiers in
the chain-owner model; a `ServiceDID`, `IssuerDID` or `controller_did` is a key expression. Anchor
records are public minimal Credentials, service/participant records are authoritative state, and
AnchorProof evidence is a Proof. This contract consumes those model inputs through explicit APIs
but does not redefine their cross-contract meaning.

---

## 1. Position and boundaries

`chain-sdk` is a server-side Rust library built on the **single** `did-sdk` base. It re-exports `did_sdk` and `did_sdk::keyvault_core` and adds the service-side chain capability: the `ChainSdk` trait, anchor/participant/DID-record access, anchor writes, participant assertion signing, event subscription, `did:web` resolution, service-identity runtime helpers, HostLicense v2 types, and coordination of did-sdk VC issuance/verification with chain records. Anchor evidence types and AnchorProof, lifecycle and VC-binding verification come from the shared did-sdk layer; chain-sdk only re-exports types and adapts errors.

Dependency direction:

```text
service application -> chain-sdk -> did-sdk -> keyvault-core (internal to did-sdk)
```

There is one did-sdk base for both user-side and service-side use. chain-sdk is not a second DID base SDK and does not introduce a client/server did-sdk split.

| Concern | Owner |
|---|---|
| DID methods (`did:key`/`did:peer`), VC wallet/storage, VC/VP/disclosure verification mechanics, SD hashing, VC/VP signing inputs and proofs | did-sdk |
| Anchor evidence types (`AnchorRecord`, `AnchorSubject`, `AnchorType`, `AnchorProfileClass`, `AnchorProof`, `AttestedAnchor`), AnchorProof and attested-record verification, anchor lifecycle/VC-binding checks, `AnchorProofRoots`/`AnchorVerifier`, Host trust roots, HostKeyBinding/HostExecutionProof v2 and HostKeyAgreement/license delivery | did-sdk; chain-sdk re-exports the types and delegates verification |
| Anchor and participant reads/writes, self-management, chain DID-record resolution, assertion signing, event subscription | chain-sdk |
| VC selective-disclosure issuance/verification coordination with chain anchors, issuer authorization and credential status | chain-sdk (delegating the VC/SD mechanics to did-sdk) |
| ServiceID (`did:web`) role bindings and stateless service signing | chain-sdk `ServiceIdentity` / `ServiceRoleBinding` / `ServiceSigner`; ServiceID DID documents are resolved, never stored |
| Service-registry state | consumed by chain-sdk; registry administration is outside this API |
| Private keys | `keyvault-core`; chain-sdk selects `KeyId`s and enforces namespaces |
| Anchor proof signer | chain-owner's external service-side key; the accepted signer `did:key`s come only from the Host-signed `host-trust-roots` document, which callers pass as `AnchorProofRoots`; chain-sdk holds no scalar root and does not load or sign with it |
| HostLicense v2 | chain-sdk `host_license`: `credential.host-license/v2` and `credential.host-license-grant/v2` types, ServiceID issuer-signature verification and `HostLicenseV2::verify_with_context` |
| HostKeyAgreement, encrypted license delivery envelope | did-sdk host module; see the did-sdk contract |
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
`ServiceRole` is a service verification role (`service` or `issuer`). The context of each Role is defined in the trust model.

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
| `did_resolution` | `true` | `resolve_did`, `resolve_did_key`, `resolve_did_web`, `verify_sd_presentation_with_roots` and Mock's no-roots `verify_sd_presentation` return `Unsupported` |
| `vc_wallet` | `true` | `issue_sd_credential`, `verify_sd_presentation_with_roots` and Mock's no-roots `verify_sd_presentation` return `Unsupported` |
| `issuer_signing` | `true` | `sign_participant_assertion` and `issue_sd_credential` return `SignerUnavailable`; reads and Issuer writes are unaffected |

Centralized's no-roots `verify_sd_presentation` always fails with `ConfigError` (see §7.3), before
any capability check.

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
    // Raw legacy read for trusted in-process backends; not an authorization input (§6.2).
    async fn get_anchor_for_verification(
        &self,
        anchor_id: &str,
    ) -> Result<AnchorRecord, ChainSdkError>;
    async fn get_anchor_attested(
        &self,
        anchor_id: &str,
        nonce: &str,
    ) -> Result<AttestedAnchor, ChainSdkError>;
    async fn get_anchor_attested_evidence(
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
    // default implementation; see §7.4
    async fn check_credential_status_with_roots(
        &self,
        vc: &did_sdk::VerifiableCredential,
        anchor_proof_roots: &did_sdk::AnchorProofRoots,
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
- `preflight` loads both configured keys for an `Issuer` and is a no-op for a `Verifier`. It performs no trust-root check: chain-sdk has no configured trust root.
- `health_check` reports the active backend mode. Centralized health failures are returned as `HealthStatus { healthy: false, .. }` rather than as an error.
- `get_anchor` may be backed by a per-anchor cache (Centralized) and is **not** an authenticated read. `get_anchor_fresh` bypasses that cache. `get_anchor_attested_evidence` and `get_anchor_attested` return raw nonce-bound evidence without verifying it; callers verify it with did-sdk's `AnchorVerifier` against `AnchorProofRoots` from the Host-signed `host-trust-roots` document (§6.2). `get_anchor_for_verification` is a raw legacy read: Centralized parses a fresh-nonce response without proof verification and Mock returns its trusted in-process record; it is not an authorization input. Mock does not support the attested reads.
- `list_anchors_by_subject` requires a non-empty subject and returns the public `AnchorSummary` projection. Both implementations apply a client-side filter for non-revoked, unexpired entries, the requested anchor type, and case-insensitive subject equality. The unscoped `list_anchors` method is deprecated: the chain-owner service requires a subject and rejects unscoped listing, so chain-owner callers must use `list_anchors_by_subject`. No unscoped enumeration is added to the service.
- `get_participant` and `get_participant_by_did` are discovery/admin reads; they are **not** attested and must not be used for an authorization decision. `get_participant_attested` / `get_participant_by_did_attested` return raw nonce-bound participant evidence and do not verify it. `get_participant_for_verification` / `get_participant_by_did_for_verification` are raw legacy helpers: Centralized uses a fresh nonce but only parses `participant_json`; Mock returns trusted in-process state. Authorization must instead verify attested evidence against caller-supplied `AnchorProofRoots` (§6.2; the root-aware SD path does this). `get_participant_by_did` returns `Ok(None)` for an unknown DID; `resolve_did` returns the backend's on-chain DID record and is not delegated to did-sdk. `resolve_did_key` is an offline `did:key` decode. `resolve_did_web` is the chain-sdk service extension described in §5.4.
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

    async fn verify_sd_presentation_with_roots(
        &self,
        presentation: &SdPresentation,
        expected: &SdExpected,
        anchor_proof_roots: &AnchorProofRoots,
    ) -> Result<SdVerificationReport, ChainSdkError>;
}
```

`SdPresentation` is `did_sdk::VerifiablePresentation`; `SdDisclosure` is `did_sdk::Disclosure`. `verify_sd_presentation_with_roots` is the root-aware entrypoint. `verify_sd_presentation` has no roots: Centralized rejects it fail-closed and only the trusted in-process Mock accepts it. Issuance and verification semantics are in §7.

### 3.3 Public data types

| Type | Fields / values |
|---|---|
| `ParticipantRecord` | `participant_id: u32`, `controller_did: String`, `operator: String` (SS58), `chain_role: ChainRole`, `business_types: Vec<BusinessType>`, `authorized_domains: Vec<String>`, `active: bool` |
| `AnchorRecord` | `anchor_id`, `anchor_type: AnchorType`, `submitter_id: u32`, `issuer_did: String`, `delegated_by_did: Option<String>`, `payload_hash: String`, `revoked: bool`, `created_at: u64`, `valid_until: u64`, `subject: Option<AnchorSubject>`, `public_payload: Option<serde_json::Value>`, `service_id: Option<String>`, and optional host-grounded profile evidence (`profile`, `issuer_host`, `issuer_host_proof`, `subject_host`) |
| `AnchorSummary` | public subject-scoped projection: `anchor_id`, `anchor_type`, `issuer_did`, `payload_hash`, `revoked`, `created_at`, `valid_until`, `subject`, `public_payload` (no submitter/delegation/service fields) |
| `AnchorCreateOptions` | `subject: Option<AnchorSubject>`, `public_payload: Option<serde_json::Value>`, `service_id: Option<String>`, `idempotency_key: Option<String>`, `profile: Option<String>`, `issuer_host: Option<HostRef>`, `issuer_host_proof: Option<HostExecutionProof>`, `subject_host: Option<String>` |
| `AnchorSubject` | `Email(String)`, `Domain(String)`, or `Host(String)`; JSON `{"kind":"Email|Domain|Host","value":"..."}`; Host carries a HostID |
| `HostIdentityAnchor` | did-sdk Host-signed Host identity evidence (`host.identity-anchor/v2`); initial registration only, re-exported for `register_host_identity_anchor` |
| `HostIdentityAnchorRegistration` | chain-sdk result: `anchor_id` plus chain-owner `AttestedAnchor` over the stored record |
| `HostBindingClaims` | did-sdk Service/HostedPrincipal HostBinding claim set; re-exported for Service HostBinding authority requests |
| `HostRef` | did-sdk `{ host_id, host_key_binding_hash }`; `host_id` is the Host's Ed25519 `did:key` HostID and the hash identifies its single self-signed HostKeyBinding |
| `HostExecutionProof` | did-sdk Host execution proof v2 (`host.execution-proof/v2`): profile, purpose, `payload_hash`, `host_id`, `host_key_binding_hash`, `issued_at`, `nonce`, `signature`; the target Host signs `host_acceptance` locally. Callers check freshness/replay rules per did-sdk. |
| `PrincipalHostBinding` | did-sdk authority-signed HostBinding credential returned by chain-owner |
| `HostContext` | did-sdk process-level Host signing context; re-exported for host adapters. chain-sdk never creates a Host or HostContext itself. |
| `HostRuntime` | did-sdk Host main/child runtime used by product adapters to establish a HostContext; re-exported for those adapters. |
| `AttestedHostIdentityStatus` | chain-owner Host identity-status evidence returned by `get_host_identity_status`; re-exported but not trusted by the proxy |
| `AnchorProof` | `version: u8`, `nonce: String`, `attested_at: u64`, `signer: String`, `signature: String` |
| `AttestedAnchor` | `anchor_json: String`, `proof: AnchorProof` |
| `AttestedParticipant` | `participant_json: String`, `proof: AnchorProof` (participant domain) |
| `AttestedService` | `service_json: String`, `proof: AnchorProof` (service domain) |
| `ServiceHostBindingEvidence` | `service_id`, `host_id`, `host_key_binding_hash`, `binding_hash`, optional `valid_until`; current chain-owner evidence of an active Service HostBinding |
| `AttestedServiceHostBinding` | `binding_json: String`, `proof: AnchorProof` (domain `ServiceHostBindingAttestation-v1`) |
| `HostLicenseV2Claims` | `issuer_service_id`, `issuer_verification_method`, `host_id`, `subject_host`, `machine_pubkey`, `hostname`, `admin_email`, `product_id`, the quota fields (`max_domains`, `max_addresses`, `max_daily_emails`, `max_attachments`, `max_attachment_size`, `max_whitelist_entries`, `max_active_boards`), optional `archive_retention_days`, `expires_at`, optional `hmac_db_context`/`hmac_code_context`, and `issuer_host: HostRef` |
| `HostLicenseV2Grant` | `profile` (`credential.host-license-grant/v2`), `claims: HostLicenseV2Claims`, `issuer_signature` (hex) |
| `HostLicenseV2` | `profile` (`credential.host-license/v2`), `claims`, `issuer_signature`, `subject_host_proof: HostExecutionProof` |
| `SdIssueRequest` | `credential_type`, `subject_did`, `mandatory_claims`, `disclosable_claims`, `anchor_type: AnchorType` (must be `IssuedVc`), `valid_until`, `anchor_options: AnchorCreateOptions`, `idempotency_key: Option<String>`, `expiration_date: Option<String>`, `credential_status: Option<serde_json::Value>` |
| `SdIssuedCredential` | `credential: did_sdk::VerifiableCredential`, `disclosures: Vec<SdDisclosure>`, `anchor_id: String`, `payload_hash: String` |
| `SdExpected` | `challenge: String`, `domain: String` |
| `SdVerificationReport` | `verified: bool`, `anchor_id: String` (first credential), `disclosed: BTreeMap<String, Value>`, `undisclosed_count: usize`, `credential_anchor_ids: Vec<String>`, `credential_disclosures: Vec<BTreeMap<String, Value>>` |
| `DidRecord` | `did: String`, `doc_hash: Option<String>`, `owner: Option<String>`, `block_number: Option<u64>` |
| `DidDocument` | `id: String`, `verification_methods: Vec<VerificationMethod>`, `authentication: Vec<String>` (`authentication`), `assertion_method: Vec<String>` (JSON `assertionMethod`) |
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
`AnchorProfileClass`, `HostIdentityAnchor`, `HostBindingClaims`, `HostExecutionProof`, `HostRef`,
`PrincipalHostBinding`, `AttestedHostIdentityStatus`, `HostContext` and `HostRuntime` are
re-exported from did-sdk and have one owner. The did-sdk Host module also owns `HostKeyBinding`
(`host.key-binding/v2`): one self-signed binding per HostID. `AttestedParticipant`,
`AttestedService`, `AttestedServiceHostBinding`, `ServiceHostBindingEvidence`,
`HostIdentityAnchorRegistration`, `AnchorSummary` and `AnchorCreateOptions` are chain-sdk types.

HostID (the HostDID) is the Host's Ed25519 `did:key`; there is no separate `host_did` field,
no HostID generation, and no rotation chain. `HostRef` is exactly
`{ host_id, host_key_binding_hash }`.

For the host-grounded core Anchor profiles (`anchor.email-binding/v1`,
`anchor.key-encryption/v1`, `anchor.domain-control/v1`), callers MUST set the four host evidence
options. Chain-sdk forwards them unchanged to chain-owner, which stores them in `AnchorRecord` and
includes them in the AnchorProof evidence. Chain-owner does not decide their trust; clients verify the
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

Shared `AnchorVerificationError` values are mapped as follows: proof/evidence failures become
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
| `SigningFailed`, `AgreementFailed`, `DecryptionFailed`, `DerivationFailed` | `SigningFailed` |
| `IoError` | `ChainUnavailable` |
| `KeyAlreadyExists`, `InvalidKeyFormat`, `SerializationError`, `Unsupported`, `AlgorithmMismatch` | `InvalidArgument` |

---

## 4. Keys and role gates

### 4.1 Key namespaces and signing entry points

| Namespace | Algorithm | Use in chain-sdk | Signing entry point |
|---|---|---|---|
| `chain-account/` | sr25519 | Issuer's configured `key_vault.keys.operator`; Centralized write-body signing (and any chain-account protocol work) | `keys::sign_extrinsic` |
| `participant-did/` | ed25519 | Issuer's configured `key_vault.keys.participant_did`; participant assertion and VC issuer signing | `keys::sign_participant_assertion_inner` |
| `issuer-did/` | ed25519 | allowed as the configured `participant_did`; can hold an issuer verification-method key referenced by a `ServiceSigner` | same assertion entry point (participant) or `ServiceSigner::sign` |
| `service-did/` | ed25519 | KeyVault key referenced by a stateless `ServiceSigner` verification method | `ServiceSigner::sign` |

`keys::sign_extrinsic` and `keys::sign_participant_assertion_inner` validate the namespace prefix **before** calling the vault and return `KeyNamespaceViolation` on mismatch; `keyvault-core` independently validates namespace and algorithm. Their return types (`Sr25519Signature` versus `Ed25519Signature`) prevent mixing at the type level. `validate_configured_keys` is public and performs the same configured-prefix checks.

The AnchorProof signer is chain-owner's external service key. Its accepted `did:key`s come only
from the Host-signed `host-trust-roots` document (callers pass the resulting `AnchorProofRoots`);
chain-sdk does not load or sign with that key, and has no scalar trust-root configuration.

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
- **Reads.** `get_anchor`, `get_anchor_fresh`, and the raw legacy `get_anchor_for_verification` read the in-process record; `get_anchor_attested`, `get_anchor_attested_evidence`, the participant attested reads, and `get_host_identity_status` return `Unsupported`. Participant, list, DID-record and subject-scoped anchor reads follow the trait semantics; `list_anchors` sorts by anchor id. `list_anchors_by_subject` requires a non-empty subject.
- **Root-aware verification.** Mock's participant and anchor reads already come from trusted in-process state. `get_participant_for_verification` / `get_participant_by_did_for_verification` and the no-roots SD methods use that state. `verify_sd_presentation_with_roots` ignores the supplied roots and delegates to the no-roots Mock path; this is the one explicit trusted-backend exception to roots-required verification. Mock does not implement `ServiceIdentityRegistry`.
- **Writes.** `create_anchor_with_options` requires a registered anchor type and a non-empty payload hash, records the caller's `subject`, `public_payload`, and `service_id`, and ignores `idempotency_key`. It creates `anchor:<sequence>` with the current internal time, the current participant DID as `issuer_did`, the instance's participant id as `submitter_id`, and `delegated_by_did = None`. There is no retry in Mock. `register_host_identity_anchor` returns `Unsupported`. `revoke_anchor` rejects an already revoked anchor with `AnchorRevoked`; `renew_anchor` rejects permanent anchors with `AnchorPermanent` and rejects a zero new expiry with `InvalidArgument`. Revoke/renew may address anchors submitted by the instance, or by another submitter when the instance's `chain_role` is `ChainRole::ChainOwner`. Self-updates require that participant to be active and reject a controller DID already bound to another participant.
- **Events.** Successful SDK writes emit `AnchorCreated`, `AnchorRevoked`, `AnchorRenewed`, and `ParticipantUpdated`; `block_number` is the Mock internal time.
- **Test helpers.** `MockChainSdk` exposes `state_handle`, `snapshot`, `persist`, `advance_time`, `add_failure`, and `set_chain_unavailable`.

### 5.2 `Centralized`

The Centralized backend speaks to the configured chain service. This contract defines the SDK boundary; the chain service's endpoint layout and error-code catalogue belong to its own contract.

- **Endpoint and transport.** `centralized_endpoint` is required. The endpoint must use `https`, except that loopback `http` is allowed (`localhost` or a loopback IP). The HTTP client has a 10-second timeout; the event stream uses a WebSocket derived from the configured endpoint.
- **Reads.** `get_anchor` caches successful anchor reads for `cache_ttl_secs` (0 disables; at most 1024 entries, stale/oldest entries evicted). `revoke_anchor` and `renew_anchor` invalidate the affected cache entry. `get_anchor_fresh` bypasses the cache. Optional lookups return `Ok(None)` for a missing participant-by-DID or chain DID record; missing required anchors/participants return `AnchorNotFound`/`ParticipantNotFound`.
- **Raw anchor evidence reads.** `get_anchor_attested_evidence(anchor_id, nonce)` validates a 1–256 character nonce and calls `GET /anchors/{anchor_id}/attested?nonce=...`; a 404 is `AnchorNotFound`. It returns the `AttestedAnchor` verbatim, without consulting roots, verifying the proof or parsing the record. `get_anchor_attested` delegates to the same raw read. `get_anchor_for_verification` is raw legacy: it generates a fresh 32-byte base64url nonce, calls the attested read, and parses `anchor_json` without verifying it; it is not an authorization input. Authorization callers verify raw evidence with did-sdk `AnchorVerifier` against `AnchorProofRoots`; the root-aware SD APIs do this internally (§6.2, §7.3–§7.4).
- **Host identity proxy.** `get_host_identity_status` validates the caller nonce (1–256 characters), calls `GET /hosts/{host_id}/identity-status?nonce=...`, and returns the raw `AttestedHostIdentityStatus`; it asserts no trust root and does not accept or reject its proof. Clients verify it locally with did-sdk `verify_host_identity_status_proof` (plus its active/currentness checks) against Host-signed trust roots. `register_host_identity_anchor` is Issuer-only, posts the exact Host-signed `HostIdentityAnchor` JSON to `POST /host-identity-anchors` with op `register_host_identity_anchor`, and returns `HostIdentityAnchorRegistration` containing the anchor id and the chain-owner `AttestedAnchor` issued for the write request. chain-sdk does not validate HostBindings, Host proofs or currentness; chain-owner and client verification remain authoritative. Mock inherits the default `Unsupported` implementations.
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
- **Service identity registry.** `CentralizedChainSdk` implements `ServiceIdentityRegistry` over the configured chain service (§6.1). `service_identity` is discovery-only. `service_identity_attested` returns raw nonce-bound evidence; `service_identity_for_verification` is raw legacy (fresh nonce, parse only) and is not an authorization input. `service_host_binding_attested` reads `GET /services/{service_id}/host-bindings/{host_id}/attested?nonce=...` (missing/inactive binding → `Ok(None)`). `ServiceSigner::sign` and `verify_delegation(credential, anchor_proof_roots)` verify attested service evidence against the supplied roots (§6.1–§6.3).

### 5.3 `Chain` (not implemented)

The `Chain` backend is not implemented. There is no chain-node/substrate dependency; `chain_endpoint` and `require_finalized_node` are reserved configuration fields and have no runtime effect. Any future backend must preserve the trait, role gates, and error semantics above.

### 5.4 `did:web` resolution

`resolve_did_web` accepts only `did:web` DIDs and fetches the did:web document over HTTPS. `ChainDidWebResolver` enforces a 10-second timeout, disables redirects and environment proxies, rejects literal localhost/private/non-global hosts and DNS results that resolve only to private/non-global addresses, limits response bodies to 1 MiB, and checks that the returned document id equals the requested DID. A failed fetch is retried up to 3 total attempts. Successful documents are cached for 60 seconds (at most 256 entries); `with_cache_ttl(Duration::ZERO)` disables caching. Both roles can resolve; the `did_resolution` capability gates this method. `ChainDidWebResolver::resolve_document` exposes the same hardened policy to service/host callers that need the raw did-sdk document (for example controller verification-method checks); it requires no ChainSdk role or key material.

### 5.5 Consistency

Mock and Centralized implement the same trait and role gates and must agree on the result or error variant for the same logical operation, except where one backend is explicitly documented as unsupported (for example, Mock `get_anchor_attested`) or as the trusted in-process exception (Mock root-aware SD verification). Backend-specific behavior is limited to persistence/fault injection (Mock), network transport/caching/attested evidence (Centralized), and event transport.

---

## 6. Service identity and attested evidence

### 6.1 Service identity types and consumption

`ServiceKind` is `BaseGateway`, `AdvancedPlatform`, or `ChainOwner` (wire values snake_case); `ServiceKind::scope_kind` maps them to `system`, `platform`, and `chain_owner` respectively. `ServiceRole` is `Service` or `Issuer`; `ServiceRoleBindingState` is `Active`, `Revoked`, or `Expired`; `ServiceIdentityState` is `Active`, `Suspended`, or `Revoked`. A ServiceID is a stable, canonical, bare `did:web` DID (no fragment). `ServiceRole` maps to a DID-document verification relationship: `service` → `authentication`, `issuer` → `assertionMethod`.

| Type | Fields |
|---|---|
| `ServiceRoleBinding` | `verification_method` (full DID URL), `role: ServiceRole`, `scope: Option<String>`, `state: ServiceRoleBindingState`, `authority` (SS58), `epoch`, `valid_from`, `valid_until: Option<u64>` |
| `ServiceIdentity` | `service_id`, optional `service_name`, `service_kind`, `role_bindings: Vec<ServiceRoleBinding>`, `state` |
| `ServiceBindingVerification` | `valid: bool`, `reason: Option<String>` |
| `ServiceSigner` | `service_id`, `key_id: KeyId`, `verification_method`, `role: ServiceRole`, `scope: Option<String>`, `trust_roots: Option<AnchorProofRoots>`, `expected_authority: Option<String>`, `min_epoch: u64`, `host_ref: Option<HostRef>` |
| `VerificationMethod` | `id`, `controller`, `public_key_bytes` |

`DidDocument` has `id`, `verification_methods`, `authentication`, and `assertion_method` (JSON
`assertionMethod`). `service_id` uniquely owns its role bindings. `role_bindings` are keyed by the
full `verification_method` DID URL; several active entries may share one role/scope during a key
rotation overlap (new method + new binding; a method id is never reused to replace a key). `scope`
is the explicit business scope: `None` for `service`, non-empty for `issuer`. `service_name` is
optional display metadata and is never an identity, signature or authorization input;
`validate_service_name` requires 1–128 trimmed characters with no control characters.

Service-identity APIs:

| API | Purpose |
|---|---|
| `ServiceIdentityRegistry` | discovery `service_identity(service_id)`; raw `service_identity_attested(service_id, nonce)`; raw legacy `service_identity_for_verification(service_id)`; `service_host_binding_attested(service_id, host_id, nonce)`; `verify_delegation(credential, anchor_proof_roots)` |
| `ServiceDidWebResolver` | resolve the live did:web document for a ServiceID; `ChainDidWebResolver` implements it |
| `ServiceIdentity::{active_role_bindings, find_active_role_binding}` | filter active bindings by state and validity; exact match on verification method, role and scope |
| `ServiceSigner::new(service_id, key_id, verification_method, role, scope)` | validate canonical ServiceID/method/role/scope shape; no local DID state |
| `ServiceSigner::{with_trust_roots, with_expected_authority, with_min_epoch, with_host_ref}` | set the caller-required `AnchorProofRoots`, authority SS58 and epoch and the executing `HostRef` |
| `ServiceSigner::sign(vault, registry, resolver, payload)` | per call: read attested identity and Service HostBinding, verify both against roots and HostRef, validate the active role binding and live did:web relationship, sign, then verify against the published method key |
| `validate_service_id`, `validate_verification_method`, `validate_service_role_scope`, `validate_service_name` | canonical ServiceID, method-under-ServiceID, role/scope, and display-name validation |
| `verify_service_did_web_method(document, service_id, verification_method, role)` | document id, method existence, controller, relationship, and Ed25519 key-shape check |
| `verify_service_role_binding(identity, document, verification_method, role, scope, now)` | active identity/binding + document relationship check |
| `verify_service_role_signature(identity, document, verification_method, role, scope, now, payload, signature)` | role binding + relationship + Ed25519 action signature check |
| `verify_attested_participant`, `verify_attested_service`, `verify_attested_service_host_binding` | verify nonce-bound participant/service/Service HostBinding evidence; signatures in §6.2 |
| `ServiceBindingState`, `ServiceInstanceBinding`, `ClientServiceBinding` | declared binding types that are not used by the current runtime |

**`ServiceSigner` requirements.** `new` leaves the optional context unset; every `sign` requires
`trust_roots`, `expected_authority`, a positive `min_epoch` and a `HostRef` (otherwise it fails
closed with `ConfigError`). Per call it:

1. reads `service_identity_attested` with a fresh nonce, requires `proof.signer` to be in
   `trust_roots`, and verifies the `ServiceAttestation-v1` signature with `verify_attested_service`;
2. reads `service_host_binding_attested(service_id, host_ref.host_id, fresh_nonce)`; `Ok(None)` is
   a failure. It requires the proof signer in `trust_roots` and verifies
   `ServiceHostBindingAttestation-v1` with `verify_attested_service_host_binding`, matching the
   exact `service_id`, `host_id` and `host_key_binding_hash` of the executing `HostRef`;
3. resolves the live did:web document and requires the active ServiceIdentity binding and document
   relationship for the configured `(verification_method, role, scope)` at the current time;
4. requires the matched binding's `authority` to equal `expected_authority` and its `epoch` to be
   at least `min_epoch`, then signs with the configured `key_id` and verifies the signature
   against the published method.

The check runs on every `sign`; a service-role binding carries no Host field, so a binding alone
never authorizes an executing Host.

`CentralizedChainSdk::verify_delegation(credential, anchor_proof_roots)` parses a did-sdk
`ServiceIdentityBinding` (profile `credential.service-identity-binding/v2`, claims normalized to
`service_id`, `verification_method`, `role`, `scope`, authority, epoch and validity), verifies its
proofs, reads the attested service identity with a fresh nonce, requires its proof signer to be in
`anchor_proof_roots`, verifies it with `verify_attested_service`, and matches an active role
binding on verification method/role/scope plus authority/epoch/validity. Mismatches return
`valid = false` with a reason; malformed credentials/signatures and signer/root failures fail
closed (`ServiceIdentityBindingInvalid` / `AttestationInvalid`).

`ServiceIdentity` records, role bindings, and `ServiceIdentityBinding` credentials are authority
state; did:web documents only publish keys and verification relationships. A service with zero
active role bindings cannot sign. A Host is runtime-selected: neither the DID document nor a role
binding records a Host; Host authorization is the live Service HostBinding attested by
chain-owner plus, where a call needs it, the HostExecutionProof layer. A role binding alone does
not authorize a Host: `ServiceSigner` requires an active Service HostBinding for its exact
`HostRef` on every sign.

Service-registry administration (registration, role binding, revocation, and authority changes)
is outside chain-sdk; the stateless signer/verification helpers only read and verify what the
registry provides. chain-sdk keeps no local ServiceDID/IssuerDID active or inactive history.

### 6.2 Anchor proof and attested-record evidence

chain-sdk has no anchor-proof trust store and no scalar trust-root configuration. The only source
of AnchorProof trust roots is the Host-signed `host-trust-roots` document owned by did-sdk;
callers pass the resulting `AnchorProofRoots` to root-aware APIs. Verification is delegated to
did-sdk `AnchorVerifier`/`AnchorProofV1Verifier`. An accepted AnchorProof is checked against an
explicit `Expectation` (requested anchor id and nonce) and the supplied roots:

- `proof.version == 1`;
- `proof.nonce` equals the caller's expected nonce;
- `proof.signer` is in `AnchorProofRoots` (and equals the signer supplied to a record helper);
- `anchor_json` parses as `AnchorRecord` and its `anchor_id` equals the requested id;
- the Ed25519 signature covers `AnchorProof-v1\n{nonce}\n{attested_at}\n{anchor_json}` and
  verifies under the root `did:key`;
- claim, lifecycle and VC binding are then checked by did-sdk (`IssuedVcClaimVerifier`,
  `verify_anchor_active`, `verify_vc_anchor_binding`).

`AnchorRecord` is the Anchor Credential and `proof` is AnchorProof evidence over its exact JSON.
Proof, lifecycle and VC-binding verification is not by itself complete VC acceptance:
issuer-participant authority, service binding and any `credentialStatus`/policy checks remain
separate steps.

Reads:

- `get_anchor_attested_evidence(anchor_id, nonce)` returns the raw, nonce-bound `AttestedAnchor`
  from chain-owner, validating only the nonce (1–256 characters) and translating a 404 to
  `AnchorNotFound`. It does not consult roots or verify anything. The default implementation and
  Mock return `Unsupported`; Centralized implements it.
- `get_anchor_attested(anchor_id, nonce)` is the same raw read (Centralized delegates to the
  evidence method). It is not a verified read.
- `get_anchor_for_verification(anchor_id)` is raw legacy: Centralized reads fresh attested
  evidence and parses `anchor_json` without verifying it; Mock returns its trusted in-process
  record. It is not an authorization input.
- `get_anchor` (including its cache), `get_anchor_fresh`, the list methods, and discovery
  participant/service reads carry no proof evidence.

Root-aware anchor verification exists only in the SD paths: `verify_sd_presentation_with_roots`
calls `get_anchor_attested_evidence`, then did-sdk `AnchorVerifier` (with
`IssuedVcClaimVerifier`) against the supplied roots. The participant check uses
`get_participant_by_did_attested` with a fresh nonce, requires the proof signer to be in the
roots, and then calls `verify_attested_participant`. `check_credential_status_with_roots` verifies
each status anchor's proof with did-sdk `AnchorProofV1Verifier` against the same roots. These are
the only SD paths safe for authorization on Centralized.

**Participant, service and Service HostBinding evidence.** Chain-owner signs the exact returned
JSON in distinct domains:

- `ParticipantAttestation-v1\n{nonce}\n{attested_at}\n{participant_json}`
- `ServiceAttestation-v1\n{nonce}\n{attested_at}\n{service_json}`
- `ServiceHostBindingAttestation-v1\n{nonce}\n{attested_at}\n{binding_json}`

The public helpers take the selected signer `did:key` explicitly:

```rust
verify_attested_participant(
    attested: &AttestedParticipant,
    expected_participant_id: Option<u32>,
    expected_controller_did: Option<&str>,
    expected_nonce: &str,
    trust_root: &str,
) -> Result<ParticipantRecord, ChainSdkError>;

verify_attested_service(
    attested: &AttestedService,
    expected_service_id: &str,
    expected_nonce: &str,
    trust_root: &str,
) -> Result<ServiceIdentity, ChainSdkError>;

verify_attested_service_host_binding(
    attested: &AttestedServiceHostBinding,
    expected_service_id: &str,
    expected_host: &HostRef,
    expected_nonce: &str,
    trust_root: &str,
) -> Result<ServiceHostBindingEvidence, ChainSdkError>;
```

`verify_attested_participant` requires at least one expected participant id/controller DID and
checks proof version 1, the expected nonce, `proof.signer == trust_root`, `attested_at` within
±300 seconds, the Ed25519 signature over the exact returned JSON, the parsed record and the
requested id/controller DID. `verify_attested_service` does the same for the service id.
`verify_attested_service_host_binding` checks the same proof fields and that the evidence's
`service_id`, `host_id` and `host_key_binding_hash` match the requested service and `HostRef`, with
a non-empty `binding_hash`. All return `AttestationInvalid` on mismatch.

These helpers do not derive or inspect an `AnchorProofRoots` set: the caller must first select a
signer from roots it trusts and pass that signer as `trust_root`. `ServiceSigner::sign`,
`verify_delegation` and `verify_sd_presentation_with_roots` perform this membership check before
calling the helpers. Raw attested-evidence reads require no configured root and do not verify; anything
that authorizes must use the root-aware paths or verify explicitly before use.

Mock returns `Unsupported` for raw participant attestations and uses its trusted in-process record
for the verification methods (and for no-roots SD).

**No unsigned fallback on root-aware security paths.** Root-aware SD verification uses
`get_anchor_attested_evidence` and `get_participant_by_did_attested`, not the raw legacy
`*_for_verification` methods. `ServiceSigner::sign` and `verify_delegation` use
`service_identity_attested` (plus `service_host_binding_attested` for the signer) with roots.
`get_participant`, `get_participant_by_did`, `list_participants`, and
`ServiceIdentityRegistry::service_identity` remain discovery/admin reads and must not be used for
issuer authorization, service authorization, VC acceptance, or any other authorization decision.

### 6.3 Trust boundaries for reads

For Centralized, every attributed read (`get_anchor_attested_evidence`,
`get_anchor_attested`, `get_participant_attested`, `get_participant_by_did_attested`,
`service_identity_attested`, `service_host_binding_attested`, `get_host_identity_status`) is
nonce-bound but unverified. The raw legacy `*_for_verification` convenience methods only generate
a fresh nonce and parse the response; they do not verify a proof. They are not authorization
inputs.

Authorization decisions require caller-supplied `AnchorProofRoots` from the Host-signed
`host-trust-roots` document. Verify that `proof.signer` is in those roots (any-of) and verify the
proof/record with did-sdk, or use the root-aware convenience APIs:
`verify_sd_presentation_with_roots`, `check_credential_status_with_roots`, `ServiceSigner::sign`,
and `verify_delegation`. Missing roots, a signer outside roots, nonce or claim mismatch,
stale/forged/malformed evidence and missing records fail closed as described above. Unsigned
discovery reads remain available for listing/admin UI but are not authorization inputs. An operator
that uses the unsigned discovery API relies on the configured endpoint; security-critical consumers
must use the root-aware methods.

This chain-sdk verification is for the service-side SDK and does not replace independent
client-side verification. A client that treats a service path as an external proxy must still
verify raw anchor evidence with its own `AnchorProofRoots` from its Host-signed trust roots;
did-sdk provides the verifier.

### 6.4 HostLicense v2

`chain_sdk::host_license` defines the HostLicense v2 service-issued Provider Credential. Its issuer
is an Advanced ServiceID did:web verification method, not a separate issuer authority:

- Provider credential profile: `credential.host-license/v2` (`HOST_LICENSE_V2_PROFILE`).
- Grant profile: `credential.host-license-grant/v2` (`HOST_LICENSE_V2_GRANT_PROFILE`).
- Issuer role scope: `HOST_LICENSE_V2_SCOPE = "mail"`.
- Host execution-proof purpose: `HOST_LICENSE_V2_ISSUE_PURPOSE = "credential.host-license.issue"`.

Only these v2 profiles are accepted; legacy v1 licenses and their separate `did:key` issuer
binding are not part of this interface.

`HostLicenseV2Claims` carries `issuer_service_id` and `issuer_verification_method`, the licensed
Host (`host_id`, `subject_host`, `machine_pubkey`, `hostname`, `admin_email`, `product_id`, quota
fields, `expires_at`), the optional retention and legacy encryption contexts, and
`issuer_host: HostRef`. `validate` requires `host_id == subject_host`,
`issuer_host.host_id == host_id`, a non-empty HostKeyBinding hash and non-zero `expires_at`.
`signing_input` is did-sdk's canonical provider-claims signing input for the v2 profile;
`is_active_at(now)` is inclusive of `expires_at`.

`HostLicenseV2Grant::verify_issuer_signature(identity, document, now)` validates the grant envelope
and checks `identity.service_id == claims.issuer_service_id`. It then calls
`verify_service_role_signature` for the `issuer` role with scope `mail` and the claim's
`issuer_verification_method`: the attested ServiceIdentity must be active, the exact role binding
must be active at `now`, and the live did:web method must be published in `assertionMethod` with
controller equal to the ServiceID. The signature must verify over the canonical claims input.

`complete_host_license_v2_grant(licensed_host, grant, identity, document, now)` verifies that
grant, requires the grant's `issuer_host` and `host_id` to match the supplied `HostContext`, and
adds the licensed Host's `HostExecutionProof` over the same claims input. The resulting
`HostLicenseV2` contains `profile`, `claims`, `issuer_signature` and `subject_host_proof`.

`HostLicenseV2::verify_with_context(identity, document, expected_host: Option<&HostRef>, now)`
checks the profile and claims, repeats the grant issuer-signature check with the supplied
attested identity and live document, requires the license to be active at `now`, checks
`expected_host` when supplied, and verifies the Host execution proof with did-sdk
(`verify_issuer_host_proof`, purpose `HOST_LICENSE_V2_ISSUE_PURPOSE`). It does not itself obtain
or verify the chain-owner-attested record, `AnchorProofRoots`, or Host currentness: the caller must
supply a `ServiceIdentity` that was attested by chain-owner and verified against its Host-signed
trust roots, plus the live did:web document, under its own currentness policy.

HostKeyAgreement binding and the encrypted HostLicense delivery envelope (`host.license-delivery/v1`)
live in the did-sdk host module (`HostKeyAgreementBinding`, `HostContext::host_key_agreement_binding`,
`HostContext::open_host_license_delivery`, `seal_host_license_delivery`; see the did-sdk contract).
They are delivery/binding mechanisms, not a different license type.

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

`verify_sd_presentation_with_roots(presentation, expected, anchor_proof_roots)` is the root-aware
entrypoint for authorization. It first requires `vc_wallet` and `did_resolution` (else
`Unsupported`). `verify_sd_presentation` is the no-roots legacy entrypoint: Mock runs it from
trusted in-process state, while Centralized returns `ConfigError` without reading anything. The
following checks apply to both; Centralized's roots entrypoint uses the roots path, while Mock
(with or without roots) uses its trusted in-process state:

1. An expected `challenge` or `domain` mismatch returns `Unauthorized`. The presentation must have disclosures (else `DisclosureMissing`), a holder proof, at least one credential, and at most 8 credentials (else `InvalidArgument`).
2. did-sdk verification of the holder proof, challenge, VC proofs, disclosure digests, and `_sd_alg` runs through the assembled did-sdk base. A did-sdk verification result with `verified = false` becomes `VerificationFailed(reason)` (using `did_sdk::VerificationReason`; `CredentialInvalid` if the reason is absent); did-sdk disclosure errors retain their SD variants.
3. Each credential's `credentialSubject.id` must equal the presentation holder; otherwise the result is `Unauthorized`.
4. For each credential, the top-level `anchor_id` must exist (else `DisclosureMissing`). In the roots path it is read with a fresh nonce through `get_anchor_attested_evidence`; did-sdk `AnchorVerifier` with `IssuedVcClaimVerifier` verifies the proof and claim binding against the roots and the `(anchor_id, nonce)` expectation, then returns the `AnchorRecord`. Without roots (Mock only) `get_anchor_for_verification` reads trusted in-process state. The shared did-sdk lifecycle/binding checks then run: reject revoked (`AnchorRevoked`) and expired (`AnchorExpired`, where `valid_until != 0` and now is at or past it), require anchor type `IssuedVc` and `anchor.issuer_did == credential.issuer` (else `InvalidArgument`), and compare the recomputed anchor payload hash with `anchor.payload_hash` (`AnchorPayloadMismatch`). The roots path reads the issuer participant with `get_participant_by_did_attested` (fresh nonce), requires its proof signer to be in the roots, and verifies it with `verify_attested_participant`; Mock uses its trusted in-process record. The participant must exist (`ParticipantDidNotFound`), be active (`ParticipantInactive`), and have `controller_did == credential.issuer` (`InvalidArgument` if not); its chain role must be `Issuer` or `ChainOwner` (else `Unauthorized`).
5. If `credentialStatus` is present, every `anchorId` is resolved. The roots path calls `check_credential_status_with_roots`; the no-roots Mock path calls `check_credential_status`. The limits are 8 status entries per credential and 32 status anchors across the presentation. In this verification path, `Revoked` or `Unknown` causes `InvalidArgument`; with roots, a proof failure is `AttestationInvalid` and a missing status anchor propagates `AnchorNotFound`; the Mock legacy path turns a missing anchor into `Unknown`. Transport failures propagate. The fact anchor's payload hash is not compared with the VC hash. A presentation credential without top-level `anchor_id` is not accepted by this SD profile; it can be checked separately with did-sdk's VC verification and `check_credential_status_with_roots`.
6. Success returns a report with per-credential `credential_anchor_ids` and `credential_disclosures`, the first credential's `anchor_id`, an aggregate `disclosed` map, and `undisclosed_count`. The method returns `verified = true` only on full success; failures are errors, not a report with `verified = false`.

The roots verification path reads anchors only through `get_anchor_attested_evidence` and verifies
them against the supplied roots; it reads issuer participants only through
`get_participant_by_did_attested` with a roots-checked `verify_attested_participant`. The raw
legacy `get_anchor_for_verification` / `get_participant_by_did_for_verification` reads are used
only by the trusted Mock no-roots path. Discovery participant/service reads are not used for this
verification path (§6.3).

### 7.4 Credential status

`check_credential_status_with_roots(vc, anchor_proof_roots)` is the root-aware default method and
the only credential-status path safe for authorization on Centralized. For each referenced status
anchor it reads fresh nonce-bound evidence with `get_anchor_attested_evidence` and verifies the
AnchorProof with did-sdk `AnchorProofV1Verifier` against the roots. Both methods share this result
shape:

- no `credentialStatus` → `Ok(None)`;
- a status with no resolvable `anchorId` (or an array with more than 8 entries) →
  `Ok(Some(CredentialStatus::Unknown))`;
- a revoked anchor → `Some(Revoked)`; an expired anchor, or an anchor whose issuer differs from
  the VC issuer → `Unknown`; transport errors propagate.

With roots, a proof/parse failure is `AttestationInvalid` and a missing anchor propagates
`AnchorNotFound`. `check_credential_status(vc)` is the no-roots legacy method: Centralized reads
`get_anchor_for_verification` and parses it without verifying the proof, so it is not an
authorization input; Mock uses its trusted in-process record, where a missing anchor becomes
`Unknown`. Mock has no attested-evidence implementation behind
`check_credential_status_with_roots`: reading a resolvable credential-status anchor returns
`Unsupported` there (no status still returns `Ok(None)`; an invalid/unresolvable status returns
`Unknown`); Mock SD verification uses its no-roots path. Both methods resolve fact anchors only;
neither compares their payload hash with the VC hash, and neither performs the top-level
`IssuedVc` anchor check done by `verify_sd_presentation*`.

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
# AnchorProof trust roots are not configuration: callers pass AnchorProofRoots from the
# Host-signed host-trust-roots document to root-aware APIs.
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
| `CHAIN_SDK_CENTRALIZED_ENDPOINT` | Centralized endpoint |
| `CHAIN_SDK_CHAIN_ENDPOINT`, `CHAIN_SDK_REQUIRE_FINALIZED` | reserved (no runtime effect) |
| `CHAIN_SDK_CACHE_TTL_SECS` | Centralized anchor-cache TTL |
| `CHAIN_SDK_DID_VC_STORAGE_PATH`, `CHAIN_SDK_MOCK_STATE_PATH` | did-sdk VC storage path and Mock persistence path |

### 8.3 Validation

- `Centralized` requires an endpoint that is `https`, except for loopback `http` (`localhost` or a loopback IP).
- `Issuer` configuration prefix-validates both key IDs; secrets are resolved only for `file-keystore`.
- There is no scalar trust-root configuration or environment variable. Configuration does not
  supply AnchorProof roots; every root-aware call takes `AnchorProofRoots` from the Host-signed
  `host-trust-roots` document, and `preflight` performs no trust-root check.
- The controller DID is required at build time.

### 8.4 Build

- Rust 1.88, edition 2024, `resolver = "3"`; `chain-sdk` `0.7.0` consumes `did-sdk` `0.7.0` via the Cargo.lock-pinned git dependency. `chain-sdk` re-exports `did_sdk`, `did_sdk::keyvault_core`, and the did-sdk types named in its API.
- TLS uses `reqwest` with rustls and `tokio-tungstenite` with webpki roots; `native-tls`/`openssl` are not used.
- There is no chain/subxt dependency in this version.

---

## 9. Security considerations

- Private keys remain in `keyvault-core`; chain-sdk never exports them. Namespace checks occur in both chain-sdk and keyvault-core, and role gates precede backend and vault work.
- Centralized writes bind the operation name and canonical body. `canonical_json` is public so the chain service can reproduce the bytes exactly, and floating-point values are rejected.
- Centralized endpoints must be HTTPS (loopback HTTP excepted). Authorization-capable verification requires caller-supplied `AnchorProofRoots` from the Host-signed `host-trust-roots` document and fails closed without them; Centralized exposes no configured root. The configured chain service must implement idempotent create before Centralized create retry can be used safely; otherwise a `NetworkError`/`ChainUnavailable` retry may create duplicate anchors.
- Centralized attributed reads are nonce-bound raw evidence, not trusted by themselves. Security decisions must verify them against those roots (or use the root-aware SD, ServiceSigner and verify_delegation APIs); the raw legacy `*_for_verification` reads and discovery reads must not be used for authorization (§6.3).
- The AnchorProof signer is external to chain-sdk. Its accepted `did:key`s come only from the Host-signed `host-trust-roots` document; replacing that document's signer set is the Host's trust-root policy, not a chain-sdk configuration change. `ServiceSigner` additionally requires an active Service HostBinding attested for its exact `HostRef` on every sign.
- Mock is a test/diagnostic backend: raw attested evidence is `Unsupported`, while participant verification methods, the no-roots SD path and the roots-ignoring Mock SD path use trusted in-process state; it ignores idempotency keys and exposes fault injection and shared state. It must not be treated as a production verification authority.
- VC/SD proof and disclosure verification rules are did-sdk's; chain-sdk does not weaken them. Verification reuses the did-sdk base for holder/VC/disclosure checks and the shared did-sdk anchor verification layer for anchor proof, lifecycle, type/issuer and payload-hash checks; chain-sdk adds issuer-participant and service/status policy checks.
- The privacy limits in §7.5 are contractual and must not be overstated.

---

## 10. Conformance and change control

- This document is the single normative source for chain-sdk's public interface; code comments and examples must not be read as extending it. did-sdk mechanics are governed by the did-sdk contract.
- Any change to public traits, data types, error variants, configuration keys/environment variables, canonical JSON, attested-evidence formats, the ServiceIdentityBinding profile/preimage, HostLicense v2 profiles or claims, role/capability gates, or trust-root policy must update this document, the implementation, and the tests together.
- Conformance is exercised by the repository's tests (including Mock/Centralized consistency, role and capability gates, key namespaces, vault injection, shared Mock state, SD issuance/root-aware verification, credential status, attested-evidence verification, service identity/HostBinding, HostLicense v2, and did-sdk hash parity). Write-signature vectors are in `tests/fixtures/centralized_wire.json`.
- did-sdk owns the VC/SD/VP, keyvault and anchor-evidence verification mechanics; where this document names them it defers to the did-sdk contract, and chain-sdk tests assert byte parity and shared-verifier behavior rather than redefining those formats.
