# ChainSdk Interface Contract and Implementation Specification

| Item | Value |
|---|---|
| Document | ChainSdk interface contract and implementation specification |
| Package | `chain-sdk` `0.4.0-rc.3` R1 pre-release (did-sdk `0.5.0-rc.1` commit `09bcb8f`) |
| Status | R1 audit build; did-sdk pre-anchor confirmation/AnchorIntent integrated, SD v2, service-issued VC via did-sdk, no final release tag. Mock/Centralized are the implemented backends; the Substrate Chain backend remains future work. |
| Audience | Service-side Rust applications (gateways, issuers, verifiers), `chain-owner-sdk`, `did-sdk` maintainers |
| Normative | This document is the single source of truth for the contract. Any change follows §13. |

## Related Contracts

| Project | Document |
|---|---|
| did-sdk | [DidSdk Interface Contract](https://github.com/metercai/did-sdk/blob/main/docs/DidSdk-Interface-Contract.md) |
| keyvault-core | Internal module of did-sdk; see [DidSdk Interface Contract §3](https://github.com/metercai/did-sdk/blob/main/docs/DidSdk-Interface-Contract.md#3-keyvaultcore-internal-module-contract) |
| selective disclosure | [Selective Disclosure Interop](https://github.com/metercai/did-sdk/blob/main/docs/selective-disclosure-interop.md) |

---

## 1. Scope

### 1.1 Purpose

`chain-sdk` is the **service-side SDK** for Rust applications and the **functional superset of
`did-sdk`**. It includes the single did-sdk base (DID methods `did:key`/`did:peer`, VC wallet,
selective disclosure and VC/VP verification) and adds the service profile: `did:web`, participant/
issuer DIDs, service VC issuance coordination, chain/anchor/participant access and events. It
provides one trait, `ChainSdk`, implemented by Mock and Centralized backends and parameterised by
two service roles:

- backends: `Mock` (in-process), `Centralized` (HTTP + WebSocket); `Chain` (Substrate) is not part of this release;
- roles: `Verifier` (read-only) and `Issuer` (read + write + assertion signing).

It owns anchor queries and writes, participant queries, DID resolution entry points, participant
assertion signing and event subscriptions. It is not a governance SDK (that is chain-owner-sdk);
it **does** include the did-sdk VC wallet and verification surface.

### 1.2 Responsibilities and boundaries

```text
chain-owner-sdk          governance: register_participant, update_operator,
                         register_anchor_type, submit_delegated_anchor
        │ depends on
        ▼
chain-sdk                service superset: did-sdk base + did:web + participant/service signing
                         + service VC issuance coordination + anchor/participant access + events
        │ includes
        └── did-sdk             DID methods (did:key/did:peer) + VC wallet + SD/VC verification
              └── keyvault-core internal: KeyVault trait, FileKeystore, crypto primitives
```

| Concern | Owner |
|---|---|
| Anchor queries (`get_anchor`, `list_anchors`) | **chain-sdk** (verifier responsibility) |
| Anchor writes, participant self-management | **chain-sdk** (`Issuer`) |
| Participant registration / operator rotation / anchor-type registration / delegated-anchor submission | `chain-owner-sdk` |
| VC wallet, disclosure storage, holder presentation (`VP`), base VC/VP verification | **did-sdk base** (included by chain-sdk) |
| `did:web` resolution/signing, participant/issuer DID, service VC issuance coordination (did-sdk owns VC body/proof) | **chain-sdk service extension** |
| Private keys | `keyvault-core` (internal to did-sdk; never exported) |
| `subxt` | not a dependency in this release |

**R1 boundary (normative).** `did-sdk` has no `Chain` backend, no `get_anchor`, no `did:web` and
no `subxt` dependency. `chain-sdk` includes did-sdk and must not duplicate its VC wallet/SD; it
adds the service extensions and must not expose governance methods.

### 1.3 Non-goals

- Service governance (`chain-owner-sdk`), not a second DID base SDK.
- Python / Node / WASM bindings. `chain-sdk` is a server-side Rust contract.
- Production HSM / device secure enclave (feature hooks only).
- BBS+ selective disclosure (see §7.8).
- Real-chain acceptance without chain metadata and a node (see §5.3).

### 1.4 Layer contract (normative, M3)

`chain-sdk` is the **functional service-side / chain access layer** of the nested SDK stack:

```text
chain-owner / chain-owner-sdk  -> chain-sdk -> did-sdk -> keyvault-core
gateway / issuer / verifier    -> chain-sdk
user-side SDK / client app    -> did-sdk (base) / gateway (embeds chain-sdk) -> chain-owner
```

Rules:

1. `chain-sdk` **includes the single did-sdk base as a superset** and is the **only** chain
   access layer. It owns anchor queries/writes, participant queries, chain DID resolution,
   assertion signing, `did:web`, service VC issuance coordination and evidence/events. VC wallet/SD/VC
   verification from did-sdk are inherited and exposed through re-export/composition; chain-sdk
   must not duplicate them.
2. A user-side SDK using did-sdk must not call chain-owner or a chain node
   directly. It obtains chain-derived anchors/records through its **gateway**, which embeds
   `chain-sdk` and is the service-side access proxy. The gateway is an access proxy, not the
   anchor authority.
3. `chain-sdk` must **re-export the `did-sdk` crate and the `did-sdk::keyvault_core` surface
   used by its public API** (at minimum the crate roots and any types named in
   `ChainSdk`/`SelectiveDisclosure` signatures). `keyvault-core` is an internal module of
   did-sdk and is consumed through that path, never as a separate dependency. Downstream
   `chain-owner-sdk`, services and gateways must not add a second independently-versioned
   `did-sdk` dependency.
4. `chain-sdk` must not depend on `chain-owner-sdk` or `chain-owner`; the dependency direction is
   strictly one-way.
5. Gateway-proxied anchor reads must remain distinguishable from authoritative anchor storage.
   The gateway is a proxy: it may refuse service, but must not alter or replay anchor reads.
   Therefore M3 **anchor** read responses carry a chain-owner attestation (owner decision A;
   §14 T4), and M4 replaces/extends it with a chain proof. Participant and service-registry
   reads are not G8-attested in this release; they require a pinned/authenticated chain-owner
   transport. A proxy that can alter those reads can still alter issuer authorization.
6. There is no `did-sdk<Client>`/`did-sdk<Server>` split. The user-side base is the single
   did-sdk; chain-sdk is the service-side superset and is the only place for `did:web`,
   participant/issuer signing and service VC issuance coordination.

---

## 2. Roles, Backends and Capabilities

### 2.1 Service role: `SdkRole`

| Variant | Capabilities | Keys |
|---|---|---|
| `Verifier` | reads only (anchors, participants, DIDs, events) | **no** `KeyVault` loaded |
| `Issuer` | all `Verifier` reads + anchor writes + self-management + assertion signing | `chain-account/` (sr25519) and `participant-did/` (ed25519) |

`Verifier ⊂ Issuer` (linear inclusion). There is no "Issuer that cannot verify".

`role = "app"` is **not** accepted in M3: M1/M2 are not production, and there is no legacy role/state compatibility. Only `verifier`/`issuer` remain.

### 2.2 On-chain role: `ChainRole`

`ParticipantRecord.chain_role` is the **on-chain registry field** assigned by chain governance:
`Verifier`, `Issuer` or `ChainOwner`. It describes the on-chain capability boundary.

`SdkRole` is the **local instantiation choice** and decides which keys and capabilities are loaded.
The two concepts must not be merged.

### 2.3 Backend matrix

| Backend | `Verifier` | `Issuer` |
|---|---|---|
| `Mock` | in-memory reads; no `KeyVault`; assertion signing → `SignerUnavailable` | in-memory read/write; two keys |
| `Centralized` | HTTP reads; no `KeyVault` | HTTP writes signed with the chain key; `did:web` assertion signing |
| `Chain` | not implemented in this release; configuration fields are reserved | not implemented; configuration fields are reserved |

Privilege violations are identical across backends:

| Call | `Verifier` | `Issuer` |
|---|---|---|
| write methods (`create_anchor`, …) | `Unauthorized` | allowed (M3: Mock/Centralized; Chain is M4) |
| `update_*` on another participant | `Unauthorized` | `Unauthorized` |
| `sign_participant_assertion` | `SignerUnavailable` | allowed |

### 2.4 Capability assembly (did-sdk base + service extension)

| Capability | `Verifier` | `Issuer` | Config |
|---|---|---|---|
| `did-resolution` | yes | yes | `capabilities.did_resolution` (default `true`; `false` makes resolution methods and SD verification return `Unsupported`) |
| `vc-wallet` / SD / VC verification | included from did-sdk; runtime enable/disable | included; runtime enable/disable | `capabilities.vc_wallet` (default `true`; `false` makes chain-sdk service VC/SD paths return `Unsupported`) |
| `issuer-signing` | no | yes | `capabilities.issuer_signing` (default `true`; forced `false` for Verifier; `false` makes assertion signing return `SignerUnavailable`) |
| `KeyVault` | not loaded | two keys | — |
| writes | none | anchor writes + self-management + assertion signing | — |

chain-sdk includes the **single did-sdk base** (no Client/Server mode); its service extension
constructs the participant/issuer signer itself. There is no `did-sdk<Server>` object. Base
VC wallet/SD/verification are inherited and exposed; did:web, participant signing and service
VC issuance coordination are chain-sdk capabilities; did-sdk owns the VC body/proof mechanics.

---

## 3. Public Contract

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
    async fn check_credential_status(
        &self,
        vc: &did_sdk::VerifiableCredential,
    ) -> Result<Option<did_sdk::CredentialStatus>, ChainSdkError>;

    async fn get_participant(&self, participant_id: u32) -> Result<ParticipantRecord, ChainSdkError>;
    async fn get_participant_by_did(&self, did: &str) -> Result<Option<ParticipantRecord>, ChainSdkError>;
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
    async fn revoke_anchor(&self, anchor_id: &str) -> Result<(), ChainSdkError>;
    async fn renew_anchor(&self, anchor_id: &str, new_valid_until: u64) -> Result<(), ChainSdkError>;

    async fn update_authorized_domains(
        &self,
        participant_id: u32,
        domains: Vec<String>,
    ) -> Result<(), ChainSdkError>;
    async fn update_controller_did(
        &self,
        participant_id: u32,
        new_controller_did: &str,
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

**Semantics**

- `participant_did` returns `participant.controller_did`; required for selective disclosure issuance.
- `valid_until == 0` means permanent. `renew_anchor` on a permanent anchor returns
  `AnchorPermanent`; `revoke_anchor` on a revoked anchor returns `AnchorRevoked`.
- `update_*` may only target the instance's own `participant_id`; otherwise `Unauthorized`.
- `subscribe_event` is synchronous. Implementations keep callbacks in `std::sync::RwLock` and
  never hold the lock across `.await`. `"*"` subscribes to all event names. Cancellation is
  idempotent via the returned `FnOnce`.
- `resolve_did` resolves the **on-chain** DID record from the backend; it is not delegated to
  `did-sdk`. `resolve_did_key` is offline `did:key` decoding; `resolve_did_web` is a **chain-sdk
  service extension** (HTTPS), not a did-sdk capability.
- `ChainDidWebResolver` rejects private/non-global literal and DNS results, disables redirects
  and environment proxies, limits bodies to 1 MiB, and caches successful documents for 60s
  (256 entries; `with_cache_ttl(Duration::ZERO)` disables).
- `preflight` loads both configured issuer keys and, for Centralized + `vc_wallet`, requires
  `attestation_trust_root`; hosts should call it at
  startup because the synchronous constructors cannot await the KeyVault.
- `set_request_handler` installs the host service-issuance policy. chain-sdk wraps the handler
  with a 30 second timeout. did-sdk confirms before creating the anchor: no handler, denial or
  timeout leaves no anchor. A later signer failure after anchor creation is compensated by
  revoking the anchor.
- The service-issuance handler receives did-sdk `VcIssueRequest` with `anchor_intent`
  (`anchor_type`, `valid_until`, `subject`, `public_payload`, `service_id`, `idempotency_key`)
  and `anchor_payload_hash`; `anchor_id` is absent. The anchor is created only after approval.
- `capabilities` returns the effective flags after role convergence. DID resolution,
  service VC/SD paths and assertion signing enforce `did_resolution`, `vc_wallet` and
  `issuer_signing` respectively.
- `get_anchor_fresh` bypasses TTL caches for callers that need a freshness guarantee;
  verification/status checks use `get_anchor_for_verification`.
- `get_anchor_for_verification` is the authenticated read for security decisions.
  Mock returns its trusted in-process record; Centralized uses the G8 attested path with a
  fresh random nonce and requires `attestation_trust_root`.
- `list_anchors_by_subject` is the current chain-owner public listing; it returns `AnchorSummary`,
  requires a non-empty subject, and re-filters results client-side. `check_credential_status`
  resolves `credentialStatus.anchorId` references through authenticated anchor reads and returns
  `did_sdk::CredentialStatus`.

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

`SdPresentation` is `did_sdk::VerifiablePresentation`; `SdDisclosure` is `did_sdk::Disclosure`.
See §7.

### 3.3 Data types

| Type | Fields (normative) |
|---|---|
| `ParticipantRecord` | `participant_id: u32`, `controller_did: String`, `operator: String` (SS58), `chain_role: ChainRole`, `business_types: Vec<BusinessType>`, `authorized_domains: Vec<String>`, `active: bool` |
| `AnchorRecord` | `anchor_id`, `anchor_type: AnchorType`, `submitter_id: u32`, `issuer_did: String`, `delegated_by_did: Option<String>`, `payload_hash: String`, `revoked: bool`, `created_at: u64`, `valid_until: u64`, `subject: Option<AnchorSubject>`, `public_payload: Option<serde_json::Value>`, `service_id: Option<String>` |
| `AnchorSummary` | public subject-scoped projection: `anchor_id`, `anchor_type`, `issuer_did`, `payload_hash`, `revoked`, `created_at`, `valid_until`, `subject`, `public_payload` |
| `AnchorCreateOptions` | `subject: Option<AnchorSubject>`, `public_payload: Option<serde_json::Value>`, `service_id: Option<String>`, `idempotency_key: Option<String>` |
| `SdIssueRequest` | `credential_type`, `subject_did`, `mandatory_claims`, `disclosable_claims`, `anchor_type` (must be `IssuedVc`), `valid_until`, `anchor_options`, `idempotency_key: Option<String>`, `expiration_date`, `credential_status` |
| `SdIssuedCredential` | `credential`, `disclosures`, `anchor_id`, `payload_hash` |
| `SdVerificationReport` | `verified`, `anchor_id` (first credential), `disclosed` (aggregate), `undisclosed_count`, per-credential `credential_anchor_ids` and `credential_disclosures` |
| `DidRecord` | `did: String`, `doc_hash: Option<String>`, `owner: Option<String>`, `block_number: Option<u64>` |
| `DidDocument` | `id: String`, `verification_methods: Vec<VerificationMethod>` |
| `VerificationMethod` | `id`, `controller`, `public_key_bytes: Vec<u8>` |
| `EventData` | `event_name: String`, `anchor_id: Option<String>`, `participant_id: Option<u32>`, `block_number: Option<u64>`, `payload: serde_json::Value` |
| `HealthStatus` | `healthy: bool`, `mode: String`, `detail: Option<String>`, `block_number: Option<u64>` |
| `Ed25519Signature` / `Sr25519Signature` | newtype over `Vec<u8>` |
| `Ed25519PublicKey` | newtype over `[u8; 32]` |

`AnchorType`: `EmailBinding`, `DomainControl`, `DidDocument`, `Warrant`, `Delegation`,
`OrgMembership`, `IssuedVc`, `GatewayAccess`, `KeyEncryption`, `Custom(String)`. JSON form:
`{"kind":"EmailBinding"}` or `{"kind":"Custom","name":"..."}`.

`BusinessType`: `ChainOwner`, `LegalAnchor`, `CarrierWitness`, `AppMembership`, `EmailBinding`,
`DomainControl`, `EmailGateway`, `RelyingParty`, `Warrant`, `Delegation`. **Never used for
authorization.**

`AssertionPurpose`: `ParticipantRegistration`, `VcIssuance`, `DelegationAck`. The value is
advisory and is not part of the signed bytes; callers must apply their own domain separation
inside the payload (did-sdk's `IssuedVc-v1` input already does).

### 3.4 Errors

`ChainSdkError` variants:

| Group | Variants |
|---|---|
| Anchor | `AnchorNotFound`, `AnchorTypeNotRegistered`, `AnchorPermanent`, `AnchorRevoked`, `AnchorExpired`, `AnchorPayloadMismatch` |
| Participant | `ParticipantNotFound`, `ParticipantDidNotFound`, `ParticipantInactive` |
| Access | `Unauthorized`, `KeyNamespaceViolation`, `SignerUnavailable` |
| Transport | `ChainUnavailable`, `NetworkError` |
| Input / signing | `InvalidArgument`, `SigningFailed`, `UserRejected`, `ConfirmationUnavailable`, `Timeout`, `Unsupported`, `ConfigError` |
| Selective disclosure | `DisclosureHashMismatch`, `DisclosureDuplicate`, `DisclosureAmbiguous`, `DisclosureMissing`, `SdAlgUnsupported`, `VerificationFailed(VerificationReason)` |

`KeyVaultError` is mapped through **one** function (`map_vault_err`). All 13 variants are covered:

| `KeyVaultError` | `ChainSdkError` |
|---|---|
| `KeyNotFound` | `SignerUnavailable` |
| `KeyAlreadyExists` | `InvalidArgument` |
| `UserRejected` | **`UserRejected` (1:1, no string comparison)** |
| `InvalidPassword`, `Locked` | `SignerUnavailable` |
| `SigningFailed` | `SigningFailed` |
| `IoError` | `ChainUnavailable` |
| `InvalidKeyFormat`, `SerializationError` | `InvalidArgument` |
| `DecryptionFailed` | `SigningFailed` |
| `Unsupported` | `InvalidArgument` |
| `NamespaceViolation` | **`KeyNamespaceViolation`** |
| `AlgorithmMismatch` | `InvalidArgument` |

---

## 4. Keys and Role Gates

### 4.1 Two service-side key namespaces

| Namespace | Algorithm | Purpose | Only entry point |
|---|---|---|---|
| `chain-account/` | sr25519 | extrinsic signing, HTTP write-body signing | `keys::sign_extrinsic` |
| `participant-did/` | ed25519 | participant assertion signing (legacy/generic) | `keys::sign_participant_assertion_inner` |
| `service-did/` | ed25519 | service instance identity (ServiceDID) | service identity signing entry point |
| `issuer-did/` | ed25519 | service anchor issuer (IssuerDID); also a service participant DID/key when the participant controller is IssuerDID (D5) | issuer/participant signing entry point |
| `attestation/` | ed25519 | chain-owner G8 attestation signer | attestation signing entry point |

Both entry points validate the prefix **before** calling the vault and return
`KeyNamespaceViolation` on mismatch. `keyvault-core` independently validates namespace and
algorithm, giving two layers of protection. Return types differ (`Sr25519Signature` vs
`Ed25519Signature`), so the two paths cannot be mixed at the type level.

### 4.2 Key provisioning

`keyvault-core` generates `KeyId`s from public keys:
`chain-account/<SS58>` and `participant-did/did_key_<multibase>`. It has no import API and does
not accept caller-chosen local ids.

Therefore `key_vault.keys.operator` and `participant_did` must reference **existing** keys.
`chain-sdk` never silently creates identity keys. `mini_cli init-keys` generates both keys in the
configured `FileKeystore` and prints the actual `KeyId`s for configuration. Call
`ChainSdk::preflight` on an `Issuer` to fail fast on missing keys.

### 4.3 Password resolution

Only for `Issuer` and `scheme = "file-keystore"`:

```text
explicit override
  → env(password_env, default CHAIN_KEYSTORE_PASSWORD)
  → password_file
  → allow_auto_generate_password (32 random bytes, file mode 0600)
  → ConfigError
```

`scheme = "memory-keystore"` needs no password and is intended for tests / Mock.

### 4.4 Role gate order (normative)

All writes and assertion signing MUST call the gate **before any backend logic or vault call**:

| Method | Gate |
|---|---|
| `create_anchor`, `revoke_anchor`, `renew_anchor` | `ensure_issuer()` |
| `update_authorized_domains`, `update_controller_did` | `ensure_self(participant_id)` (calls `ensure_issuer` then checks self) |
| `sign_participant_assertion` | `ensure_signer()` |

`business_types` is never read by the gate.

---

### 4.5 Vault injection (host integration)

A host that must use the same keys (for example `chain-owner-sdk` governance signing) can open
the vault once and inject it. The SDK then never opens a second keystore.

| Function | Behaviour |
|---|---|
| `build_key_vault(&cfg)` | Opens/constructs the vault described by the config (`file-keystore` needs a resolved password; `memory-keystore` is fresh; unknown scheme → `ConfigError`). |
| `build_chain_sdk_with_vault(&cfg, vault)` | Builds the selected backend with the supplied vault. |
| `build_mock_chain_sdk_with_vault`, `build_centralized_chain_sdk_with_vault` | Concrete-type variants. |

Rules:

- `role` must be `Issuer`; `Verifier + vault` returns
  `ConfigError("vault injection requires role issuer")` (never silently ignored).
- `config.key_vault.keys` still selects the two `KeyId`s and is prefix-validated; in injection
  mode `scheme` / `path` / `password_file` are not used to open storage.
- The injected `Arc<dyn KeyVault>` is used as-is. Namespace checks and the two signing entry
  points are unchanged.

---

## 5. Backend Behaviour

### 5.1 `Mock`

- State: anchors, participants, `did_participant` index, `account_participant` index,
  registered anchor types, DID records, internal time and anchor sequence.
- Optional JSON persistence via `mock.state_path` (atomic write: temp file + `sync_all` + rename).
- Fault injection for tests: `Latency { op, millis }`, `Unavailable`, `Specific { op, error }`,
  plus `set_chain_unavailable(true)`.
- Events emitted: `AnchorCreated`, `AnchorRevoked`, `AnchorRenewed`, `ParticipantUpdated`.
- `created_at` uses the internal time line (`advance_time`).
- **Shared state (v0.1.1).** `MockChainSdk` owns a `MockStateHandle`
  (`Arc<RwLock<MockState>>`). `state_handle()` returns a clone that shares the same state;
  `MockStateHandle::update(|state| ...)` performs an atomic synchronous mutation and
  `persist()` writes the current state to `mock.state_path`. Use
  `build_mock_chain_sdk_with_state_handle[_and_vault]` to construct with a caller-owned handle.
- External writes made through the handle **do not emit events** in v0.1.1; the host must call
  `persist()` explicitly. Events emitted by SDK methods themselves are unchanged.

### 5.2 `Centralized`

**HTTP reads**

| Operation | Request |
|---|---|
| health | `GET /health` → `{healthy, block_number?, detail?}` |
| anchor | `GET /anchors/{anchor_id}` (404 → `AnchorNotFound`) |
| anchors (public, subject-scoped) | `GET /anchors?subject={subject}[&anchor_type={kind}]` → `Vec<AnchorSummary>`; current chain-owner requires a non-empty subject and returns the public projection (no `submitter_id`) |
| participants | `GET /participants` |
| participant | `GET /participants/{participant_id}` |
| participant by DID | `GET /participants/by-did/{did}` (404 → `Ok(None)`) |
| DID | `GET /dids/{did}` (404 → `Ok(None)`) |

Path segments are percent-encoded with `reqwest::Url::path_segments_mut`, so DIDs containing `:`
and `/` are safe.

**HTTP writes (Issuer only)**

| Operation | Request |
|---|---|
| create anchor | `POST /anchors` ← `{anchor_type, payload_hash, valid_until}` or the scoped create shape with `subject/public_payload/service_id/idempotency_key` → `{anchor_id}` |
| revoke | `POST /anchors/{id}/revoke` ← `{}` |
| renew | `POST /anchors/{id}/renew` ← `{valid_until}` |
| domains | `POST /participants/{id}/domains` ← `{domains}` |
| controller DID | `POST /participants/{id}/controller-did` ← `{controller_did}` |

Signature:

```text
payload = op || "\n" || canonical_json(body)
headers = x-chain-signer: <KeyId>
          x-chain-signature: <lowercase hex(sr25519 signature)>
          x-chain-op: <op>
```

`canonical_json`: recursive ascending object keys, compact separators, UTF-8; **floating point
numbers are rejected**. `op` values are the method names above.

**Create-anchor idempotency/retry.** `AnchorCreateOptions.idempotency_key` and
`SdIssueRequest.idempotency_key` are optional 1..=128 visible-ASCII keys; when `SdIssueRequest`
has none, chain-sdk generates a 32-byte lowercase-hex key for that issuance attempt and reuses it
for every provider/anchor retry. Callers that need survival across caller-level retries/restarts
must supply a stable key (decision 8). The key is sent as a signed field in the create-anchor
body. Centralized performs up to **3 attempts total** on `NetworkError`/`ChainUnavailable`, but
only when an idempotency key is present; 4xx/invalid/unauthorized/conflict errors are never
retried. Mock ignores idempotency. Retrying is safe only after chain-owner CO-B idempotency is
deployed; against an older chain-owner the key is ignored and a 5xx/timeout retry could create a
duplicate.

**Cache.** `get_anchor` is cached (TTL = `cache_ttl_secs`; `0` disables). `revoke_anchor` and
`renew_anchor` invalidate the cached entry. Verification/status paths use
`get_anchor_for_verification`; Centralized uses the G8 attested path with a fresh nonce instead
of the cache.

**Events.** `GET {endpoint}/events` WebSocket; each text frame is one `EventData` JSON object.
Connection is established lazily on the first subscription, reconnects with a 1 s delay, and stays
open for the process lifetime. Unsubscribing removes the callback only.

**Canonical JSON.** `chain_sdk::canonical_json` is public and is the single implementation used
for signing. Rules: recursive ascending object keys, arrays keep order, compact separators, UTF-8,
and **floating point numbers are rejected**. Servers must reproduce these bytes exactly:

```text
payload = op || "\n" || canonical_json(body)
```

**Error body.** Every write error is parsed as:

```json
{ "code": "ANCHOR_PERMANENT", "message": "...", "request_id": "...", "details": { } }
```

The body is read with a **16 KiB limit**; if it is missing, too large, non-JSON, or the code is
unknown, the SDK falls back to status-code mapping. `404` is handled per endpoint exactly as
before (`get_anchor` → `AnchorNotFound`, `get_participant` → `ParticipantNotFound`,
`get_participant_by_did` / `resolve_did` → `Ok(None)`).

| Server `code` | `ChainSdkError` |
|---|---|
| `ANCHOR_NOT_FOUND` | `AnchorNotFound(anchor_id)` |
| `ANCHOR_PERMANENT` | `AnchorPermanent(anchor_id)` |
| `ANCHOR_REVOKED` | `AnchorRevoked(anchor_id)` |
| `ANCHOR_TYPE_NOT_REGISTERED` | `AnchorTypeNotRegistered(details.anchor_type)` when present, else `InvalidArgument` |
| `PARTICIPANT_NOT_FOUND` | `ParticipantNotFound(participant_id)` |
| `PARTICIPANT_INACTIVE` | `ParticipantInactive(participant_id)` |
| `UNAUTHORIZED`, `NOT_CHAIN_OWNER`, `INVALID_SIGNATURE`, `INVALID_DID_SIGNATURE`, `INVALID_OPERATOR_SIGNATURE`, `INVALID_DELEGATION_SIGNATURE`, `ISSUER_NOT_AUTHORIZED` | `Unauthorized(message)` |
| `PARTICIPANT_ALREADY_EXISTS`, `DID_ALREADY_BOUND`, `OPERATOR_ALREADY_BOUND`, `CONFLICT`, `INVALID_ARGUMENT`, `IDEMPOTENCY_KEY_CONFLICT`, `INVALID_IDEMPOTENCY_KEY` | `InvalidArgument(message)` |
| `INTERNAL`, `UNAVAILABLE` | `ChainUnavailable(message)` |
| unknown / non-JSON | status-code fallback: 401/403 → `Unauthorized`; 409 → `InvalidArgument`; 5xx → `ChainUnavailable`; other → `NetworkError` |

`revoke_anchor`: 409 + `ANCHOR_REVOKED` → `AnchorRevoked`; other 409 → `InvalidArgument`.
`renew_anchor`: 409 + `ANCHOR_PERMANENT` → `AnchorPermanent`; 409 + `ANCHOR_REVOKED` →
`AnchorRevoked`; other 409 → `InvalidArgument`.

The legacy `list_anchors(anchor_type, submitter_id)` method remains for older endpoints but
cannot satisfy the current chain-owner public list (which requires `subject`); new callers use
`list_anchors_by_subject` and `AnchorSummary`. The `issuer_did` filter is accepted by current
chain-owner but is not yet exposed by chain-sdk's subject method.

`get_anchor_attested` returns `AnchorNotFound` for HTTP 404 and **fails closed** with
`ConfigError` when the response is present but `attestation_trust_root` is not configured; when
configured it verifies the chain-owner G8 signature before returning.

**Wire fixtures.** [`tests/fixtures/centralized_wire.json`](../tests/fixtures/centralized_wire.json)
contains reproducible `create_anchor`, `renew_anchor` and `update_controller_did` vectors
(`body`, `canonical`, `payload`, `signature_hex`, `public_key_hex`, `signer`). They are verified
byte-for-byte by `tests/centralized_wire_fixtures.rs` and can be used by the server's
compatibility tests.

### 5.3 `Chain` (not implemented in this release)

`ChainSdkMode` in this release has only `Mock` and `Centralized`. The `chain_endpoint` /
`require_finalized_node` fields are reserved for a future Substrate backend and have no runtime
effect. A future implementation must add the chain dependency and preserve the same role gates;
the old subxt design notes are intentionally not part of this pre-release contract.

### 5.4 Consistency

Mock and Centralized must return the same result or the same error variant for the same logical
operation. `tests/consistency.rs` covers reads, 404s, role violations and health. There is no
`Chain` backend in this release.

---

## 6. Participant Identity and Delegated Anchors

### 6.1 Three-part binding (S15)

```text
controller_did (did:web, identity root)
      ↔ participant_id (on-chain primary key)
      ↔ operator (SS58 chain account)
```

`did_participant` and `account_participant` indexes are maintained together.
`update_controller_did` migrates the DID index and rejects a DID already bound to another
participant. A successful self-update also updates `participant_did()` for subsequent local
issuance/anchor writes; external controller rotation still requires rebuilding/restarting the
SDK. `operator` is never changed by `chain-sdk` (governance-only operation).

### 6.2 `business_types` (S20)

`business_types` is descriptive metadata for discovery/UX. It **must not** be consulted for
authorization. The only inputs are `SdkRole`, `chain_role` (also used by verification's issuer
check) and `authorized_domains`.

### 6.3 Delegated anchor semantics (S16)

| Field | Meaning |
|---|---|
| `issuer_did` | semantic issuer = **trust-chain root** (the delegating party) |
| `submitter_id` | actual submitter participant (governance audit) |
| `delegated_by_did` | proxy/delegate DID (transparent audit); `None` for self-submission |

`chain-sdk::create_anchor` always self-submits: `issuer_did = controller_did`,
`delegated_by_did = None`. Delegated anchors are submitted by
`chain-owner-sdk::submit_delegated_anchor`; `chain-sdk` only reads them.

---

## 7. VC Selective Disclosure (Salted Hash)

### 7.1 Model

Selective disclosure is added **without changing the on-chain anchor primitive**: the chain stores
one hash of the whole VC. Only the VC body, the disclosures and the SDK capabilities are extended.

| Artifact | Content |
|---|---|
| VC | `did_sdk::VerifiableCredential`; `credentialSubject._sd` = SD v2 hashes, `_sd_alg = "sha-256-v2"`; service-issued credentials also carry the top-level `anchor_id` credential-anchor linkage and may carry `credentialStatus` |
| Disclosures | `did_sdk::Disclosure { salt, name, value }`, delivered with the VC (not inside it) |
| VP | `did_sdk::VerifiablePresentation` with `disclosures: Some([...])` and holder proof |
| Anchor | `payload_hash` over the VC without `proof` and `anchor_id`; lifecycle unchanged |

The private key for the issuer proof is the `participant-did/` key, accessed only through
`sign_participant_assertion`.

### 7.2 Salted hash (`sd-v2`, delegated to did-sdk)

SD v2 hashing, field/type separation, disclosure canonicalization and the `_sd_alg` value are
owned by did-sdk 0.5 (`Disclosure::hash_string`, `SD_ALG = "sha-256-v2"`). chain-sdk no longer
implements the old `sd-v1` SHA-256 formula. chain-sdk tests assert byte parity with did-sdk.
A fresh salt is generated for each claim of each VC; the old `sd-v1` golden vector is obsolete.

### 7.3 Issuance (Issuer)

```text
1. chain-sdk maps `SdIssueRequest` to did-sdk `ServiceCredentialRequest` and supplies the
   participant-key `CredentialIssuer` signer, `CredentialAnchorProvider` and host
   `RequestHandler` policy.
2. did-sdk builds the VC body, SD v2 `_sd`/disclosures, optional `credentialStatus`, anchor
   payload hash (`anchor_id`-less, proof-less), obtains the provider's side-effect-free
   `AnchorIntent`, and confirms `VcIssueRequest` with `anchor_intent`/`anchor_payload_hash`.
3. Only after approval does did-sdk call `create_anchor(intent, payload_hash)`; chain-sdk maps
   the approved intent into `create_anchor_with_options` (subject/public_payload/service_id/
   idempotency_key), writes `anchor_id`, and did-sdk signs `IssuedVc-v1`.
4. chain-sdk returns `SdIssuedCredential` only after success and compensates a later signer
   failure by revoking the known anchor. A rejected/missing handler creates no anchor.
   Ambiguous anchor creation is retried when an idempotency key is present (CO-B chain-owner
   idempotency is required); an exhausted ambiguity remains a host/chain-owner reconciliation
   case.
5. Delivery of `{VC, disclosures}` is an application concern; did-sdk 0.5 stores credentials
   by content hash through its credential store.

### 7.4 Presentation (`VP-SD-v1`)

The holder builds the VP with did-sdk 0.5 (`build_vp_selective`). The holder signature covers:

```text
VP-SD-v1
{holder}
{challenge}
{domain}
{disclosures_hash}
{vc_hash_1}
...
{vc_hash_n}
```

- `disclosures_hash` = hex(SHA-256(compact JSON array of disclosures)); delegated to
  `did_sdk::sd::disclosures_hash`;
- `vc_hash_i` = hex(BLAKE2b-256(compact full VC JSON, including proof)).

Unselected disclosures are not sent. `_sd` in the VC still contains their hashes.

### 7.5 Verification (Verifier)

```text
1. compare challenge and domain with the session; require VP disclosures and a credential
2. did-sdk verify_vp: holder proof, VC proofs, disclosure hashes, `_sd_alg == "sha-256-v2"`
3. reject a credential whose `credentialSubject.id` is not the VP holder; reject a VP with
   more than 8 credentials (chain-sdk SD profile limit)
4. for each VC: top-level `anchor_id` exists, read it through the authenticated verification
   path, reject revoked/expired
   (`valid_until != 0 && now >= valid_until`), require `anchor_type == IssuedVc`,
   `anchor.issuer_did == credential.issuer`, and a registered active Issuer/ChainOwner
   participant controller for the issuer
5. if `credentialStatus` is present, resolve every `anchorId` through authenticated reads
   (at most 8 status entries per VC and 32 total across the VP); revoked/unknown anchors or
   unsupported status entries fail closed
6. recompute anchor payload hash and compare with the anchored value
7. return per-credential anchors/disclosures plus the legacy aggregate `anchor_id` and
   `disclosed` map/`undisclosed_count`
```

Step 2 reuses the unified did-sdk base `verify_vp` (with chain-sdk's `did:web` resolver where
needed), so chain-sdk and did-sdk cannot drift on the holder/VC/disclosure rules. Anchor checks
remain chain-sdk's responsibility (R1).

This SD report profile requires the top-level `IssuedVc` credential anchor. A profile such as
EmailBindingVC that has only `credentialStatus.anchorId` and no top-level `anchor_id` is checked
with did-sdk proof/expiry/`verify_vc` verification plus `ChainSdk::check_credential_status`
(fact-anchor status resolution); its fact anchor's payload hash is not compared with the VC hash.

### 7.6 SD error codes

| Code | Cause |
|---|---|
| `DisclosureHashMismatch` | recomputed digest is not in `_sd` (tampered salt/name/value) |
| `DisclosureDuplicate` | the same claim name is disclosed twice in one VC |
| `DisclosureAmbiguous` | one disclosure hash matches multiple VCs |
| `DisclosureMissing` | VP has no `disclosures`, VC has no `_sd`, or VC has no `anchor_id` |
| `SdAlgUnsupported` | `_sd_alg` is missing or not `sha-256-v2` |
| `AnchorPayloadMismatch` | recomputed anchor hash differs (VC body tampered) |
| `AnchorRevoked` / `AnchorExpired` | anchor lifecycle failed |
| `ConfirmationUnavailable` / `UserRejected` / `Timeout` | host service-issuance policy failed/declined/timed out |

### 7.7 Privacy boundary (honest disclosure)

| Threat | Mitigated | Mechanism |
|---|---|---|
| Verifier sees undisclosed values | yes | only selected disclosures are sent |
| Verifier forges/tampers disclosed values | yes | digest match + issuer proof |
| Verifier forges existence of an undisclosed claim | yes | its hash is in `_sd` |
| Cross-VC correlation (ID card vs. driver licence) | yes | independent random salt per VC per claim |
| Dictionary attack on a value | yes | random salt |
| Same-VC correlation across presentations | **no** | `_sd` hashes are fixed per VC |
| Multiple verifiers colluding to assemble a profile | **no** | information once disclosed cannot be revoked |
| Verifier storing disclosed values | **no** | out of cryptographic scope |

Mitigations: minimum-disclosure policy, verifier registration/audit, short VP lifetime, and
eventually BBS+ predicates.

### 7.8 BBS+ upgrade path

BBS+ is **not** in this release. It becomes relevant when many verifiers may collude, the same VC
is shown frequently, or predicate proofs (e.g. "age > 18") are required. The intended path is a
coexisting `_bbs` field with a format selector, not a replacement of `_sd`.

---

## 8. Configuration

### 8.1 TOML

```toml
[chain_sdk]
mode = "mock"                   # mock | centralized
role = "issuer"                 # verifier | issuer
participant_id = 4
cache_ttl_secs = 300
# attestation_trust_root = "did:key:..."  # required for Centralized verified anchor reads
# Reserved (no runtime effect in this release):
# chain_endpoint = "ws://127.0.0.1:9944"
# require_finalized_node = true
# valid_until_refresh_window_secs = 86400

[chain_sdk.key_vault]
scheme = "file-keystore"        # file-keystore | memory-keystore
path = "./participant-keys"
password_env = "CHAIN_KEYSTORE_PASSWORD"
password_file = "./participant-keys/password"
allow_auto_generate_password = true

[chain_sdk.key_vault.keys]
operator = "chain-account/..."                 # actual KeyId from init-keys
participant_did = "participant-did/did_key_..." # actual KeyId from init-keys

[chain_sdk.participant]
controller_did = "did:web:mail.example.com:issuer"

[chain_sdk.did]
vc_storage_path = "./participant-vc-store"

[chain_sdk.mock]
# state_path = "./mock-state.json"              # optional persistence

[chain_sdk.capabilities]
did_resolution = true
vc_wallet = true
issuer_signing = true          # forced false for Verifier

[chain_sdk.centralized]
endpoint = "http://localhost:8080"
```

### 8.2 Environment variables

| Variable | Overrides |
|---|---|
| `CHAIN_SDK_HOME` / `CHAIN_SDK_CONFIG_FILE` | home directory / config file path |
| `CHAIN_SDK_MODE` / `CHAIN_SDK_ROLE` | `mock, centralized`, `verifier, issuer` |
| `CHAIN_SDK_PARTICIPANT_ID` / `CHAIN_SDK_CONTROLLER_DID` | identity |
| `CHAIN_KEYSTORE_PASSWORD` | keystore password (Issuer, file-keystore) |
| `CHAIN_SDK_KEYVAULT_SCHEME` / `_PATH` / `_PASSWORD_FILE` | keystore |
| `CHAIN_SDK_OPERATOR_KEY_ID` / `CHAIN_SDK_PARTICIPANT_DID_KEY_ID` | key ids |
| `CHAIN_SDK_VC_WALLET` / `CHAIN_SDK_DID_RESOLUTION` / `CHAIN_SDK_ISSUER_SIGNING` | capabilities |
| `CHAIN_SDK_ATTESTATION_TRUST_ROOT` | G8 verification trust root |
| `CHAIN_SDK_CENTRALIZED_ENDPOINT` | endpoint; `CHAIN_SDK_CHAIN_ENDPOINT` is reserved |
| `CHAIN_SDK_REQUIRE_FINALIZED` / `CHAIN_SDK_CACHE_TTL_SECS` | behaviour |
| `CHAIN_SDK_DID_VC_STORAGE_PATH` / `CHAIN_SDK_MOCK_STATE_PATH` | storage |

**Precedence:** explicit `ConfigOverrides` > environment > TOML > defaults.
Switching `mode` requires a process restart.

**Requirement:** `participant.controller_did` must be non-empty when building an SDK (both roles),
because the chain-sdk service profile requires a participant DID for `did:web`/participant
signing. `resolve_config` itself allows an empty value so that configuration can be inspected
without building.

---

### 8.3 Host integration APIs (v0.1.1)

All items below are re-exported from the crate root (`chain_sdk::...`).

| API | Purpose |
|---|---|
| `build_key_vault(&cfg)` | Open/construct a `KeyVault` once. |
| `build_chain_sdk_with_vault(&cfg, vault)` | Build `Arc<dyn ChainSdk>` with an injected vault. |
| `build_mock_chain_sdk_with_vault`, `build_centralized_chain_sdk_with_vault` | Concrete backends with an injected vault. |
| `MockStateHandle::new(state)`, `snapshot()`, `update(..)` | Shared Mock state (`Arc<RwLock<MockState>>`). |
| `MockChainSdk::state_handle()`, `persist()` | Share state / persist explicitly. |
| `build_mock_chain_sdk_with_state_handle(&cfg, handle)` | Mock backend sharing caller state. |
| `build_mock_chain_sdk_with_state_handle_and_vault(&cfg, handle, vault)` | Mock backend sharing state **and** vault. |
| `canonical_json(&value)` | Public canonical JSON for wire signing. |

Existing constructors (`build_chain_sdk`, `build_mock_chain_sdk_with_state`, …) are unchanged.

---

## 9. Platform and Build

### 9.1 Targets

| Target | Runner | Requirement |
|---|---|---|
| `x86_64-unknown-linux-musl` | ubuntu-latest | fully static (`file`/`ldd` assertion) |
| `aarch64-unknown-linux-musl` | ubuntu-latest | fully static |
| `aarch64-apple-darwin` | macos-15 | native |
| `x86_64-pc-windows-msvc` | windows-latest | native |

Cross-compilation is performed **only on GitHub Actions runners**. Toolchain: Rust 1.88.0
(`edition 2024`, `resolver = "3"`). Linux musl uses `cargo-zigbuild` + zig 0.13.

### 9.2 Dependencies and static linking

- TLS: `reqwest(rustls-tls)` and `tokio-tungstenite(rustls-tls-webpki-roots)`; `ring` is accepted
  as the rustls provider (pure Rust + assembly, no system library).
- Forbidden: `native-tls`, `openssl`, non-bundled `-sys` dependencies.
- There is no `subxt` dependency in this pre-release; chain-sdk depends on did-sdk 0.5.
- `did-sdk` is the external base dependency; `keyvault-core` is its internal module and is consumed
  only through `did_sdk::keyvault_core` (re-exported by `chain-sdk` for chain-owner consumers).
- `Cargo.lock` is committed and CI runs with `--locked`.

### 9.3 CI

| Workflow | Checks |
|---|---|
| `ci` | `cargo fmt --check`, clippy `-D warnings`, `cargo test --all-features`, trait method completeness |
| `rust-musl` | four-target build matrix, static assertions, artifact upload |
| `consistency` | Mock vs Centralized semantics + role gate |
| `roles` | role matrix, S18/S17 grep assertions, `did-sdk` has no `subxt` |

---

## 10. Security Considerations

- Private keys never leave `keyvault-core`; `SecretString` is redacted in `Debug`.
- Namespace and algorithm checks occur in both `chain-sdk` and `keyvault-core`.
- Role checks precede all backend and vault operations.
- Centralized writes sign `op + canonical JSON`; the canonical form rejects floats and is
  documented so the service can reproduce it byte-for-byte.
- `UserRejected` is propagated 1:1 from the vault, never string-matched.
- Selective-disclosure verification reuses the did-sdk 0.5 base for holder/VC/disclosure checks; anchor,
  issuer registration, credentialStatus and authenticated anchor-read policy are checked by
  `chain-sdk`. Participant/service reads remain a trusted-transport boundary.
- Mock mode is for tests only; `health_check.mode` exposes the active backend.
- The privacy limits in §7.7 are part of the contract and must not be overstated.

---

## 11. Acceptance Criteria

### 11.1 Core contract (S1–S20)

| ID | Criterion | Evidence |
|---|---|---|
| S1 | Complete trait: all declared methods present | `cargo check`; CI method-list check |
| S2 | Mock and Centralized backends selectable by `mode` | `tests/config_resolution.rs`, `tests/role_matrix.rs` |
| S3 | Backend semantic consistency (M3 Mock vs Centralized; Chain is M4) | `tests/consistency.rs` |
| S4 | Mock preload + persistence | `tests/mock_persistence.rs`, `tests/role_gate.rs` |
| S5 | Mock fault injection | `tests/mock_fault_injection.rs` |
| S6 | Centralized endpoint mapping | `tests/centralized_contract.rs` |
| S7 | Centralized write signature | `tests/centralized_signing.rs` |
| S8 | Centralized TTL cache | `tests/centralized_cache.rs` |
| S9 | Role interception in all backends | `tests/role_gate.rs`, `tests/role_matrix.rs` |
| S10 | Built-in key management | `tests/keys_namespace.rs`, config tests |
| S11 | Event subscription in all backends | `tests/event_subscription.rs` |
| S12 | Consistency suite | `tests/consistency.rs` |
| S13 | `keyvault-core` integration and error mapping | `tests/keyvault_integration.rs` |
| S14 | Namespace isolation | `tests/keys_namespace.rs` |
| S15 | Participant three-part binding | `tests/participant_binding.rs` |
| S16 | Delegated anchor semantics | `tests/participant_binding.rs` |
| S17 | Role-based capability assembly | `tests/capabilities.rs`, `src/config.rs` unit tests |
| S18 | No governance methods | `tests/no_governance.rs`, `scripts/verify-roles.sh` |
| S19 | Self-management scope | `tests/role_gate.rs` |
| S20 | `business_types` not used for authorization | `tests/participant_binding.rs` |

Additional platform criteria:

| ID | Criterion |
|---|---|
| P1 | `x86_64-unknown-linux-musl` fully static |
| P2 | `aarch64-unknown-linux-musl` fully static |
| P3 | `aarch64-apple-darwin` native build |
| P4 | `x86_64-pc-windows-msvc` native build |
| P5 | One `mini_cli` artifact per target |

### 11.2 Selective disclosure

| ID | Criterion | Evidence |
|---|---|---|
| I1 | 16-byte random salt per claim; did-sdk SD v2 digest | `tests/sd_issue.rs`, `tests/did_sdk_parity.rs` |
| I2 | Correct `_sd` and `_sd_alg` | `tests/sd_issue.rs` |
| I3 | Independent salts across claims and VCs | `tests/sd_issue.rs` |
| I4 | Disclosure format `[salt, name, value]` | `tests/sd_issue.rs` |
| I5 | Anchor hash unchanged (VC with `_sd`, without disclosures) | `tests/sd_issue.rs` |
| I6 | VC + disclosures delivered together | did-sdk 0.5 content-hash credential store (`store_vc_with_disclosures`) |
| V1 | Holder signature and challenge | `tests/sd_verify.rs` |
| V2 | Issuer VC signature | `tests/sd_verify.rs` |
| V3 | Disclosure digest match | `tests/sd_verify.rs` |
| V4 | Undisclosed values invisible | `tests/sd_verify.rs` |
| V5 | Anchor revoked/expired check | `tests/sd_verify.rs` |
| V6 | Tamper detection | `tests/sd_verify.rs` |
| V7 | Duplicate disclosure detection; holder-subject and anchor/issuer/status checks; authenticated anchor reads | `tests/sd_verify.rs`, `tests/credential_status.rs` |
| P1 | Cross-VC unlinkability | `tests/sd_issue.rs` |
| P2 | Same-VC linking documented as accepted | §7.7 |
| P3 | Dictionary-attack protection | random salt |

Holder-side storage, selection UI and VP construction (D1–D5) are `did-sdk` responsibilities and
are validated in that repository.

---

### 11.3 Host integration (CS-01–CS-06)

| ID | Criterion | Evidence |
|---|---|---|
| CS-01 | Vault injection reuses one vault; no second keystore; `Verifier + vault` → `ConfigError` | `tests/vault_injection.rs` |
| CS-02 | Shared `MockStateHandle` writes visible to reads; explicit `persist()`; new M3 constructors | `tests/mock_shared_state.rs` |
| CS-03 | 409 `ANCHOR_PERMANENT` / `ANCHOR_REVOKED`; structured codes; bounded body; fallback | `tests/centralized_error_mapping.rs` |
| CS-04 | Public `canonical_json`; sorting / arrays / floats / UTF-8 / empty containers | `src/canonical.rs` unit tests, `tests/centralized_signing.rs` |
| CS-05 | did-sdk 0.5 hashes reused; byte parity for payload / VC / VP / SD v2 disclosure | `tests/did_sdk_parity.rs` |
| CS-06 | Wire fixtures verify canonical bytes and signatures | `tests/centralized_wire_fixtures.rs` |
| CS-07 | Replay protection v2 — **deferred** (not required for v0.1.x) | — |
| CS-08 | Mock external event injection — **deferred** (host may add later) | — |

---

## 12. Implementation Status and Known Limits (R1 pre-release)

- Local: all chain-sdk tests pass; `cargo fmt --check` and `cargo clippy -D warnings` clean (R1 pre-release).
- CI: four workflows (ci, rust-musl, consistency, roles) run on every `main` push.
- v0.1.1 adds vault injection, `MockStateHandle`, structured Centralized errors, public
  `canonical_json`, and did-sdk 0.5 hash reuse (CS-01–CS-06).
- CS-07 (write-request nonce) and CS-08 (external Mock events) are intentionally deferred.
- `Chain` backend is not implemented in this pre-release (see §5.3).
- Centralized service contract is the one defined in §5.2; it must be confirmed with the
  centralized-chain implementation (open item).
- Canonical JSON is deterministic for this implementation; RFC 8785 (JCS) is not yet adopted.
- `selective-disclosure` Cargo feature is reserved; the implementation is always compiled.

---

## 13. Change Control

1. This document is the single normative source; code comments refer to it.
2. Breaking changes to `ChainSdk`, `ChainSdkError`, configuration fields or the centralized
   contract require a document update first, then code, then a release note.
3. Acceptance evidence lives in the test suite and CI; the tables in §11 must be kept in sync
   when tests move.
4. The document filename is intentionally unversioned; the package version in §12 identifies the
   release.

---

## 14. M3 Target (v0.2.0 — draft, not implemented in v0.1.1)

The following additions are required before the AIMail M3 implementation. They are normative
targets for the next `chain-sdk` release, not claims about v0.1.1.

| ID | Change | Reason / status |
|---|---|---|
| T1 | Re-export `did_sdk` and the `did_sdk::keyvault_core` surface used by public signatures; make `SdDisclosure`/`SdPresentation` and any did-sdk-typed APIs reachable through `chain_sdk` | Enforce the §1.4 nesting. Implemented: `chain-sdk` re-exports `did_sdk` and `did_sdk::keyvault_core`; `chain-owner-sdk` and the centralized service consume only `chain-sdk` re-exports and have no direct did-sdk/keyvault-core dependency. |
| T2 | `AnchorType::KeyEncryption` as a first-class variant | Implemented; M3 emits `KeyEncryption` and requires root registration. |
| T3 | Optional `AnchorRecord.public_payload` and create/read support | Implemented; KeyEncryption `enc_pub` is readable through chain-sdk/chain-owner and remains covered by payload_hash. |
| T4 | Define a verifiable anchor read for gateway-proxied reads (G8, owner decision = A) | **Implemented for anchors.** `AttestedAnchor { anchor_json, proof }` uses `AnchorAttestation-v1\n{nonce}\n{attested_at}\n{anchor_json}` with a fresh 32-byte base64url nonce; `get_anchor_attested` fails closed without `attestation_trust_root`. Centralized verification/status reads use `get_anchor_for_verification` (G8 attested). Participant/service-registry reads are not yet attested; they require a pinned/authenticated chain-owner transport (R2/R3). |
| T5 | Add an attestation/dependency version matrix | Pin one did-sdk base line; `keyvault-core` ships as an internal module, not a separate pin. Re-export `did_sdk` and `did_sdk::keyvault_core` for chain-owner consumers. |
| T6 | Gateway proxy semantics (no new chain-sdk method required) | `chain-sdk` remains the service-side access layer embedded by the gateway; user-side did-sdk reaches chain-derived data only via the gateway. Document that the gateway is not the anchor authority. |
| T7 | Domain-scoped anchor subject (G9, owner decision = A) | Add `AnchorSubject` JSON `{"kind":"Email","value":"..."}` or `{"kind":"Domain","value":"..."}` and optional `AnchorRecord.subject`; add scoped create path. For EmailBinding/KeyEncryption require email subject; DomainControl require domain subject; chain-owner checks the subject domain against the issuer's `authorized_domains` (empty = no scoped domain permission) and returns 403 `DOMAIN_NOT_AUTHORIZED`. Subject is issuer-declared; chain-owner does not parse the mail preimage (residual issuer trust is explicit). Scoped create API: `create_anchor_with_options(anchor_type, payload_hash, valid_until, AnchorCreateOptions { subject, public_payload })`; the legacy `create_anchor` delegates with defaults until callers move. |
| T8 | Freeze validation before implementation | Add compile/wire/integration conformance tests required by AIMail M3 spec validation gate: dependency line, API signatures, attested-anchor tamper/replay, domain negative cases, payload hash. Contract freezes only after these pass across the three repos. |
| T9 | Make chain-sdk the service-side **superset of did-sdk** | Include the unified did-sdk base; re-export its DID/VC/SD surface; supply the did:web resolver extension; retain participant/issuer signing, service VC issuance coordination and service verification. Remove the internal `did-sdk<Server>` use. |
| T10 | Service VC/VP verification and issuance coordination | Chain-sdk verifies for `did:web`/chain-resolved DIDs and adds chain/anchor/issuer-registration/credentialStatus checks; service VC issuance calls did-sdk's `issue_service_vc` with host signer/anchor/handler. did-sdk owns VC body/proof/SD v2 mechanics; no duplicated wallet/SD implementation. |

Acceptance for T1–T10 will be added to §11 when the target release is cut. This R1 build is a
pre-release; it does not change the released version.

## 15. M3 Self Identity supplement (normative, R1 pre-release)

This supplement is normative for the R1 pre-release. It implements the service-side extension
of did-sdk's `SelfIdentityManager`; governance-specific registration remains in
`chain-owner-sdk`.

### 15.1 Ownership and boundaries

- `chain-sdk` owns the service-side `ServiceIdentityManager`, service/anchor issuer runtime
  types, service binding verification, and leader/issuer-facing interfaces.
- `chain-owner-sdk` owns governance: platform-authority approval, service registry records and
  registration/revocation of ServiceID/ServiceDID/IssuerDID. Applications access service
  identity through chain-sdk/chain-owner-sdk, never through a private registry.
- Key/DID generation, loading, rotation, revocation, history and backup are performed by
  `did_sdk::SelfIdentityManager`; chain-sdk must not create or manage a second seed store.
- `ServiceDID` and `IssuerDID` use `service-did/` and `issuer-did/` KeyVault namespaces.
- The G8 attestation signer uses `attestation/` and is independent of `issuer-did/`.

### 15.2 Service identity types

```rust
pub enum ServiceKind { BaseGateway, AdvancedPlatform, ChainOwner }
pub enum ServiceDidRole { Service, Issuer }
pub enum ServiceDidState { Active, Revoked, Expired }

pub struct ServiceDidBinding {
    pub service_id: String,
    pub did: String,
    pub role: ServiceDidRole,
    pub state: ServiceDidState,
    pub authority: String,       // SS58 authority identifier
    pub epoch: u64,
    pub valid_from: u64,
    pub valid_until: Option<u64>,
}

pub struct ServiceIdentity {
    pub service_id: String,
    pub service_kind: ServiceKind,
    pub service_dids: Vec<ServiceDidBinding>,
    pub issuer_did: Option<ServiceDidBinding>,
    pub state: ServiceIdentityState,
}

pub enum ServiceIdentityState { Active, Suspended, Revoked }

pub struct ServiceBindingVerification {
    pub valid: bool,
    pub reason: Option<String>,
}
```

- `ServiceID` is the stable existing system_id/platform_id/service_id (D13).
- `ServiceDID` is a per-instance identity; multiple active ServiceDID entries are part of
  the frozen data model, but this M3 delivery does not implement HA execution (D8).
- `IssuerDID` is a per-ServiceID issuer identity; it is unique among active entries.
- `issuer_did` must never be filled with a ServiceDID.
- Bindings carry authority/epoch/validity; both chain-sdk and chain-owner-sdk validate the
  unified `SelfIdentityBinding-v1` credential (D15).

### 15.3 `ServiceIdentityManager`

```rust
pub struct ServiceIdentityManager { /* did-sdk self identities + registry */ }

impl ServiceIdentityManager {
    pub fn new(
        service_dids: Arc<did_sdk::SelfIdentityManager>,
        issuer_dids: Arc<did_sdk::SelfIdentityManager>,
        registry: Arc<dyn ServiceIdentityRegistry>,
    ) -> Result<Self, ChainSdkError>;

    pub async fn from_vault(
        vault: Arc<did_sdk::keyvault_core::KeyVault>,
        service_state: Arc<dyn did_sdk::SelfIdentityStateStore>,
        issuer_state: Arc<dyn did_sdk::SelfIdentityStateStore>,
        registry: Arc<dyn ServiceIdentityRegistry>,
    ) -> Result<Arc<Self>, ChainSdkError>;

    pub async fn service_identity(&self, service_id: &str)
        -> Result<ServiceIdentity, ChainSdkError>;
    pub async fn active_service_dids(&self, service_id: &str)
        -> Result<Vec<ServiceDidBinding>, ChainSdkError>;
    pub async fn issuer_did(&self, service_id: &str)
        -> Result<Option<ServiceDidBinding>, ChainSdkError>;
    pub async fn verify_service_binding(
        &self,
        service_id: &str,
        did: &str,
        credential: &[u8],
    ) -> Result<ServiceBindingVerification, ChainSdkError>;
    pub async fn generate_local_service_did(&self, label: Option<&str>)
        -> Result<did_sdk::SelfIdentity, ChainSdkError>;
    pub async fn generate_local_issuer_did(&self, label: Option<&str>)
        -> Result<did_sdk::SelfIdentity, ChainSdkError>;
    pub async fn local_bindings(&self, self_id: &str)
        -> Result<Vec<did_sdk::SelfIdentityBindingView>, ChainSdkError>;
}

#[async_trait]
pub trait ServiceIdentityRegistry: Send + Sync {
    async fn service_identity(&self, service_id: &str)
        -> Result<ServiceIdentity, ChainSdkError>;
    async fn verify_delegation(&self, credential: &[u8])
        -> Result<ServiceBindingVerification, ChainSdkError>;
}
```

- `generate_local_service_did`/`generate_local_issuer_did` call did-sdk's lifecycle; they do
  not write registry entries. Registration is chain-owner-sdk governance.
- `verify_service_binding`/`verify_delegation` verify the unified SS58-signed credential and
  check service/role/scope/epoch/validity/revocation.
- `ServiceIdentityRegistry` is implemented by the chain-owner-backed service registry/read
  path; applications do not implement their own registry. `CentralizedChainSdk` implements it
  by reading `/services/{service_id}` and matching the active binding; Mock callers may inject a
  registry for tests.
- The service identity manager must reject an `IssuerDID` used as a ServiceDID, and a ServiceDID
  used as issuer.

### 15.4 Unified credential and authority

`SelfIdentityBinding-v1` is the single service-binding credential (D15). It is defined here and
re-exported/used by chain-owner-sdk; did-sdk's `SelfIdentityBindingProvider` consumes it as an
opaque credential.

```rust
pub struct SelfIdentityBinding {
    pub version: u8,             // 1
    pub binding_id: String,
    pub service_id: String,
    pub subject_did: String,
    pub subject_kind: String,    // "service_did" | "issuer_did"
    pub roles: Vec<String>,      // sorted, may be empty
    pub scope_kind: String,      // "system" | "platform" | "chain_owner"
    pub scope_id: String,
    pub authority_kind: String,  // "chain_account"
    pub authority: String,       // SS58
    pub issued_at: u64,
    pub valid_from: u64,
    pub valid_until: Option<u64>,
    pub epoch: u64,
    pub signature: String,       // lowercase hex
}
```

Canonical signing preimage:

```text
SelfIdentityBinding-v1
{binding_id or nonce}
{service_id}
{subject_did}
{subject_kind}          -- service_did | issuer_did
{roles}                 -- sorted comma-separated, may be empty
{scope_kind}            -- system | platform | chain_owner
{scope_id}
{authority_kind}        -- chain_account (D3)
{authority}             -- SS58
{issued_at}
{valid_from}
{valid_until}           -- 0 = no expiry
{epoch}
```

- Signature: `Sr25519` over the canonical line preimage, lowercase hex; authority is the
  chain-owner root or a platform authority approved by root/governance.
- `did-sdk` does not parse the credential; chain-sdk/chain-owner-sdk verify it. There is no
  second did-sdk credential signature format.
- G8 `AnchorAttestation-v1` is a separate proof; it is not a service binding credential.

### 15.5 AnchorRecord service_id

- `AnchorRecord.service_id: Option<String>` is added now (D11).
- AIMail M3 anchor types (`EmailBinding`, `KeyEncryption`, `DomainControl`) require
  `service_id` at create; generic chain-owner anchors may omit it.
- `AnchorCreateOptions.service_id` is the create-side field.
- `service_id` is an authority-validated metadata field and is included in the G8
  `anchor_json`; it does not change existing payload preimages or `payload_hash` in this
  version. If a future protocol requires cryptographic binding of service_id, that requires a
  separate versioned preimage change.
- chain-owner must validate that the issuer/authority is allowed for the ServiceID; an
  unregistered or revoked service binding is rejected.

### 15.6 G8 signer

- G8 attestation signer is a dedicated did:key in the `attestation/` namespace.
- It is independent of the chain-owner IssuerDID, ServiceDID, and chain account; it must not be
  reused for anchor issuance or service authentication.
- `attestation_trust_root` pins the dedicated signer DID; rotation requires an explicit trust
  root update.

### 15.7 HA/client binding reserved interfaces (D8/D16)

The following types are frozen for future use and **must not be implemented in this M3
supplement**:

```rust
pub enum ServiceBindingState { Active, Draining, Migrating, Revoked }

pub struct ServiceInstanceBinding {
    pub service_id: String,
    pub service_did: String,
    pub state: ServiceBindingState,
    pub session_epoch: u64,
}

pub struct ClientServiceBinding {
    pub client_id: String,             // opaque; AIMail uses AimailClientId
    pub service_id: String,
    pub instance_service_did: String,
    pub state: ServiceBindingState,
    pub session_epoch: u64,
}
```

- No leader-election/HA/client binding implementation is delivered in this version.
- Same ServiceID instance changes do not migrate resources; cross-ServiceID migration is a
  business operation outside this contract.

### 15.8 Issuer role and forwarding (D4)

- Only the leader instance may load or use the IssuerDID private key; follower instances must
  not generate, load or sign with the IssuerDID key.
- Leader election and fencing are cluster/service-runtime responsibilities (Gateway/Advanced);
  `chain-sdk` exposes the role binding but does not elect a leader in this M3 supplement.
- The target runtime interface is:

```rust
pub enum IssuerInstanceRole { Leader, Follower }

pub struct IssuerInstance {
    pub service_id: String,
    pub issuer_did: String,
    pub role: IssuerInstanceRole,
    pub epoch: u64,
}

#[async_trait]
pub trait IssuerSigner: Send + Sync {
    async fn sign_issuer_payload(
        &self,
        service_id: &str,
        payload: &[u8],
    ) -> Result<Vec<u8>, ChainSdkError>;
}
```

- The leader implements `IssuerSigner` locally with the `issuer-did/` key; a follower uses a
  configured issuer-signing forwarder. The forwarding transport/authentication is a service
  runtime concern, but must carry service_id, issuer_did, epoch and replay protection and must
  never copy the issuer seed.
- IssuerDID rotation/new leader requires chain-owner authority update; multi-instance signing
  without fencing/epoch is rejected. No HA implementation is delivered in this M3 supplement.

### 15.9 Acceptance

- ServiceID/ServiceDID/IssuerDID binding and role separation tests;
- unified `SelfIdentityBinding-v1` SS58 signature, authority/scope/epoch/expiry/revocation
  negative tests;
- no duplicate key lifecycle; all local DID operations delegate to did-sdk;
- `AnchorRecord.service_id` create/read/G8 tests and rejection of unregistered/revoked service;
- independent G8 did:key/trust-root tests;
- reserved HA/client binding types compile and are not implemented;
- no application-private service registry path.
