# ChainSdk Interface Contract

**English** | [简体中文](ChainSdk-Interface-Contract.zh-CN.md)

| Item | Value |
|---|---|
| Package | `chain-sdk` `0.8.0` (single base: `did-sdk` `0.8.0`, re-exported with `did_sdk::keyvault_core`) |
| Document date | 2026-12-28 |
| Status | Normative |
| Backends | `Mock`, `Centralized`; the `Chain` backend is not implemented |

This is the normative contract for the chain-sdk public interface: roles and capability gates,
backend behavior, anchor and attested-evidence handling, ServiceID signing, selective disclosure
(SD), HostLicense v2 and configuration. did-sdk owns the types, hashes, proof formats, Host runtime,
key storage and verification mechanics this contract consumes.

## Related contracts

- [Trusted-Service-Environment (English)](https://github.com/metercai/chain-owner/blob/main/docs/guides/Trusted-Service-Environment.en.md) — the cross-contract trust model for Principal, Key, Role, Credential, Anchor, VC and Proof.
- [DidSdk Interface Contract](https://github.com/metercai/did-sdk/blob/main/docs/DidSdk-Interface-Contract.md) — DID/VC/SD primitives, the Host runtime and signed `host-trust-roots` document, AnchorProof and Host evidence types and their verification rules.
- [ChainOwnerSdk Interface Contract](https://github.com/metercai/chain-owner/blob/main/docs/ChainOwnerSdk-Interface-Contract.md) — governance and service-registry administration.
- [Centralized Chain Service Contract](https://github.com/metercai/chain-owner/blob/main/docs/CentralizedChain-Service-Contract.md) — the HTTP/WS service, wire protocol and error codes used by `Centralized`.
- [Identity Backup and Host Migration Contract](https://github.com/metercai/did-sdk/blob/main/docs/DidSdk-Identity-Backup-Host-Migration-Contract.md) — Person encrypted backup and new-Host migration (normative draft, not implemented).

## 1. Position and trust model

`chain-sdk` is a server-side Rust library on the single did-sdk base. It re-exports `did_sdk` and
`did_sdk::keyvault_core` and adds the `ChainSdk` trait, anchor/participant/DID access and writes,
assertion signing, events, `did:web` resolution, ServiceID checks and `ServiceSigner`, SD
issuance/verification with chain anchors, and HostLicense v2. v0.9 adds discovery and attested
evidence reads for chain-owner's Person Provider Registry (Provider metadata only, no Person
data). Service-registry administration and chain governance are outside this crate.

- **Host identity.** HostID = HostDID = the Host's Ed25519 `did:key`. A Host has one self-signed
  `HostKeyBinding` (`host.key-binding/v2`); there is no separate Host DID, generation or rotation
  chain. `HostRef { host_id, host_key_binding_hash }` identifies a Host and its current binding.
  `HostExecutionProof` is a Host-signed `host.execution-proof/v2` proof over a purpose and payload hash.
- **Service identity.** A ServiceID is a stable, canonical, bare `did:web` DID. Its DID document
  publishes verification methods and relationships; chain-owner records `ServiceRoleBinding`s
  (method, role, scope, state, authority, epoch, validity). A role binding carries no Host;
  execution requires a live Service HostBinding for the exact Host and HostKeyBinding.
- **Trust roots.** The only AnchorProof trust-root source is the Host-signed `host-trust-roots`
  document defined by did-sdk. Callers pass the resulting `AnchorProofRoots` to root-aware APIs.
  chain-sdk has no scalar trust-root configuration, no trust store and no fallback root; a signer
  is trusted only if it is in the supplied roots (any-of).
- **Proofs are not acceptance.** An `AnchorRecord` is an Anchor Credential and its `AnchorProof`
  proves the signed record. Proof, lifecycle and VC-binding verification is not by itself VC
  acceptance: issuer authority, service binding and credential-status/policy checks remain
  separate required steps.

## 2. Roles, backends and capabilities

`SdkRole` is a local runtime capability selection, not a Principal class. `Verifier` has all reads
(including root-aware SD verification) and no KeyVault. `Issuer` is its superset: anchor writes,
self-controller update, participant assertion signing and SD issuance; it loads
`chain-account/` (sr25519) plus `participant-did/` or `issuer-did/` (ed25519). `Verifier ⊂ Issuer`.

`ParticipantRecord.chain_role` is separate chain data (`Verifier`, `Issuer`, `ChainOwner`); SD
verification accepts an issuer participant whose chain role is `Issuer` or `ChainOwner`; Mock
revoke/renew accepts the anchor submitter or a `ChainOwner`. `business_types` is descriptive only
and never an authorization input.

`Capabilities` are available from `ChainSdk::capabilities()` after role convergence
(`issuer_signing` is forced to `false` for `Verifier`); all flags default to `true`.

| Flag | Effect when disabled |
|---|---|
| `did_resolution` | `resolve_did`, `resolve_did_key`, `resolve_did_web`, root-aware SD verification and Mock's no-roots SD verification return `Unsupported` |
| `vc_wallet` | `issue_sd_credential`, root-aware SD verification and Mock's no-roots SD verification return `Unsupported` |
| `issuer_signing` | `sign_participant_assertion` and `issue_sd_credential` return `SignerUnavailable`; reads and Issuer writes are unaffected |

Centralized's no-roots `verify_sd_presentation` always fails with `ConfigError` before a capability
check.

| Backend | Behavior |
|---|---|
| `Mock` | Fully in-process trusted test/diagnostic authority. Raw anchor/participant attestations, Host identity-status reads and all Person Provider Registry reads are `Unsupported`; HostBinding register/offer/issue and `ServiceIdentityRegistry` are unsupported. Mock SD verification uses trusted in-process state and `verify_sd_presentation_with_roots` ignores its roots and delegates to that path. |
| `Centralized` | Reads, writes and events over the configured HTTPS chain service and its WebSocket stream. Received anchor/participant/service/person-provider evidence is raw until verified against roots. |
| `Chain` | Not implemented; there is no chain-node/subxt dependency. |

Writes (`create_anchor`, `create_anchor_with_options`, `revoke_anchor`, `renew_anchor`,
`register_host_identity_anchor`, `offer_service_host_binding`, `issue_service_host_binding`) require
`Issuer`; `update_controller_did` is `Issuer` and self-only; `sign_participant_assertion` also
requires `issuer_signing`. Centralized verifies the new-controller governance proof envelope for
`update_controller_did`; Mock requires a non-empty value without implementing that verification.

## 3. Core ChainSdk surface

`ChainSdk` is `SelectiveDisclosure + Send + Sync` and object-safe.

- **Identity and lifecycle.** `participant_did()` is the local controller DID and the issuer DID for
  issued VCs; a local `update_controller_did` updates it for later operations. `preflight` loads
  both Issuer keys (no trust-root check); a Verifier preflight is a no-op. `set_request_handler`
  installs the did-sdk confirmation policy with a 30-second timeout; without a handler a
  confirmation-required operation fails `ConfirmationUnavailable`. `health_check` reports the
  backend; transport failures are returned as `HealthStatus { healthy: false, .. }`.
- **Discovery reads (never authorization inputs).** `get_participant`, `get_participant_by_did`,
  `list_participants`, `get_anchor`, `get_anchor_fresh`, `list_anchors`,
  `list_anchors_by_subject`, `resolve_did`, `ServiceIdentityRegistry::service_identity` and
  `person_providers`, `person_provider`, `default_person_provider`.
  `get_anchor` may be cached in Centralized (`cache_ttl_secs`); `get_anchor_fresh` bypasses that
  cache. `list_anchors_by_subject` requires a non-empty subject and returns the public,
  subject-scoped `AnchorSummary`; unscoped `list_anchors` is deprecated because chain-owner rejects
  it. `get_participant_by_did` returns `Ok(None)` for an unknown DID; `resolve_did_key` is an
  offline decode; `resolve_did_web` uses `ChainDidWebResolver`.
- **Root-aware and raw evidence reads** are specified in §4.
- **Writes.** `AnchorCreateOptions` carries `subject`, `public_payload`, `service_id`,
  `idempotency_key`, `profile`, `issuer_host`, `issuer_host_proof` and `subject_host`.
  `AnchorRecord` carries anchor id/type, issuer, payload hash, lifecycle, subject and public
  payload, service id and optional host-grounded profile evidence. `valid_until == 0` is permanent;
  revoking a revoked anchor and renewing a permanent anchor return `AnchorRevoked` /
  `AnchorPermanent`. `AnchorType` is exactly `EmailBinding`, `DomainControl`, `HostIdentityAnchor`
  (core) and `IssuedVc` (extension; accepted only after explicit claim-verifier registration);
  unknown kinds fail to decode. Host-grounded core profiles `anchor.email-binding/v2` and
  `anchor.domain-control/v1` carry `profile`, `issuer_host`, `issuer_host_proof` and, for
  EmailBinding, `subject_host`; chain-sdk only forwards them. Clients verify them with did-sdk
  `AnchorVerifier` and its registered claim verifier.
- **Idempotency and retry.** Only `create_anchor_with_options` (and `create_anchor`) retries: at
  most 3 total attempts on `NetworkError`/`ChainUnavailable`, only with an anchor idempotency key.
  No other write is retried. Safe retry requires the chain service to implement idempotent create
  for the key; Mock ignores the key and never retries.
- **Events and assertion.** `subscribe_event` is synchronous, `"*"` subscribes to all events, and
  `Unsubscribe` is `FnOnce`; panicking callbacks are caught. `AssertionPurpose` is advisory and not
  part of the signed bytes; callers add their own payload domain separation.
  `sign_participant_assertion` uses the configured participant key.
- **Person control transport.** `person_control::PersonControlClient` with pinned chain-owner
  trust roots submits already-signed Person objects: initial registration, recovery transitions,
  backup-head anchors, current-Host credential and host-operation requests, and
  `delete_person(&PersonDeletion)`. Each response is verified against the pinned roots before it
  is returned; the client never signs, derives keys, redirects or falls back to another URL.

All records serialize with snake_case names; enum wire literals are the Rust variant names, except
standard JSON names such as `assertionMethod`. The exact public fields are the Rust API; the fields
named in this contract carry the normative meaning.

## 4. Trust roots, AnchorProof and attested evidence

### 4.1 AnchorProof verification

Root-aware anchor verification is did-sdk `AnchorVerifier` / `AnchorProofV1Verifier` against a
supplied `AnchorProofRoots` and an explicit `Expectation` built from the requested anchor id and
nonce. It verifies `proof.version == 1`, the expected nonce, membership of `proof.signer` in the
roots, that `anchor_json` parses as `AnchorRecord` with the requested id, and the Ed25519 signature
over the domain-separated `AnchorProof-v1\n{nonce}\n{attested_at}\n{anchor_json}` with the root
`did:key`. The did-sdk path also performs the relevant claim, lifecycle and VC-binding checks
(`IssuedVcClaimVerifier`, `verify_anchor_active`, `verify_vc_anchor_binding`). chain-sdk adds
issuer-participant, service-binding and credential-status policy checks. A raw response is
untrusted until these checks pass; no code path may fall back to a configured or compile-time scalar root.

### 4.2 Anchor and Host identity reads

| Method | Contract |
|---|---|
| `get_anchor_attested_evidence(anchor_id, nonce)` | Centralized nonce-bound raw read (`GET /anchors/{anchor_id}/attested?nonce=...`); nonce 1–256 characters; 404 is `AnchorNotFound`. Verifies nothing. Trait default and Mock return `Unsupported`. |
| `get_anchor_attested(anchor_id, nonce)` | The same raw evidence (Centralized delegates to the evidence method); not a verified read. Mock returns `Unsupported`. |
| `get_anchor_for_verification(anchor_id)` | Raw legacy only. Centralized reads fresh-nonce evidence and parses `anchor_json` without proof verification; Mock returns its trusted in-process record. Never an authorization input. |
| `get_anchor`, `get_anchor_fresh`, list and discovery reads | Carry no proof; use root-aware verification for any security decision. |
| `get_host_identity_status(host_id, nonce)` | Centralized raw `AttestedHostIdentityStatus` (`GET /hosts/{host_id}/identity-status?nonce=...`); nonce 1–256 characters. Clients verify with did-sdk `verify_host_identity_status_proof` (and its active/currentness checks) against Host trust roots. Mock returns `Unsupported`. |

### 4.3 Attested participant, service and Service HostBinding evidence

Chain-owner signs exact JSON in distinct domains: `ParticipantAttestation-v1`, `ServiceAttestation-v1`,
`ServiceHostBindingAttestation-v1`, `PersonProviderAttestation-v1` and
`PersonProviderListAttestation-v1`, each as `{domain}\n{nonce}\n{attested_at}\n{record_json}`.
Centralized raw reads are `get_participant_attested(participant_id, nonce)`,
`get_participant_by_did_attested(did, nonce)`, and through `ServiceIdentityRegistry`
`service_identity_attested(service_id, nonce)` and
`service_host_binding_attested(service_id, host_id, nonce)`. They return
`AttestedParticipant`, `AttestedService` or `AttestedServiceHostBinding` (exact JSON plus
`AnchorProof`); they verify nothing and require no configured root. Mock returns `Unsupported` for
raw participant attestations. A missing Service HostBinding is `Ok(None)`; transport failures
propagate.

The public verification helpers take the selected signer `did:key` explicitly:

```rust
verify_attested_participant(attested: &AttestedParticipant, expected_participant_id: Option<u32>, expected_controller_did: Option<&str>, expected_nonce: &str, trust_root: &str) -> Result<ParticipantRecord, ChainSdkError>;
verify_attested_service(attested: &AttestedService, expected_service_id: &str, expected_nonce: &str, trust_root: &str) -> Result<ServiceIdentity, ChainSdkError>;
verify_attested_service_host_binding(attested: &AttestedServiceHostBinding, expected_service_id: &str, expected_host: &HostRef, expected_nonce: &str, trust_root: &str) -> Result<ServiceHostBindingEvidence, ChainSdkError>;
```

They check proof version 1, the nonce, `proof.signer == trust_root`, `attested_at` within ±300
seconds, the Ed25519 signature over the exact returned JSON, and the requested record identifiers.
`verify_attested_participant` needs at least one expected id/controller DID.
`verify_attested_service_host_binding` also requires the evidence's `service_id`, `host_id` and
`host_key_binding_hash` to match the requested service and `HostRef`, with a non-empty
`binding_hash`. These helpers do not inspect an `AnchorProofRoots` set: the caller selects a signer
from trusted roots and passes it as `trust_root`; the root-aware convenience APIs perform that
membership check before calling a helper.

### 4.4 Legacy raw helpers and their replacements

Legacy helpers are trusted-in-process compatibility only: `get_anchor_for_verification` (replace
with `get_anchor_attested_evidence` + did-sdk `AnchorVerifier`, or
`verify_sd_presentation_with_roots`), `get_participant_for_verification` /
`get_participant_by_did_for_verification` (use the attested participant read, roots membership and
`verify_attested_participant`), `service_identity_for_verification` (use attested reads + roots, or
`ServiceSigner::sign` / `verify_delegation`), and the no-roots `verify_sd_presentation` /
`check_credential_status` (use the `_with_roots` methods; Centralized rejects no-roots SD with
`ConfigError`). The participant/anchor helpers generate a fresh nonce on Centralized but only
parse the returned record. No-roots `verify_sd_presentation` is Mock-only or rejected by
Centralized; no-roots `check_credential_status` is raw legacy (§7.3). Root-aware SD verification
never calls these helpers. Unsigned discovery reads likewise must not be used for issuer, service, VC-acceptance or any other authorization decision.

### 4.5 Person Provider Registry evidence

`PersonProviderRecord` is chain-owner's Provider discovery record with `provider_id`,
`display_name`, `service_id`, `verification_method`, `assurance` (list), `auth_endpoint`,
optional `auth_metadata`, `state` (`active`, `suspended`, `revoked`), `is_default` (wire field
`default`), `revision`, `valid_from`, `valid_until` (null = no expiry), `created_at` and
`updated_at`. It carries Provider metadata only: no PersonID, address, PersonIdentityCredential
or Person profile data. `is_active_at(now)` is true only for `state == Active` and a validity
window containing `now` (inclusive; no expiry when `None`).

The `ChainSdk` discovery reads are `person_providers()` (`GET /person-providers`, active records
locally re-filtered by `is_active_at`), `person_provider(provider_id)` (any state; missing →
`PersonProviderNotFound`) and `default_person_provider()` (`Ok(None)` when there is no active
default). They are unsigned discovery reads and never authorization inputs. `provider_id` shape
validation is `validate_person_provider_id`: a canonical bare did:web ServiceID or 1–128 ASCII
letters/digits with internal `.`, `_`, `-`; `default` and `attested` are reserved.

Raw attested reads return unverified evidence: `person_providers_attested(nonce)` →
`AttestedPersonProviderList { providers_json, proof }`, `person_provider_attested(provider_id,
nonce)` → `AttestedPersonProvider { provider_json, proof }`, and
`default_person_provider_attested(nonce)` → `Option<AttestedPersonProvider>` (no active default
is `Ok(None)`). Domains are `PersonProviderListAttestation-v1` and
`PersonProviderAttestation-v1` over `{domain}\n{nonce}\n{attested_at}\n{json}`.

`verify_attested_person_provider(attested, expected_provider_id: Option<&str>, expected_nonce,
trust_root)` and `verify_attested_person_provider_list(attested, expected_nonce, trust_root)`
apply the same proof checks as §4.3 (version 1, nonce, signer, ±300 s freshness, Ed25519 over
the exact JSON) and parse the record/list; the record helper also checks the expected
`provider_id` when supplied. `person_providers_with_roots(anchor_proof_roots)`,
`person_provider_with_roots(provider_id, anchor_proof_roots)` and
`default_person_provider_with_roots(anchor_proof_roots)` generate a fresh nonce, require
`proof.signer` in the roots supplied by the caller, and verify through these helpers. The list
variants return only records active at local verification time. `person_provider_with_roots`
returns any lifecycle state.

The registry is discovery/verification only. It never supplies or implies Service trust:
`accepted_provider_ids` and `minimum_assurance` remain the Service's own policy (for example
did-sdk `PersonProviderPolicy`), and the default flag is only an App initial suggestion.
PersonServiceRelationshipVC and Person credentials use the existing `IssuedVc` anchor and VC
verification paths; no relationship anchor type is added.

### 4.6 Person control transport evidence

`PersonControlClient::new(endpoint, trust_root)` and `with_trust_roots` pin Ed25519 chain-owner
roots at construction. The HTTP client disables redirects and accepts only http(s) endpoints
without credentials, query or fragment. Every method verifies the attested proof signer is one of
those roots and delegates to the matching did-sdk verifier:

- `get_person_control_state`, `register_person_control_state` and `anchor_backup_head` return a
  verified `PersonControlState` with proof nonce, Person/registration binding and freshness.
  Registration replay for an existing Person succeeds; a Host occupied by another Person is the
  chain-owner's 409 `PERSON_CONTROL_HOST_OCCUPIED` and maps to `InvalidArgument`.
- `submit_recovery_transition` returns a verified `RecoveryTransitionReceipt` bound to the
  transition digest and previous state. Exact replay of the last accepted transition is
  idempotent even when its old Host has been reused.
- `delete_person(&PersonDeletion)` posts to
  `POST /person-control-states/{person_id}/deletions?nonce={body.nonce}` and returns a verified
  `PersonDeletionReceipt`. It requires the attested proof signer in the pinned roots, proof
  nonce == the signed deletion nonce, and exact receipt `person_id`, `previous_epoch`,
  `previous_state_digest` and `deletion_digest`. The receipt is durable; verification does not
  apply a read freshness window. The receipt's `host_id` is not inside the signed deletion body,
  so a caller that pins the freed Host must compare it with its last verified state.
- Exact deletion replay is idempotent and returns the stored receipt; a different deletion for
  that Person conflicts (409, mapped to `InvalidArgument`). A tombstoned Person read, recovery,
  credential, operation or head response is 410 Gone (mapped to `InvalidArgument` by the HTTP
  client's generic client-error mapping).

## 5. Service identity, role bindings and ServiceSigner

`ServiceKind` is `BaseGateway`, `AdvancedPlatform` or `ChainOwner` (snake_case; `scope_kind()` is
`system`, `platform`, `chain_owner`). `ServiceRole` is `Service` or `Issuer`, mapping to the
DID-document relationships `authentication` or `assertionMethod`. `scope` is `None` for `service`
and a non-empty business scope for `issuer`. Several active `ServiceRoleBinding`s may share one
role/scope during key rotation; they differ by full `verification_method` DID URL. A method id is
never reused for a new key.

`ServiceIdentity` contains `service_id`, optional `service_name`, `service_kind`, `role_bindings`
and `state` (`Active`, `Suspended`, `Revoked`). `ServiceRoleBinding` contains
`verification_method`, `role`, `scope`, `state` (`Active`, `Revoked`, `Expired`), `authority`
(SS58), `epoch`, `valid_from` and `valid_until: Option<u64>`. `active_role_bindings(now)` returns
no bindings unless the identity is active and each binding is active in its validity window.

`service_name` is optional display metadata only. `validate_service_name` requires 1–128 trimmed
characters without control characters; the name is never an identity, signing or authorization
input. `validate_service_id` requires a canonical bare `did:web` DID (no fragment or query);
`validate_verification_method` requires a fragment method under that service;
`validate_service_role_scope` enforces the scope rule.

`ServiceIdentityRegistry` provides `service_identity` (discovery), `service_identity_attested`
(raw evidence), `service_host_binding_attested(service_id, host_id, nonce)` (raw evidence for the
exact Host; missing/inactive → `Ok(None)`), `verify_delegation(credential, anchor_proof_roots)`
(root-aware), and the raw legacy `service_identity_for_verification` (never authorization).

`ServiceSigner` is stateless. `new(service_id, key_id, verification_method, role, scope)` validates
the ServiceID/method/role/scope shape and leaves optional context unset. The caller must set
`trust_roots`, `expected_authority`, a positive `min_epoch` and `host_ref` via `with_trust_roots`,
`with_expected_authority`, `with_min_epoch` and `with_host_ref`. Every
`sign(vault, registry, resolver, payload)`:

1. reads `service_identity_attested` with a fresh nonce, requires its proof signer in
   `trust_roots`, and verifies it with `verify_attested_service`;
2. reads `service_host_binding_attested(service_id, host_ref.host_id, fresh_nonce)`; `Ok(None)`
   fails. It requires the proof signer in `trust_roots` and verifies the
   `ServiceHostBindingAttestation-v1` proof with `verify_attested_service_host_binding`, matching
   the exact `service_id`, `host_id` and `host_key_binding_hash`;
3. resolves the live DID document and requires an active ServiceIdentity binding and document
   relationship for `(verification_method, role, scope)` at the current time;
4. requires the binding's `authority` to equal `expected_authority` and its `epoch` to be at least
   `min_epoch`, then signs with `key_id` and verifies against the published method.

Missing `trust_roots`, `expected_authority`, a positive `min_epoch` or `host_ref` is a
`ConfigError`; mismatches fail closed. The checks run on every sign; no local active/inactive
ServiceID state is kept. A role binding has no Host field and never authorizes a Host by itself:
the attested Service HostBinding is the live authorization, served by chain-owner at
`GET /services/{service_id}/host-bindings/{host_id}/attested?nonce=...`. Revoking or replacing it
stops subsequent signatures.

`CentralizedChainSdk::verify_delegation(credential, anchor_proof_roots)` parses a did-sdk
`ServiceIdentityBinding` (`credential.service-identity-binding/v2`), verifies its proofs, reads
`service_identity_attested` with a fresh nonce, requires that proof signer in the supplied roots,
verifies with `verify_attested_service`, and matches an active role binding on method/role/scope
plus authority, epoch and validity. Mismatches return `valid = false` with a reason; malformed
credentials and signer/root failures fail closed.

## 6. HostLicense v2

`chain_sdk::host_license` defines a ServiceID-issued `ProviderVc` (non-W3C/native Provider VC): profile
`credential.host-license/v2` (`HOST_LICENSE_V2_PROFILE`), grant profile
`credential.host-license-grant/v2` (`HOST_LICENSE_V2_GRANT_PROFILE`), issuer scope
`HOST_LICENSE_V2_SCOPE = "mail"`, and Host execution-proof purpose
`HOST_LICENSE_V2_ISSUE_PURPOSE = "credential.host-license.issue"`.

`HostLicenseV2Claims` contains `issuer_service_id`, `issuer_verification_method`, the licensed Host
fields (`host_id`, `subject_host`, `machine_pubkey`, `hostname`, `admin_email`, `product_id`),
quotas (`max_domains`, `max_addresses`, `max_daily_emails`, `max_attachments`, `max_attachment_size`,
`max_whitelist_entries`, `max_active_boards`), optional `archive_retention_days`, `expires_at`,
optional `hmac_db_context` / `hmac_code_context`, and `issuer_host: HostRef`. `validate` requires
`host_id == subject_host`, `issuer_host.host_id == host_id`, a non-empty HostKeyBinding hash and
non-zero `expires_at`. `signing_input` is did-sdk's canonical provider-claims signing input for the
v2 profile; `is_active_at(now)` is inclusive of `expires_at`.

`HostLicenseV2Grant::verify_issuer_signature(identity, document, now)` validates the envelope and
`identity.service_id == claims.issuer_service_id`, then calls `verify_service_role_signature` with
`ServiceRole::Issuer`, scope `mail` and the claim's `issuer_verification_method`. The ServiceIdentity
must be active, the exact role binding active at `now`, and the live DID document must publish the
method in `assertionMethod` with controller equal to the ServiceID. The issuer signature must verify
over the canonical claims input.

`complete_host_license_v2_grant(licensed_host, grant, identity, document, now)` verifies the grant,
requires `issuer_host` and `host_id` to match the supplied `HostContext`, and adds the licensed
Host's `HostExecutionProof` over the same claims input. `HostLicenseV2` contains `profile`, `claims`,
`issuer_signature` and `subject_host_proof`.

`HostLicenseV2::verify_with_context(identity, document, expected_host, now)` checks the profile and
claims, repeats the grant issuer-signature check, requires the license active at `now`, checks
`expected_host` when supplied, and verifies the Host proof with did-sdk `verify_issuer_host_proof`
and purpose `HOST_LICENSE_V2_ISSUE_PURPOSE`. It does not fetch or verify the chain-owner
attestation, roots or Host currentness: the caller must supply a chain-owner-attested
`ServiceIdentity` verified against Host trust roots plus the live DID document, under its own
currentness policy. Only v2 profiles are accepted.

HostKeyAgreement binding and the encrypted delivery envelope (`host.license-delivery/v1`) live in
the did-sdk host module: `HostKeyAgreementBinding`, `HostContext::host_key_agreement_binding`,
`HostContext::open_host_license_delivery` and `seal_host_license_delivery`. See the did-sdk contract
for their formats and verification. They bind delivery to the licensed HostID and HostKeyBinding and
do not change the license type.

## 7. Selective disclosure and credential status

SD is the `SelectiveDisclosure` supertrait: `issue_sd_credential`, `verify_sd_presentation` and
`verify_sd_presentation_with_roots(presentation, expected, anchor_proof_roots)`. did-sdk owns
VC/VP structure, salts, disclosure hashes, signing inputs (`IssuedVc-v1`, `VP-SD-v1`) and proof
verification rules; chain-sdk supplies the issuer signer, anchor provider, confirmation policy and
chain checks.

### 7.1 Issuance

`issue_sd_credential` requires `Issuer`, `vc_wallet` and `issuer_signing`. The issuer is
`participant_did()`. `anchor_type` must be `IssuedVc`; at least one disclosable claim is required;
`id`, `_sd` and `_sd_alg` cannot be claimed; a claim cannot be both mandatory and disclosable. The
effective idempotency key comes from `SdIssueRequest.idempotency_key` or
`anchor_options.idempotency_key` (if both, they must equal); otherwise chain-sdk generates one and
always places it in the `AnchorIntent`. did-sdk builds the VC body and anchor payload hash, asks the
host confirmation handler **before** any anchor write, then creates the anchor and signs. A missing
handler fails `ConfirmationUnavailable`. If issuance fails after anchor creation, chain-sdk revokes
the known anchor; a cancellation/panic is handled by a revocation guard.

### 7.2 Root-aware verification

`verify_sd_presentation_with_roots` is the only SD verification entrypoint safe for authorization
on Centralized. It requires `vc_wallet` and `did_resolution`. The no-roots `verify_sd_presentation`
is the trusted Mock path only; Centralized returns `ConfigError`.

1. Challenge and domain must equal `SdExpected` (else `Unauthorized`). The presentation needs
   disclosures (`DisclosureMissing`), a holder proof, at least one credential and at most 8
   credentials (`InvalidArgument`).
2. did-sdk verifies the holder proof, challenge, VC proofs, disclosure digests and `_sd_alg`; a
   negative verification becomes `VerificationFailed(reason)`. Each `credentialSubject.id` must
   equal the presentation holder.
3. For each credential, top-level `anchor_id` is required (`DisclosureMissing`). The root-aware path
   reads `get_anchor_attested_evidence` with a fresh nonce and verifies the AnchorProof with did-sdk
   `AnchorVerifier` (`IssuedVcClaimVerifier`) against the roots. Shared lifecycle/binding checks then
   reject revoked/expired anchors and require `IssuedVc`, matching issuer and payload hash.
4. The issuer participant is read by `get_participant_by_did_attested` with a fresh nonce; its proof
   signer must be in the roots and it is verified with `verify_attested_participant`. It must exist,
   be active, have `controller_did == credential.issuer`, and chain role `Issuer` or `ChainOwner`.
5. If `credentialStatus` is present, the roots path calls `check_credential_status_with_roots`. The
   limits are 8 status entries per credential and 32 status anchors per presentation. `Revoked` or
   `Unknown` makes verification fail `InvalidArgument`; proof failures are `AttestationInvalid` and
   a missing status anchor propagates `AnchorNotFound`. The fact anchor's payload hash is never
   compared with the VC hash.
6. Success returns `SdVerificationReport` (`verified = true`, first `anchor_id`, aggregate
   `disclosed`, `undisclosed_count`, per-credential anchor ids and disclosures). Failures are
   errors, not a report with `verified = false`.

A credential without a top-level `anchor_id` is outside this SD profile. The Mock path reads trusted
in-process records via the raw legacy helpers and uses the no-roots status method; it is an explicit
trusted test exception, not production verification.

### 7.3 Credential status

`check_credential_status_with_roots(vc, anchor_proof_roots)` is the root-aware default method. For
each `credentialStatus.anchorId` it reads fresh `get_anchor_attested_evidence`, verifies the
AnchorProof with did-sdk `AnchorProofV1Verifier` against the roots, and applies: no
`credentialStatus` → `Ok(None)`; no resolvable `anchorId` or more than 8 entries → `Some(Unknown)`;
revoked anchor → `Some(Revoked)`; expired anchor or issuer differing from the VC issuer → `Unknown`;
proof/parse failures are `AttestationInvalid`; transport errors propagate; a missing anchor is
`AnchorNotFound` in the roots path.

`check_credential_status(vc)` is no-roots legacy: Centralized reads `get_anchor_for_verification`
without proof verification (not authorization); Mock uses trusted state. Mock has no
attested-evidence path behind the roots status method, so a resolvable status anchor returns
`Unsupported` there (no status still `None`; an unresolvable status is `Unknown`). Both methods
resolve fact anchors only and never perform the top-level `IssuedVc` anchor check.

## 8. Configuration, errors and conformance

### 8.1 Configuration

Configuration is grouped under `[chain_sdk]`: `mode` (`mock` | `centralized`), `role`
(`verifier` | `issuer`), `participant_id`, `cache_ttl_secs`, and the reserved no-effect
`chain_endpoint`, `require_finalized_node` and `valid_until_refresh_window_secs`.
`[chain_sdk.key_vault]` holds `scheme` (`file-keystore` | `memory-keystore`), `path`,
`password_env`, `password_file`, `allow_auto_generate_password`, and `keys.operator`
(`chain-account/<SS58>`, sr25519) / `keys.participant_did` (`participant-did/...` or
`issuer-did/...`, ed25519). Other sections are `[chain_sdk.participant]` `controller_did`,
`[chain_sdk.did]` `vc_storage_path`, `[chain_sdk.mock]` `state_path`, `[chain_sdk.capabilities]`
`did_resolution`/`vc_wallet`/`issuer_signing`, and `[chain_sdk.centralized]` `endpoint`.

Defaults are `mode = "mock"`, `role = "verifier"`, `participant_id = 0`, `cache_ttl_secs = 300` and
all capability flags `true`; precedence is explicit `ConfigOverrides` > environment > TOML >
defaults. `participant.controller_did` must be non-empty to build an SDK. There is no trust-root
configuration: roots are always caller-supplied `AnchorProofRoots` from the Host-signed document.

`CHAIN_SDK_HOME`, `CHAIN_SDK_CONFIG_FILE`, `CHAIN_SDK_MODE`, `CHAIN_SDK_ROLE`,
`CHAIN_SDK_PARTICIPANT_ID`, `CHAIN_SDK_CONTROLLER_DID`, `CHAIN_SDK_KEYVAULT_SCHEME`,
`CHAIN_SDK_KEYVAULT_PATH`, `CHAIN_SDK_KEYVAULT_PASSWORD_FILE`, `CHAIN_SDK_OPERATOR_KEY_ID`,
`CHAIN_SDK_PARTICIPANT_DID_KEY_ID`, `CHAIN_SDK_VC_WALLET`, `CHAIN_SDK_DID_RESOLUTION`,
`CHAIN_SDK_ISSUER_SIGNING`, `CHAIN_SDK_CENTRALIZED_ENDPOINT`, `CHAIN_SDK_CHAIN_ENDPOINT`,
`CHAIN_SDK_REQUIRE_FINALIZED`, `CHAIN_SDK_CACHE_TTL_SECS`, `CHAIN_SDK_DID_VC_STORAGE_PATH` and
`CHAIN_SDK_MOCK_STATE_PATH` mirror configuration; `key_vault.password_env` names the password
variable (default `CHAIN_KEYSTORE_PASSWORD`). Centralized requires `https`, except loopback `http`;
Issuer configuration prefix-validates both key ids. File-keystore secrets resolve from explicit
password, the named environment variable, password file, or auto-generation in that order; schemes
are `file-keystore` / `memory-keystore`.

`ChainDidWebResolver` has a 10-second timeout, disables redirects and environment proxies, rejects
localhost/private/non-global hosts, limits bodies to 1 MiB, checks the document id, retries a
transport fetch failure up to 3 attempts, and caches for 60 seconds (at most 256 entries;
`with_cache_ttl(Duration::ZERO)` disables). Centralized write authentication, error body and wire
semantics are defined by the Centralized Chain Service Contract; chain-sdk signs the
`ChainOwnerRequest-v2` canonical envelope with the `chain-account/` key. Build is Rust 1.88, edition
2024; did-sdk 0.8.0 is Cargo.lock-pinned. The opt-in `development-chain-owner-roots` and
`test-host-provider` features forward did-sdk fixtures/injected Host providers and are test-only.

### 8.2 Errors

`ChainSdkError` groups: anchor (`AnchorNotFound`, `AnchorTypeNotRegistered`, `AnchorPermanent`,
`AnchorRevoked`, `AnchorExpired`, `AnchorPayloadMismatch`); participant (`ParticipantNotFound`,
`ParticipantDidNotFound`, `ParticipantInactive`); access (`Unauthorized`, `KeyNamespaceViolation`,
`SignerUnavailable`); transport/configuration (`ChainUnavailable`, `NetworkError`, `ConfigError`,
`Unsupported`); input/signing (`InvalidArgument`, `SigningFailed`, `UserRejected`,
`ConfirmationUnavailable`, `Timeout`); SD (`DisclosureHashMismatch`, `DisclosureDuplicate`,
`DisclosureAmbiguous`, `DisclosureMissing`, `SdAlgUnsupported`); verification
(`VerificationFailed(VerificationReason)`); attestation (`AttestationInvalid`); service identity
(`ServiceIdentityNotFound`, `ServiceIdentityBindingInvalid`); Person Provider Registry
(`PersonProviderNotFound`); Host identity (`HostIdentityNotFound`, `HostIdentityInvalid`,
`HostIdentityConflict`, `HostIdentityAuthorityRejected`).

Shared anchor verification errors map to `AttestationInvalid` for proof failures,
`AnchorRevoked`/`AnchorExpired` for lifecycle, `AnchorPayloadMismatch` for hash mismatch,
`InvalidArgument` for type/issuer/anchor-id/credential failures and `DisclosureMissing` for a
missing top-level anchor id. A did-sdk `verified = false` result is exposed as
`VerificationFailed(reason)` (default `CredentialInvalid` if absent).

`KeyVaultError` mapping: `UserRejected` 1:1; `NamespaceViolation` → `KeyNamespaceViolation`;
`KeyNotFound`, `InvalidPassword` and `Locked` → `SignerUnavailable`; `SigningFailed`,
`AgreementFailed`, `DecryptionFailed` and `DerivationFailed` → `SigningFailed`; `IoError` →
`ChainUnavailable`; `KeyAlreadyExists`, `InvalidKeyFormat`, `SerializationError`, `Unsupported` and
`AlgorithmMismatch` → `InvalidArgument`.

### 8.3 Security and conformance

- Keys stay in `keyvault-core`; namespace checks precede vault calls and role gates precede backend
  work. Centralized writes bind operation, path, timestamp, nonce and canonical body;
  `canonical_json` is public and rejects floats.
- Verification requires caller-supplied roots and a signer in those roots. Missing roots, a signer
  outside roots, nonce/claim mismatch, stale/forged/malformed evidence and missing records fail
  closed. Raw attested reads and discovery reads are never authorization inputs. A role binding
  alone never authorizes a Host; `ServiceSigner` checks the live attested Service HostBinding for
  its exact HostRef on every sign.
- Mock is a trusted test/diagnostic backend only: it has raw-attestation gaps, ignores anchor
  idempotency keys and exposes state/fault injection. It is not a production verification
  authority. SD/VC proof rules are did-sdk's; chain-sdk never weakens them and adds
  issuer-participant, service and credential-status policy. Privacy remains bounded by the did-sdk
  disclosure design (fixed `_sd` hashes, non-revocable disclosure, no BBS+).
- Conformance is covered by repository tests: Mock/Centralized consistency, role and capability
  gates, key namespaces and vault injection, Mock shared state, SD issuance/root-aware
  verification, credential-status verification, attested-evidence verification, service identity
  and HostBinding, Person Provider Registry discovery/attestation, HostLicense v2, and did-sdk
  hash parity. Changes to public traits, data types, errors, configuration keys/environment
  variables, canonical JSON, attested-evidence formats, role/capability gates, HostLicense v2
  profiles or trust-root policy must update this contract, implementation and tests together.
