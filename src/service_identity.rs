//! Service identity (`did:web` ServiceID) model and verification.
//!
//! A ServiceID is a stable, canonical, bare `did:web` DID (no fragment). Role and
//! business-scope authorization is recorded by chain-owner as [`ServiceRoleBinding`]s
//! keyed by the full `verification_method` DID URL. The DID document publishes keys and
//! verification relationships only; it never records a Host or a business scope.
//!
//! Signing is stateless: [`ServiceSigner`] carries no local active/inactive history. Before
//! signing it resolves the ServiceID document, reads the attested registry identity, validates
//! the role binding against the document relationship, and only then asks the KeyVault to sign.

use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use did_sdk::keyvault_core::{KeyId, KeyVault};
use serde::{Deserialize, Serialize};

use crate::error::ChainSdkError;
use crate::{DidDocument, Ed25519Signature, HostRef};

/// Service category; ServiceID semantics follow D13.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceKind {
    /// Base gateway (`system_id = platform_id = ServiceID`).
    BaseGateway,
    /// Advanced platform (`platform_id = ServiceID`; system_id is a resource).
    AdvancedPlatform,
    /// chain-owner service.
    ChainOwner,
}

impl ServiceKind {
    /// Registry scope kind required for this service category.
    pub fn scope_kind(self) -> &'static str {
        match self {
            Self::BaseGateway => "system",
            Self::AdvancedPlatform => "platform",
            Self::ChainOwner => "chain_owner",
        }
    }
}

/// Verification role of a ServiceID verification method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceRole {
    /// Service instance authentication (`authentication` relationship).
    Service,
    /// Anchor issuer (`assertionMethod` relationship).
    Issuer,
}

impl ServiceRole {
    /// Stable string form (`service` / `issuer`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Service => "service",
            Self::Issuer => "issuer",
        }
    }

    /// Parse the stable string form.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "service" => Some(Self::Service),
            "issuer" => Some(Self::Issuer),
            _ => None,
        }
    }

    /// DID document verification relationship required for this role.
    pub fn relationship(self) -> &'static str {
        match self {
            Self::Service => "authentication",
            Self::Issuer => "assertionMethod",
        }
    }
}

/// Role binding state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceRoleBindingState {
    /// Active binding.
    Active,
    /// Revoked binding.
    Revoked,
    /// Expired binding.
    Expired,
}

/// Service identity state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceIdentityState {
    /// Active service.
    Active,
    /// Suspended service.
    Suspended,
    /// Revoked service.
    Revoked,
}

/// chain-owner authorization of one `did:web` verification method for a role and business scope.
///
/// `verification_method` is the full DID URL (fragment included) and its DID part must equal
/// the owning [`ServiceIdentity::service_id`]. Several active bindings may share the same
/// role/scope during a key-rotation overlap; they differ by `verification_method`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceRoleBinding {
    /// Full verification method DID URL (e.g. `did:web:gateway.example.com#issuer-mail`).
    pub verification_method: String,
    /// Role this method is authorized for.
    pub role: ServiceRole,
    /// Business scope; `None` for the service role, non-empty for the issuer role.
    pub scope: Option<String>,
    /// Binding state.
    pub state: ServiceRoleBindingState,
    /// SS58 authority identifier that issued the binding.
    pub authority: String,
    /// Delegation epoch.
    pub epoch: u64,
    /// Validity start (Unix seconds).
    pub valid_from: u64,
    /// Validity end (Unix seconds; None = no expiry).
    pub valid_until: Option<u64>,
}

impl ServiceRoleBinding {
    /// Check the binding's validity window at `now` (Unix seconds).
    pub fn is_valid_at(&self, now: u64) -> bool {
        now >= self.valid_from
            && self
                .valid_until
                .is_none_or(|until| until == 0 || now <= until)
    }

    /// Whether the binding is active (state and validity window) at `now`.
    pub fn is_active_at(&self, now: u64) -> bool {
        self.state == ServiceRoleBindingState::Active && self.is_valid_at(now)
    }
}

/// Service identity record held by chain-owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceIdentity {
    /// Stable, canonical `did:web` ServiceID (no fragment).
    pub service_id: String,
    /// Human-readable service name for identification/audit; never an authorization input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
    /// Service category.
    pub service_kind: ServiceKind,
    /// Role/scope authorization bindings, keyed by full verification method DID URL.
    pub role_bindings: Vec<ServiceRoleBinding>,
    /// Service state.
    pub state: ServiceIdentityState,
}

impl ServiceIdentity {
    /// Active, currently valid role bindings; empty when the service identity is not active.
    pub fn active_role_bindings(&self, now: u64) -> Vec<&ServiceRoleBinding> {
        if self.state != ServiceIdentityState::Active {
            return Vec::new();
        }
        self.role_bindings
            .iter()
            .filter(|binding| binding.is_active_at(now))
            .collect()
    }

    /// Find the active binding for an exact verification method, role and scope.
    pub fn find_active_role_binding(
        &self,
        verification_method: &str,
        role: ServiceRole,
        scope: Option<&str>,
        now: u64,
    ) -> Option<&ServiceRoleBinding> {
        self.active_role_bindings(now).into_iter().find(|binding| {
            binding.verification_method == verification_method
                && binding.role == role
                && binding.scope.as_deref() == scope
        })
    }
}

/// Binding verification result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceBindingVerification {
    /// Whether the binding is valid.
    pub valid: bool,
    /// Failure reason.
    pub reason: Option<String>,
}

/// Runtime service registry/verification interface.
#[async_trait]
pub trait ServiceIdentityRegistry: Send + Sync {
    /// Discovery read of the service identity; not for authorization decisions.
    async fn service_identity(&self, service_id: &str) -> Result<ServiceIdentity, ChainSdkError>;

    /// Raw nonce-bound service-identity evidence from chain-owner (Centralized).
    ///
    /// The caller must verify it with `ServiceSigner::sign` (which requires
    /// AnchorProofRoots) or `verify_attested_service` + a trusted signer root.
    async fn service_identity_attested(
        &self,
        service_id: &str,
        nonce: &str,
    ) -> Result<crate::AttestedService, ChainSdkError>;

    /// Raw legacy service-identity read; Centralized does not verify its attestation.
    ///
    /// Do not use for authorization. Use `ServiceSigner::sign` (requires AnchorProofRoots)
    /// with `service_identity_attested`, or verify the attested record before deciding.
    async fn service_identity_for_verification(
        &self,
        service_id: &str,
    ) -> Result<ServiceIdentity, ChainSdkError>;

    /// Read and attest the active Service HostBinding for this exact ServiceID+HostRef.
    ///
    /// The evidence must be bound to `nonce`, signed by the Host trust-root-anchored
    /// chain-owner signer, and include the current `host_key_binding_hash`. A missing or
    /// inactive binding is `Ok(None)`; transport failures propagate (fail closed).
    async fn service_host_binding_attested(
        &self,
        _service_id: &str,
        _host_id: &str,
        _nonce: &str,
    ) -> Result<Option<crate::AttestedServiceHostBinding>, ChainSdkError> {
        Err(ChainSdkError::Unsupported(
            "registry does not provide attested Service HostBinding status".into(),
        ))
    }

    /// Verify a service identity credential against the registry's authority/revocation state.
    ///
    /// The registry state must be read through an attested service read verified against
    /// `anchor_proof_roots`; a raw registry response is not an authorization input.
    async fn verify_delegation(
        &self,
        credential: &[u8],
        anchor_proof_roots: &did_sdk::AnchorProofRoots,
    ) -> Result<ServiceBindingVerification, ChainSdkError>;
}

/// Resolve the live `did:web` document for a ServiceID.
#[async_trait]
pub trait ServiceDidWebResolver: Send + Sync {
    /// Resolve `service_id` and return its DID document.
    async fn resolve_service_document(
        &self,
        service_id: &str,
    ) -> Result<DidDocument, ChainSdkError>;
}

/// Validate an optional human-readable ServiceName (display metadata only).
pub fn validate_service_name(service_name: &str) -> Result<(), ChainSdkError> {
    if service_name.is_empty()
        || service_name.trim() != service_name
        || service_name.chars().count() > 128
        || service_name.chars().any(char::is_control)
    {
        return Err(ChainSdkError::InvalidArgument(
            "service_name must be 1..=128 trimmed characters without control characters".into(),
        ));
    }
    Ok(())
}

/// Validate that `service_id` is a canonical, bare `did:web` DID (no fragment or query).
pub fn validate_service_id(service_id: &str) -> Result<(), ChainSdkError> {
    let rest = service_id.strip_prefix("did:web:").ok_or_else(|| {
        ChainSdkError::ServiceIdentityBindingInvalid("ServiceID must be a did:web DID".into())
    })?;
    if rest.is_empty()
        || service_id.contains('#')
        || service_id.contains('?')
        || service_id.chars().any(char::is_whitespace)
    {
        return Err(ChainSdkError::ServiceIdentityBindingInvalid(
            "ServiceID must be a canonical bare did:web DID without fragment or query".into(),
        ));
    }
    let mut parts = rest.split(':');
    let host = parts.next().unwrap_or_default();
    if host.is_empty()
        || host
            .chars()
            .any(|character| matches!(character, '/' | '\\' | '@' | '?' | '#'))
    {
        return Err(ChainSdkError::ServiceIdentityBindingInvalid(
            "ServiceID does not have a valid did:web host".into(),
        ));
    }
    let unescaped = host.replace("%3A", "").replace("%3a", "");
    if unescaped.contains('%') || unescaped != unescaped.to_ascii_lowercase() {
        return Err(ChainSdkError::ServiceIdentityBindingInvalid(
            "ServiceID did:web host must be lowercase and use canonical percent-encoding".into(),
        ));
    }
    let host_for_privacy = host.replace("%3A", ":").replace("%3a", ":");
    if is_private_did_web_host(&host_for_privacy) {
        return Err(ChainSdkError::ServiceIdentityBindingInvalid(
            "ServiceID did:web host must not be localhost or a private address".into(),
        ));
    }
    for segment in parts {
        if segment.is_empty()
            || segment.chars().any(|character| {
                matches!(character, '/' | '\\' | '?' | '#' | '@') || character.is_whitespace()
            })
        {
            return Err(ChainSdkError::ServiceIdentityBindingInvalid(
                "ServiceID has an invalid did:web path segment".into(),
            ));
        }
    }
    Ok(())
}

/// Validate that `verification_method` is a full DID URL under `service_id` (fragment included).
pub fn validate_verification_method(
    service_id: &str,
    verification_method: &str,
) -> Result<(), ChainSdkError> {
    let Some((did, fragment)) = verification_method.split_once('#') else {
        return Err(ChainSdkError::ServiceIdentityBindingInvalid(
            "verification_method must be a full DID URL with a fragment".into(),
        ));
    };
    if did != service_id {
        return Err(ChainSdkError::ServiceIdentityBindingInvalid(format!(
            "verification_method {verification_method} does not belong to ServiceID {service_id}"
        )));
    }
    if fragment.is_empty()
        || fragment.contains('#')
        || fragment.chars().any(char::is_whitespace)
        || verification_method.contains('?')
    {
        return Err(ChainSdkError::ServiceIdentityBindingInvalid(
            "verification_method has an invalid DID URL fragment".into(),
        ));
    }
    Ok(())
}

/// Validate role/scope consistency: service has no scope, issuer has a non-empty scope.
pub fn validate_service_role_scope(
    role: ServiceRole,
    scope: Option<&str>,
) -> Result<(), ChainSdkError> {
    match (role, scope) {
        (ServiceRole::Service, None) => Ok(()),
        (ServiceRole::Service, Some(_)) => Err(ChainSdkError::ServiceIdentityBindingInvalid(
            "service role must not have a business scope".into(),
        )),
        (ServiceRole::Issuer, Some(scope)) if !scope.is_empty() && !scope.contains('\n') => Ok(()),
        (ServiceRole::Issuer, _) => Err(ChainSdkError::ServiceIdentityBindingInvalid(
            "issuer role requires a non-empty scope".into(),
        )),
    }
}

/// Validate that the DID document publishes `verification_method` for `service_id`, that the
/// method controller is `service_id`, and that the method is in the relationship required by
/// `role` (`authentication` for service, `assertionMethod` for issuer).
pub fn verify_service_did_web_method<'a>(
    document: &'a DidDocument,
    service_id: &str,
    verification_method: &str,
    role: ServiceRole,
) -> Result<&'a crate::VerificationMethod, ChainSdkError> {
    validate_verification_method(service_id, verification_method)?;
    if document.id != service_id {
        return Err(ChainSdkError::ServiceIdentityBindingInvalid(format!(
            "did:web document id {} does not match ServiceID {service_id}",
            document.id
        )));
    }
    let method = document
        .verification_methods
        .iter()
        .find(|method| method.id == verification_method)
        .ok_or_else(|| {
            ChainSdkError::ServiceIdentityBindingInvalid(format!(
                "verification method not found in did:web document: {verification_method}"
            ))
        })?;
    if method.controller != service_id {
        return Err(ChainSdkError::ServiceIdentityBindingInvalid(format!(
            "verification method controller {} does not match ServiceID {service_id}",
            method.controller
        )));
    }
    let relationship = match role {
        ServiceRole::Service => &document.authentication,
        ServiceRole::Issuer => &document.assertion_method,
    };
    if !relationship
        .iter()
        .any(|entry| entry == verification_method)
    {
        return Err(ChainSdkError::ServiceIdentityBindingInvalid(format!(
            "verification method {verification_method} is not in {}",
            role.relationship()
        )));
    }
    if method.public_key_bytes.len() != 32 {
        return Err(ChainSdkError::ServiceIdentityBindingInvalid(format!(
            "verification method {verification_method} does not carry an Ed25519 public key"
        )));
    }
    Ok(method)
}

/// Verify a service role binding against the attested identity and the live did:web document.
///
/// The identity must be active, contain an active binding for the exact
/// `(verification_method, role, scope)` triple valid at `now`, and the document must publish that
/// method with controller `service_id` in the relationship required by `role`.
pub fn verify_service_role_binding(
    identity: &ServiceIdentity,
    document: &DidDocument,
    verification_method: &str,
    role: ServiceRole,
    scope: Option<&str>,
    now: u64,
) -> Result<ServiceRoleBinding, ChainSdkError> {
    validate_service_id(&identity.service_id)?;
    validate_service_role_scope(role, scope)?;
    if identity.state != ServiceIdentityState::Active {
        return Err(ChainSdkError::ServiceIdentityBindingInvalid(
            "service identity is not active".into(),
        ));
    }
    let binding = identity
        .find_active_role_binding(verification_method, role, scope, now)
        .cloned()
        .ok_or_else(|| {
            ChainSdkError::ServiceIdentityBindingInvalid(
                "no active role binding matches verification_method/role/scope".into(),
            )
        })?;
    verify_service_did_web_method(document, &identity.service_id, verification_method, role)?;
    Ok(binding)
}

/// Verify an action signature against the active role binding and did:web method.
#[allow(clippy::too_many_arguments)]
pub fn verify_service_role_signature(
    identity: &ServiceIdentity,
    document: &DidDocument,
    verification_method: &str,
    role: ServiceRole,
    scope: Option<&str>,
    now: u64,
    payload: &[u8],
    signature: &[u8],
) -> Result<ServiceRoleBinding, ChainSdkError> {
    let binding =
        verify_service_role_binding(identity, document, verification_method, role, scope, now)?;
    let method =
        verify_service_did_web_method(document, &identity.service_id, verification_method, role)?;
    let mut public_key = [0u8; 32];
    public_key.copy_from_slice(&method.public_key_bytes);
    if !did_sdk::keyvault_core::crypto::ed25519::verify(&public_key, payload, signature) {
        return Err(ChainSdkError::ServiceIdentityBindingInvalid(
            "service role signature verification failed".into(),
        ));
    }
    Ok(binding)
}

/// Stateless service signer: the ServiceID method, role and scope it may sign for.
///
/// No local active/inactive ServiceDID state is kept. Every [`ServiceSigner::sign`] call
/// re-resolves the live `did:web` document and reads the attested registry identity before
/// the KeyVault is asked to sign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSigner {
    /// Stable `did:web` ServiceID.
    pub service_id: String,
    /// KeyVault key holding the Ed25519 private key for this method.
    pub key_id: KeyId,
    /// Full verification method DID URL (fragment included).
    pub verification_method: String,
    /// Authorized role.
    pub role: ServiceRole,
    /// Authorized business scope (`None` for the service role).
    pub scope: Option<String>,
    /// Chain-owner proof roots from the Host's signed trust-roots document.
    ///
    /// Every sign verifies the live service-identity attestation against these roots.
    pub trust_roots: Option<did_sdk::AnchorProofRoots>,
    /// Authority SS58 expected on the matched ServiceRoleBinding.
    pub expected_authority: Option<String>,
    /// Minimum delegation epoch accepted on the matched ServiceRoleBinding.
    pub min_epoch: u64,
    /// Executing HostRef; every sign proves an active Service HostBinding for this exact Host.
    pub host_ref: Option<HostRef>,
}

impl ServiceSigner {
    /// Build a signer description and validate ServiceID/method/role/scope shape.
    pub fn new(
        service_id: impl Into<String>,
        key_id: KeyId,
        verification_method: impl Into<String>,
        role: ServiceRole,
        scope: Option<String>,
    ) -> Result<Self, ChainSdkError> {
        let service_id = service_id.into();
        let verification_method = verification_method.into();
        validate_service_id(&service_id)?;
        validate_verification_method(&service_id, &verification_method)?;
        validate_service_role_scope(role, scope.as_deref())?;
        Ok(Self {
            service_id,
            key_id,
            verification_method,
            role,
            scope,
            trust_roots: None,
            expected_authority: None,
            min_epoch: 0,
            host_ref: None,
        })
    }

    /// Require chain-owner service-identity attestations to verify against these Host trust roots.
    #[must_use]
    pub fn with_trust_roots(mut self, trust_roots: did_sdk::AnchorProofRoots) -> Self {
        self.trust_roots = Some(trust_roots);
        self
    }

    /// Require the matched role binding to have this authority SS58.
    #[must_use]
    pub fn with_expected_authority(mut self, authority: impl Into<String>) -> Self {
        self.expected_authority = Some(authority.into());
        self
    }

    /// Require the matched role binding's delegation epoch to be at least `epoch`.
    #[must_use]
    pub fn with_min_epoch(mut self, epoch: u64) -> Self {
        self.min_epoch = epoch;
        self
    }

    /// Require an active Service HostBinding for this exact executing HostRef.
    #[must_use]
    pub fn with_host_ref(mut self, host_ref: HostRef) -> Self {
        self.host_ref = Some(host_ref);
        self
    }

    /// Sign `payload` after validating the live role binding and did:web relationship.
    ///
    /// Fails closed if the registry identity is missing/not active, the binding is
    /// revoked/expired/not matching, the DID document method is missing or in the wrong
    /// relationship, or the KeyVault signature does not verify against the published key.
    pub async fn sign(
        &self,
        vault: &dyn KeyVault,
        registry: &dyn ServiceIdentityRegistry,
        resolver: &dyn ServiceDidWebResolver,
        payload: &[u8],
    ) -> Result<Ed25519Signature, ChainSdkError> {
        let now = now_unix();
        let trust_roots = self.trust_roots.as_ref().ok_or_else(|| {
            ChainSdkError::ConfigError(
                "ServiceSigner requires AnchorProofRoots; refusing an unverified registry read"
                    .into(),
            )
        })?;
        use base64::Engine as _;
        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce)
            .map_err(|error| ChainSdkError::ChainUnavailable(format!("nonce entropy: {error}")))?;
        let nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nonce);
        let attested = registry
            .service_identity_attested(&self.service_id, &nonce)
            .await?;
        if !trust_roots.contains(&attested.proof.signer) {
            return Err(ChainSdkError::AttestationInvalid(
                "service identity attestation signer is not a trusted Host root".into(),
            ));
        }
        let identity = crate::verify_attested_service(
            &attested,
            &self.service_id,
            &nonce,
            &attested.proof.signer,
        )?;
        let host_ref = self.host_ref.as_ref().ok_or_else(|| {
            ChainSdkError::ConfigError(
                "ServiceSigner requires HostRef; refusing to sign without a live Service HostBinding"
                    .into(),
            )
        })?;
        let host_nonce = {
            let mut bytes = [0u8; 32];
            getrandom::fill(&mut bytes).map_err(|error| {
                ChainSdkError::ChainUnavailable(format!("nonce entropy: {error}"))
            })?;
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
        };
        let host_attested = registry
            .service_host_binding_attested(&self.service_id, &host_ref.host_id, &host_nonce)
            .await?
            .ok_or_else(|| {
                ChainSdkError::ServiceIdentityBindingInvalid(
                    "no active Service HostBinding for the executing HostRef".into(),
                )
            })?;
        if !trust_roots.contains(&host_attested.proof.signer) {
            return Err(ChainSdkError::AttestationInvalid(
                "Service HostBinding attestation signer is not a trusted Host root".into(),
            ));
        }
        crate::verify_attested_service_host_binding(
            &host_attested,
            &self.service_id,
            host_ref,
            &host_nonce,
            &host_attested.proof.signer,
        )?;
        let document = resolver.resolve_service_document(&self.service_id).await?;
        let binding = verify_service_role_binding(
            &identity,
            &document,
            &self.verification_method,
            self.role,
            self.scope.as_deref(),
            now,
        )?;
        let expected_authority = self.expected_authority.as_deref().ok_or_else(|| {
            ChainSdkError::ConfigError(
                "ServiceSigner requires an expected authority SS58; refusing an unbound role"
                    .into(),
            )
        })?;
        if binding.authority != expected_authority {
            return Err(ChainSdkError::ServiceIdentityBindingInvalid(
                "service role binding authority does not match the expected authority".into(),
            ));
        }
        if self.min_epoch == 0 {
            return Err(ChainSdkError::ConfigError(
                "ServiceSigner requires a positive minimum epoch".into(),
            ));
        }
        if binding.epoch < self.min_epoch {
            return Err(ChainSdkError::ServiceIdentityBindingInvalid(
                "service role binding epoch is below the required minimum".into(),
            ));
        }
        let signature = vault
            .sign(&self.key_id, payload)
            .await
            .map_err(crate::error::map_vault_err)?;
        verify_service_role_signature(
            &identity,
            &document,
            &self.verification_method,
            self.role,
            self.scope.as_deref(),
            now,
            payload,
            &signature.0,
        )?;
        Ok(Ed25519Signature(signature.0))
    }
}

/// HA/client binding state (frozen; not implemented in this delivery).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceBindingState {
    /// Active binding.
    Active,
    /// Draining.
    Draining,
    /// Migrating.
    Migrating,
    /// Revoked.
    Revoked,
}

/// Frozen service instance binding (not implemented).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceInstanceBinding {
    /// Service ID.
    pub service_id: String,
    /// Verification method DID URL for this instance.
    pub service_did: String,
    /// Binding state.
    pub state: ServiceBindingState,
    /// Session epoch.
    pub session_epoch: u64,
}

/// Frozen client-service binding (not implemented).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientServiceBinding {
    /// Opaque client ID; AIMail uses AimailClientId.
    pub client_id: String,
    /// Service ID.
    pub service_id: String,
    /// Instance verification method DID URL.
    pub instance_service_did: String,
    /// Binding state.
    pub state: ServiceBindingState,
    /// Session epoch.
    pub session_epoch: u64,
}

fn is_private_did_web_host(host: &str) -> bool {
    let normalized = host.to_ascii_lowercase();
    if normalized == "localhost" || normalized.ends_with(".localhost") {
        return true;
    }
    let literal = normalized
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(normalized.as_str());
    literal
        .parse::<std::net::IpAddr>()
        .is_ok_and(|address| match address {
            std::net::IpAddr::V4(ip) => {
                ip.is_private()
                    || ip.is_loopback()
                    || ip.is_link_local()
                    || ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.is_broadcast()
            }
            std::net::IpAddr::V6(ip) => {
                ip.is_loopback()
                    || ip.is_unspecified()
                    || ip.is_multicast()
                    || (ip.segments()[0] & 0xfe00) == 0xfc00
                    || (ip.segments()[0] & 0xffc0) == 0xfe80
                    || ip
                        .to_ipv4_mapped()
                        .is_some_and(|ip| ip.is_private() || ip.is_loopback() || ip.is_link_local())
            }
        })
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}
