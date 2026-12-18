//! Service identity runtime extension (M3 Self Identity supplement).
//!
//! - chain-sdk owns runtime read/verification and local DID lifecycle;
//! - chain-owner-sdk owns governance/registry writes;
//! - key/DID lifecycle is delegated to did-sdk `SelfIdentityManager`.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use did_sdk::keyvault_core::KeyNamespace;
use did_sdk::keyvault_core::crypto::{sr25519, ss58_to_account_id};
use did_sdk::{
    SelfIdentity as DidSelfIdentity, SelfIdentityBindingProvider, SelfIdentityBindingVerification,
    SelfIdentityBindingView, SelfIdentityManager,
};
use serde::{Deserialize, Serialize};

use crate::error::ChainSdkError;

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

/// Role of a binding/credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceDidRole {
    /// Service instance identity.
    Service,
    /// Anchor issuer identity.
    Issuer,
}

/// Binding state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceDidState {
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

/// A service DID binding returned by the registry/runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceDidBinding {
    /// Stable service ID.
    pub service_id: String,
    /// ServiceDID or IssuerDID.
    pub did: String,
    /// Binding role.
    pub role: ServiceDidRole,
    /// Binding state.
    pub state: ServiceDidState,
    /// SS58 authority identifier.
    pub authority: String,
    /// Delegation epoch.
    pub epoch: u64,
    /// Validity start (Unix seconds).
    pub valid_from: u64,
    /// Validity end (Unix seconds; None = no expiry).
    pub valid_until: Option<u64>,
}

/// Service identity record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceIdentity {
    /// Stable service ID.
    pub service_id: String,
    /// Service category.
    pub service_kind: ServiceKind,
    /// ServiceDID bindings (multiple active entries are reserved for future HA).
    pub service_dids: Vec<ServiceDidBinding>,
    /// Current issuer binding.
    pub issuer_did: Option<ServiceDidBinding>,
    /// Service state.
    pub state: ServiceIdentityState,
}

/// Binding verification result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceBindingVerification {
    /// Whether the binding is valid.
    pub valid: bool,
    /// Failure reason.
    pub reason: Option<String>,
}

/// Unified service binding credential (`SelfIdentityBinding-v1`, D15).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfIdentityBinding {
    /// Credential version (currently 1).
    pub version: u8,
    /// Binding id/nonce.
    pub binding_id: String,
    /// Stable service ID.
    pub service_id: String,
    /// ServiceDID or IssuerDID.
    pub subject_did: String,
    /// `service_did` or `issuer_did`.
    pub subject_kind: String,
    /// Roles, sorted by the issuer.
    pub roles: Vec<String>,
    /// `system`, `platform`, or `chain_owner`.
    pub scope_kind: String,
    /// Scope identifier.
    pub scope_id: String,
    /// Must be `chain_account` in this version.
    pub authority_kind: String,
    /// SS58 chain-account authority.
    pub authority: String,
    /// Issued-at Unix seconds.
    pub issued_at: u64,
    /// Valid-from Unix seconds.
    pub valid_from: u64,
    /// Valid-until Unix seconds; None = no expiry.
    pub valid_until: Option<u64>,
    /// Delegation epoch.
    pub epoch: u64,
    /// Lowercase-hex SS58 `Sr25519` signature.
    pub signature: String,
}

impl SelfIdentityBinding {
    /// Canonical line preimage (chain-sdk §15.4).
    pub fn canonical_preimage(&self) -> String {
        let fields = [
            self.binding_id.clone(),
            self.service_id.clone(),
            self.subject_did.clone(),
            self.subject_kind.clone(),
            self.roles.join(","),
            self.scope_kind.clone(),
            self.scope_id.clone(),
            self.authority_kind.clone(),
            self.authority.clone(),
            self.issued_at.to_string(),
            self.valid_from.to_string(),
            self.valid_until.unwrap_or(0).to_string(),
            self.epoch.to_string(),
        ];
        format!("SelfIdentityBinding-v1\n{}\n", fields.join("\n"))
    }

    /// Verify the SS58 Sr25519 signature over the canonical preimage.
    pub fn verify_signature(&self) -> Result<(), ChainSdkError> {
        if self.version != 1 {
            return Err(ChainSdkError::ServiceIdentityBindingInvalid(format!(
                "unsupported credential version {}",
                self.version
            )));
        }
        if self.authority_kind != "chain_account" {
            return Err(ChainSdkError::ServiceIdentityBindingInvalid(
                "authority_kind must be chain_account".into(),
            ));
        }
        if self.subject_kind != "service_did" && self.subject_kind != "issuer_did" {
            return Err(ChainSdkError::ServiceIdentityBindingInvalid(
                "subject_kind must be service_did or issuer_did".into(),
            ));
        }
        if self.scope_kind != "system"
            && self.scope_kind != "platform"
            && self.scope_kind != "chain_owner"
        {
            return Err(ChainSdkError::ServiceIdentityBindingInvalid(
                "scope_kind must be system, platform, or chain_owner".into(),
            ));
        }
        let account = ss58_to_account_id(&self.authority).map_err(|error| {
            ChainSdkError::ServiceIdentityBindingInvalid(format!("authority SS58: {error}"))
        })?;
        let signature = hex::decode(&self.signature).map_err(|error| {
            ChainSdkError::ServiceIdentityBindingInvalid(format!("signature hex: {error}"))
        })?;
        let preimage = self.canonical_preimage();
        if !sr25519::verify(&account, preimage.as_bytes(), &signature) {
            return Err(ChainSdkError::ServiceIdentityBindingInvalid(
                "credential signature verification failed".into(),
            ));
        }
        Ok(())
    }

    /// Check time validity at `now` (Unix seconds).
    pub fn is_valid_at(&self, now: u64) -> bool {
        now >= self.valid_from
            && self
                .valid_until
                .is_none_or(|until| until == 0 || now <= until)
    }
}

/// Runtime service registry/verification interface.
#[async_trait]
pub trait ServiceIdentityRegistry: Send + Sync {
    /// Read the service identity record.
    async fn service_identity(&self, service_id: &str) -> Result<ServiceIdentity, ChainSdkError>;

    /// Verify an authority credential (already parsed/validated by the caller).
    async fn verify_delegation(
        &self,
        credential: &[u8],
    ) -> Result<ServiceBindingVerification, ChainSdkError>;
}

/// Service identity runtime manager.
///
/// Governance writes are performed by chain-owner-sdk's `ServiceRegistryAdmin`; this type only
/// reads/verifies and creates local DIDs through did-sdk.
pub struct ServiceIdentityManager {
    service_dids: Arc<SelfIdentityManager>,
    issuer_dids: Arc<SelfIdentityManager>,
    registry: Arc<dyn ServiceIdentityRegistry>,
}

impl ServiceIdentityManager {
    /// Construct the runtime manager with ServiceDID and IssuerDID did-sdk managers.
    pub fn new(
        service_dids: Arc<SelfIdentityManager>,
        issuer_dids: Arc<SelfIdentityManager>,
        registry: Arc<dyn ServiceIdentityRegistry>,
    ) -> Self {
        debug_assert_eq!(service_dids.namespace(), KeyNamespace::ServiceDid);
        debug_assert_eq!(issuer_dids.namespace(), KeyNamespace::IssuerDid);
        Self {
            service_dids,
            issuer_dids,
            registry,
        }
    }

    /// Read a service identity record.
    pub async fn service_identity(
        &self,
        service_id: &str,
    ) -> Result<ServiceIdentity, ChainSdkError> {
        self.registry.service_identity(service_id).await
    }

    /// Active ServiceDID bindings.
    pub async fn active_service_dids(
        &self,
        service_id: &str,
    ) -> Result<Vec<ServiceDidBinding>, ChainSdkError> {
        let identity = self.registry.service_identity(service_id).await?;
        Ok(identity
            .service_dids
            .into_iter()
            .filter(|binding| {
                binding.role == ServiceDidRole::Service && binding.state == ServiceDidState::Active
            })
            .collect())
    }

    /// Current issuer binding.
    pub async fn issuer_did(
        &self,
        service_id: &str,
    ) -> Result<Option<ServiceDidBinding>, ChainSdkError> {
        let identity = self.registry.service_identity(service_id).await?;
        Ok(identity
            .issuer_did
            .filter(|binding| binding.state == ServiceDidState::Active))
    }

    /// Verify a JSON credential and the registry's authority/revocation state.
    pub async fn verify_service_binding(
        &self,
        service_id: &str,
        did: &str,
        credential: &[u8],
    ) -> Result<ServiceBindingVerification, ChainSdkError> {
        let parsed: SelfIdentityBinding = serde_json::from_slice(credential).map_err(|error| {
            ChainSdkError::ServiceIdentityBindingInvalid(format!("credential JSON: {error}"))
        })?;
        if parsed.service_id != service_id || parsed.subject_did != did {
            return Err(ChainSdkError::ServiceIdentityBindingInvalid(
                "credential service_id/subject_did does not match request".into(),
            ));
        }
        parsed.verify_signature()?;
        if !parsed.is_valid_at(now_unix()) {
            return Err(ChainSdkError::ServiceIdentityBindingInvalid(
                "credential is expired or not yet valid".into(),
            ));
        }
        self.registry.verify_delegation(credential).await
    }

    /// Generate a local ServiceDID through did-sdk.
    pub async fn generate_local_service_did(
        &self,
        label: Option<&str>,
    ) -> Result<DidSelfIdentity, ChainSdkError> {
        self.service_dids.generate(label).await.map_err(|error| {
            ChainSdkError::SignerUnavailable(format!("local ServiceDID generation: {error}"))
        })
    }

    /// Generate a local IssuerDID through did-sdk.
    pub async fn generate_local_issuer_did(
        &self,
        label: Option<&str>,
    ) -> Result<DidSelfIdentity, ChainSdkError> {
        self.issuer_dids.generate(label).await.map_err(|error| {
            ChainSdkError::SignerUnavailable(format!("local IssuerDID generation: {error}"))
        })
    }
}

#[async_trait]
impl SelfIdentityBindingProvider for ServiceIdentityManager {
    async fn bindings(
        &self,
        self_id: &str,
    ) -> Result<Vec<SelfIdentityBindingView>, did_sdk::DidSdkError> {
        let identity = self
            .registry
            .service_identity(self_id)
            .await
            .map_err(map_to_did_error)?;
        let mut bindings: Vec<SelfIdentityBindingView> = identity
            .service_dids
            .into_iter()
            .map(to_binding_view)
            .collect();
        if let Some(issuer) = identity.issuer_did {
            bindings.push(to_binding_view(issuer));
        }
        Ok(bindings)
    }

    async fn verify_binding(
        &self,
        self_id: &str,
        did: &str,
        credential: &[u8],
    ) -> Result<SelfIdentityBindingVerification, did_sdk::DidSdkError> {
        let result = self
            .verify_service_binding(self_id, did, credential)
            .await
            .map_err(map_to_did_error)?;
        Ok(SelfIdentityBindingVerification {
            valid: result.valid,
            reason: result.reason,
        })
    }
}

fn to_binding_view(binding: ServiceDidBinding) -> SelfIdentityBindingView {
    SelfIdentityBindingView {
        self_id: binding.service_id,
        did: binding.did,
        role: match binding.role {
            ServiceDidRole::Service => "service",
            ServiceDidRole::Issuer => "issuer",
        }
        .to_string(),
        valid_until: binding.valid_until,
        epoch: binding.epoch,
    }
}

fn map_to_did_error(error: ChainSdkError) -> did_sdk::DidSdkError {
    match error {
        ChainSdkError::ServiceIdentityNotFound(message) => {
            did_sdk::DidSdkError::SelfIdentityNotFound(message)
        }
        ChainSdkError::ServiceIdentityBindingInvalid(message) => {
            did_sdk::DidSdkError::InvalidArgument(message)
        }
        ChainSdkError::ChainUnavailable(message) => {
            did_sdk::DidSdkError::BackendUnavailable(message)
        }
        _ => did_sdk::DidSdkError::SelfIdentityBindingInvalid,
    }
}

/// Issuer runtime role (D4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssuerInstanceRole {
    /// Local leader holds/uses IssuerDID.
    Leader,
    /// Follower must forward and must not hold IssuerDID keys.
    Follower,
}

/// Issuer runtime instance description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerInstance {
    /// Service ID.
    pub service_id: String,
    /// IssuerDID.
    pub issuer_did: String,
    /// Leader/follower role.
    pub role: IssuerInstanceRole,
    /// Fencing epoch.
    pub epoch: u64,
}

/// Target issuer signing/forwarding interface (D4; runtime implementation follows).
#[async_trait]
pub trait IssuerSigner: Send + Sync {
    /// Sign an issuer payload, locally (leader) or via the configured forwarder (follower).
    async fn sign_issuer_payload(
        &self,
        service_id: &str,
        payload: &[u8],
    ) -> Result<Vec<u8>, ChainSdkError>;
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

/// Frozen HA ServiceDID instance binding (not implemented).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceInstanceBinding {
    /// Service ID.
    pub service_id: String,
    /// ServiceDID.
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
    /// Instance ServiceDID.
    pub instance_service_did: String,
    /// Binding state.
    pub state: ServiceBindingState,
    /// Session epoch.
    pub session_epoch: u64,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}
