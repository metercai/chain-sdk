//! Service identity runtime extension (M3 Self Identity supplement).
//!
//! - chain-sdk owns runtime read/verification and local DID lifecycle;
//! - chain-owner-sdk owns governance/registry writes;
//! - key/DID lifecycle is delegated to did-sdk `SelfIdentityManager`.

use std::sync::{Arc, OnceLock, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use did_sdk::keyvault_core::KeyVault;
use did_sdk::keyvault_core::crypto::{sr25519, ss58_to_account_id};
use did_sdk::keyvault_core::{KeyId, KeyNamespace};
use did_sdk::{
    SelfIdentity as DidSelfIdentity, SelfIdentityBindingProvider, SelfIdentityBindingVerification,
    SelfIdentityBindingView, SelfIdentityManager, SelfIdentityStateStore,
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

impl ServiceDidBinding {
    /// Check the binding's validity window at `now` (Unix seconds).
    pub fn is_valid_at(&self, now: u64) -> bool {
        now >= self.valid_from
            && self
                .valid_until
                .is_none_or(|until| until == 0 || now <= until)
    }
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
        let fields = [
            self.binding_id.as_str(),
            self.service_id.as_str(),
            self.subject_did.as_str(),
            self.subject_kind.as_str(),
            self.scope_kind.as_str(),
            self.scope_id.as_str(),
            self.authority_kind.as_str(),
            self.authority.as_str(),
        ];
        if fields
            .iter()
            .any(|field| field.contains('\n') || field.contains('\r'))
        {
            return Err(ChainSdkError::ServiceIdentityBindingInvalid(
                "credential fields must not contain line breaks".into(),
            ));
        }
        if self.roles.iter().any(|role| {
            role.is_empty() || role.contains(',') || role.contains('\n') || role.contains('\r')
        }) {
            return Err(ChainSdkError::ServiceIdentityBindingInvalid(
                "roles must be non-empty and must not contain commas or line breaks".into(),
            ));
        }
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
    /// Discovery read of the service identity; not for authorization decisions.
    async fn service_identity(&self, service_id: &str) -> Result<ServiceIdentity, ChainSdkError>;

    /// Attested service-identity read (Centralized). The registry must verify
    /// the proof against its configured trust root before returning.
    async fn service_identity_attested(
        &self,
        service_id: &str,
        nonce: &str,
    ) -> Result<crate::AttestedService, ChainSdkError>;

    /// Authenticated service-identity read for authorization decisions.
    ///
    /// Centralized uses a fresh nonce and verifies the chain-owner
    /// attestation; missing trust root or invalid proof fails closed.
    async fn service_identity_for_verification(
        &self,
        service_id: &str,
    ) -> Result<ServiceIdentity, ChainSdkError>;

    /// Verify an authority credential (already parsed/validated by the caller).
    async fn verify_delegation(
        &self,
        credential: &[u8],
    ) -> Result<ServiceBindingVerification, ChainSdkError>;
}

/// Registry-free local ServiceDID/IssuerDID lifecycle helper.
///
/// This is the service bootstrap facade for hosts such as AIMail's gateway.
/// It owns persistence through host-supplied state stores and never imports
/// vault keys implicitly; call the explicit adoption methods when adopting a
/// pre-existing KeyVault namespace.
pub struct LocalServiceIdentity {
    service_dids: Arc<SelfIdentityManager>,
    issuer_dids: Arc<SelfIdentityManager>,
}

impl LocalServiceIdentity {
    /// Open both did-sdk self-identity managers over a shared host KeyVault.
    pub async fn open(
        vault: Arc<dyn KeyVault>,
        service_state: Arc<dyn SelfIdentityStateStore>,
        issuer_state: Arc<dyn SelfIdentityStateStore>,
    ) -> Result<Self, ChainSdkError> {
        let service_dids = SelfIdentityManager::open(
            Arc::clone(&vault),
            KeyNamespace::ServiceDid,
            None,
            service_state,
        )
        .await
        .map_err(crate::did_adapter::map_did_err)?;
        let issuer_dids =
            SelfIdentityManager::open(vault, KeyNamespace::IssuerDid, None, issuer_state)
                .await
                .map_err(crate::did_adapter::map_did_err)?;
        Ok(Self {
            service_dids: Arc::new(service_dids),
            issuer_dids: Arc::new(issuer_dids),
        })
    }

    /// Explicitly adopt one existing ServiceDID key under a stable ServiceID.
    pub async fn adopt_service_did_key(
        &self,
        service_id: &str,
        key_id: &KeyId,
        label: Option<&str>,
    ) -> Result<DidSelfIdentity, ChainSdkError> {
        self.service_dids
            .adopt_key(service_id, key_id, label)
            .await
            .map_err(crate::did_adapter::map_did_err)
    }

    /// Explicitly adopt one existing IssuerDID key under a stable ServiceID.
    pub async fn adopt_issuer_did_key(
        &self,
        service_id: &str,
        key_id: &KeyId,
        label: Option<&str>,
    ) -> Result<DidSelfIdentity, ChainSdkError> {
        self.issuer_dids
            .adopt_key(service_id, key_id, label)
            .await
            .map_err(crate::did_adapter::map_did_err)
    }

    /// List all managed ServiceDID identities.
    pub async fn list_service_dids(&self) -> Result<Vec<DidSelfIdentity>, ChainSdkError> {
        self.service_dids
            .list()
            .await
            .map_err(crate::did_adapter::map_did_err)
    }

    /// List all managed IssuerDID identities.
    pub async fn list_issuer_dids(&self) -> Result<Vec<DidSelfIdentity>, ChainSdkError> {
        self.issuer_dids
            .list()
            .await
            .map_err(crate::did_adapter::map_did_err)
    }

    /// Find an active managed ServiceDID by configured KeyId.
    pub async fn find_active_service_did(
        &self,
        key_id: &str,
    ) -> Result<Option<DidSelfIdentity>, ChainSdkError> {
        Ok(self
            .list_service_dids()
            .await?
            .into_iter()
            .find(|identity| {
                identity.state == did_sdk::SelfIdentityState::Active && identity.key_id.0 == key_id
            }))
    }

    /// Find an active managed IssuerDID by configured KeyId.
    pub async fn find_active_issuer_did(
        &self,
        key_id: &str,
    ) -> Result<Option<DidSelfIdentity>, ChainSdkError> {
        Ok(self.list_issuer_dids().await?.into_iter().find(|identity| {
            identity.state == did_sdk::SelfIdentityState::Active && identity.key_id.0 == key_id
        }))
    }

    /// Generate and persist the initial ServiceDID for a stable ServiceID.
    pub async fn generate_service_did(
        &self,
        service_id: &str,
        label: Option<&str>,
    ) -> Result<DidSelfIdentity, ChainSdkError> {
        self.service_dids
            .create(service_id, label)
            .await
            .map_err(crate::did_adapter::map_did_err)
    }

    /// Generate and persist the initial IssuerDID for a stable ServiceID.
    pub async fn generate_issuer_did(
        &self,
        service_id: &str,
        label: Option<&str>,
    ) -> Result<DidSelfIdentity, ChainSdkError> {
        self.issuer_dids
            .create(service_id, label)
            .await
            .map_err(crate::did_adapter::map_did_err)
    }

    /// Rotate the local ServiceDID while preserving its stable ServiceID.
    pub async fn rotate_service_did(
        &self,
        service_id: &str,
    ) -> Result<DidSelfIdentity, ChainSdkError> {
        self.service_dids
            .rotate(service_id)
            .await
            .map_err(crate::did_adapter::map_did_err)
    }

    /// Rotate the local IssuerDID while preserving its stable ServiceID.
    pub async fn rotate_issuer_did(
        &self,
        service_id: &str,
    ) -> Result<DidSelfIdentity, ChainSdkError> {
        self.issuer_dids
            .rotate(service_id)
            .await
            .map_err(crate::did_adapter::map_did_err)
    }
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

struct ProviderSlot {
    provider: Arc<OnceLock<Weak<dyn SelfIdentityBindingProvider>>>,
}

#[async_trait]
impl SelfIdentityBindingProvider for ProviderSlot {
    async fn bindings(
        &self,
        self_id: &str,
    ) -> Result<Vec<SelfIdentityBindingView>, did_sdk::DidSdkError> {
        let provider = self
            .provider
            .get()
            .and_then(Weak::upgrade)
            .ok_or(did_sdk::DidSdkError::SelfIdentityBindingUnavailable)?;
        provider.bindings(self_id).await
    }

    async fn verify_binding(
        &self,
        self_id: &str,
        did: &str,
        credential: &[u8],
    ) -> Result<SelfIdentityBindingVerification, did_sdk::DidSdkError> {
        let provider = self
            .provider
            .get()
            .and_then(Weak::upgrade)
            .ok_or(did_sdk::DidSdkError::SelfIdentityBindingUnavailable)?;
        provider.verify_binding(self_id, did, credential).await
    }
}

impl ServiceIdentityManager {
    /// Build both did-sdk managers over a shared host vault and wire this
    /// manager as their binding provider.
    pub async fn from_vault(
        vault: Arc<dyn KeyVault>,
        service_state: Arc<dyn SelfIdentityStateStore>,
        issuer_state: Arc<dyn SelfIdentityStateStore>,
        registry: Arc<dyn ServiceIdentityRegistry>,
    ) -> Result<Arc<Self>, ChainSdkError> {
        let provider_slot = Arc::new(OnceLock::new());
        let provider = Arc::new(ProviderSlot {
            provider: Arc::clone(&provider_slot),
        });
        let service_dids = Arc::new(
            SelfIdentityManager::open(
                Arc::clone(&vault),
                KeyNamespace::ServiceDid,
                Some(provider.clone()),
                service_state,
            )
            .await
            .map_err(crate::did_adapter::map_did_err)?,
        );
        let issuer_dids = Arc::new(
            SelfIdentityManager::open(vault, KeyNamespace::IssuerDid, Some(provider), issuer_state)
                .await
                .map_err(crate::did_adapter::map_did_err)?,
        );
        let manager = Arc::new(Self {
            service_dids,
            issuer_dids,
            registry,
        });
        let provider_handle: Arc<dyn SelfIdentityBindingProvider> = manager.clone();
        let weak: Weak<dyn SelfIdentityBindingProvider> = Arc::downgrade(&provider_handle);
        provider_slot
            .set(weak)
            .map_err(|_| ChainSdkError::ConfigError("binding provider slot already set".into()))?;
        Ok(manager)
    }

    /// Construct the runtime manager with ServiceDID and IssuerDID did-sdk managers.
    pub fn new(
        service_dids: Arc<SelfIdentityManager>,
        issuer_dids: Arc<SelfIdentityManager>,
        registry: Arc<dyn ServiceIdentityRegistry>,
    ) -> Result<Self, ChainSdkError> {
        if service_dids.namespace() != KeyNamespace::ServiceDid {
            return Err(ChainSdkError::ConfigError(
                "ServiceIdentityManager requires a ServiceDid self-identity manager".into(),
            ));
        }
        if issuer_dids.namespace() != KeyNamespace::IssuerDid {
            return Err(ChainSdkError::ConfigError(
                "ServiceIdentityManager requires an IssuerDid self-identity manager".into(),
            ));
        }
        Ok(Self {
            service_dids,
            issuer_dids,
            registry,
        })
    }

    /// Read a service identity record for discovery/admin; not for authorization.
    pub async fn service_identity(
        &self,
        service_id: &str,
    ) -> Result<ServiceIdentity, ChainSdkError> {
        self.registry.service_identity(service_id).await
    }

    /// Authenticated service-identity read for authorization decisions.
    pub async fn service_identity_for_verification(
        &self,
        service_id: &str,
    ) -> Result<ServiceIdentity, ChainSdkError> {
        self.registry
            .service_identity_for_verification(service_id)
            .await
    }

    /// Active ServiceDID bindings.
    pub async fn active_service_dids(
        &self,
        service_id: &str,
    ) -> Result<Vec<ServiceDidBinding>, ChainSdkError> {
        let identity = self
            .registry
            .service_identity_for_verification(service_id)
            .await?;
        if identity.state != ServiceIdentityState::Active {
            return Ok(Vec::new());
        }
        let now = now_unix();
        Ok(identity
            .service_dids
            .into_iter()
            .filter(|binding| {
                binding.role == ServiceDidRole::Service
                    && binding.state == ServiceDidState::Active
                    && binding.is_valid_at(now)
            })
            .collect())
    }

    /// Current issuer binding.
    pub async fn issuer_did(
        &self,
        service_id: &str,
    ) -> Result<Option<ServiceDidBinding>, ChainSdkError> {
        let identity = self
            .registry
            .service_identity_for_verification(service_id)
            .await?;
        if identity.state != ServiceIdentityState::Active {
            return Ok(None);
        }
        let now = now_unix();
        Ok(identity
            .issuer_did
            .filter(|binding| binding.state == ServiceDidState::Active && binding.is_valid_at(now)))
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

    /// Generate the initial local ServiceDID for a stable ServiceID.
    pub async fn generate_local_service_did(
        &self,
        service_id: &str,
        label: Option<&str>,
    ) -> Result<DidSelfIdentity, ChainSdkError> {
        self.service_dids
            .create(service_id, label)
            .await
            .map_err(|error| {
                ChainSdkError::SignerUnavailable(format!("local ServiceDID generation: {error}"))
            })
    }

    /// Generate the initial local IssuerDID for a stable ServiceID.
    pub async fn generate_local_issuer_did(
        &self,
        service_id: &str,
        label: Option<&str>,
    ) -> Result<DidSelfIdentity, ChainSdkError> {
        self.issuer_dids
            .create(service_id, label)
            .await
            .map_err(|error| {
                ChainSdkError::SignerUnavailable(format!("local IssuerDID generation: {error}"))
            })
    }

    /// Rotate the local ServiceDID without changing the stable ServiceID.
    pub async fn rotate_local_service_did(
        &self,
        service_id: &str,
    ) -> Result<DidSelfIdentity, ChainSdkError> {
        self.service_dids.rotate(service_id).await.map_err(|error| {
            ChainSdkError::SignerUnavailable(format!("local ServiceDID rotation: {error}"))
        })
    }

    /// Rotate the local IssuerDID without changing the stable ServiceID.
    pub async fn rotate_local_issuer_did(
        &self,
        service_id: &str,
    ) -> Result<DidSelfIdentity, ChainSdkError> {
        self.issuer_dids.rotate(service_id).await.map_err(|error| {
            ChainSdkError::SignerUnavailable(format!("local IssuerDID rotation: {error}"))
        })
    }

    /// Explicitly adopt an existing ServiceDID key under a stable ServiceID.
    pub async fn adopt_local_service_did_key(
        &self,
        service_id: &str,
        key_id: &KeyId,
        label: Option<&str>,
    ) -> Result<DidSelfIdentity, ChainSdkError> {
        self.service_dids
            .adopt_key(service_id, key_id, label)
            .await
            .map_err(|error| {
                ChainSdkError::SignerUnavailable(format!("local ServiceDID adoption: {error}"))
            })
    }

    /// Explicitly adopt an existing IssuerDID key under a stable ServiceID.
    pub async fn adopt_local_issuer_did_key(
        &self,
        service_id: &str,
        key_id: &KeyId,
        label: Option<&str>,
    ) -> Result<DidSelfIdentity, ChainSdkError> {
        self.issuer_dids
            .adopt_key(service_id, key_id, label)
            .await
            .map_err(|error| {
                ChainSdkError::SignerUnavailable(format!("local IssuerDID adoption: {error}"))
            })
    }

    /// Read binding views through the wired did-sdk provider.
    pub async fn local_bindings(
        &self,
        self_id: &str,
    ) -> Result<Vec<SelfIdentityBindingView>, ChainSdkError> {
        self.service_dids
            .bindings(self_id)
            .await
            .map_err(crate::did_adapter::map_did_err)
    }

    /// Verify a local binding through the wired did-sdk provider.
    pub async fn local_verify_binding(
        &self,
        self_id: &str,
        did: &str,
        credential: &[u8],
    ) -> Result<SelfIdentityBindingVerification, ChainSdkError> {
        self.service_dids
            .verify_binding(self_id, did, credential)
            .await
            .map_err(crate::did_adapter::map_did_err)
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
        if identity.state != ServiceIdentityState::Active {
            return Ok(Vec::new());
        }
        let now = now_unix();
        let mut bindings: Vec<SelfIdentityBindingView> = identity
            .service_dids
            .into_iter()
            .filter(|binding| binding.state == ServiceDidState::Active && binding.is_valid_at(now))
            .map(to_binding_view)
            .collect();
        if let Some(issuer) = identity.issuer_did {
            if issuer.state == ServiceDidState::Active && issuer.is_valid_at(now) {
                bindings.push(to_binding_view(issuer));
            }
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
