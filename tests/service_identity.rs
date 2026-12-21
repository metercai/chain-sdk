//! Service identity runtime, credential verification, and anchor service_id tests.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use async_trait::async_trait;
use chain_sdk::{
    AttestedService, ChainSdkError, LocalServiceIdentity, SelfIdentityBinding,
    ServiceBindingVerification, ServiceDidBinding, ServiceDidRole, ServiceDidState,
    ServiceIdentity, ServiceIdentityManager, ServiceIdentityRegistry, ServiceIdentityState,
    ServiceKind,
};
use did_sdk::keyvault_core::crypto::account_id_to_ss58;
use did_sdk::keyvault_core::{KeyAlgorithm, KeyNamespace, KeyVault, MemoryKeystore};
use did_sdk::{
    FileSelfIdentityStateStore, MemorySelfIdentityStateStore, SelfIdentityBindingProvider,
    SelfIdentityManager,
};

struct TestRegistry {
    identity: ServiceIdentity,
}

#[async_trait]
impl ServiceIdentityRegistry for TestRegistry {
    async fn service_identity(&self, service_id: &str) -> Result<ServiceIdentity, ChainSdkError> {
        if service_id == self.identity.service_id {
            Ok(self.identity.clone())
        } else {
            Err(ChainSdkError::ServiceIdentityNotFound(
                service_id.to_string(),
            ))
        }
    }

    async fn service_identity_attested(
        &self,
        _service_id: &str,
        _nonce: &str,
    ) -> Result<AttestedService, ChainSdkError> {
        Err(ChainSdkError::Unsupported(
            "test registry does not provide attestations".into(),
        ))
    }

    async fn service_identity_for_verification(
        &self,
        service_id: &str,
    ) -> Result<ServiceIdentity, ChainSdkError> {
        self.service_identity(service_id).await
    }

    async fn verify_delegation(
        &self,
        _credential: &[u8],
    ) -> Result<ServiceBindingVerification, ChainSdkError> {
        Ok(ServiceBindingVerification {
            valid: true,
            reason: None,
        })
    }
}

async fn did_manager(namespace: KeyNamespace) -> Arc<SelfIdentityManager> {
    Arc::new(
        SelfIdentityManager::open(
            Arc::new(MemoryKeystore::new()),
            namespace,
            None,
            Arc::new(MemorySelfIdentityStateStore::new()),
        )
        .await
        .unwrap(),
    )
}

fn identity(service_id: &str) -> ServiceIdentity {
    ServiceIdentity {
        service_id: service_id.to_string(),
        service_kind: ServiceKind::BaseGateway,
        service_dids: vec![ServiceDidBinding {
            service_id: service_id.to_string(),
            did: "did:key:service".into(),
            role: ServiceDidRole::Service,
            state: ServiceDidState::Active,
            authority: "authority".into(),
            epoch: 1,
            valid_from: 0,
            valid_until: None,
        }],
        issuer_did: Some(ServiceDidBinding {
            service_id: service_id.to_string(),
            did: "did:key:issuer".into(),
            role: ServiceDidRole::Issuer,
            state: ServiceDidState::Active,
            authority: "authority".into(),
            epoch: 1,
            valid_from: 0,
            valid_until: None,
        }),
        state: ServiceIdentityState::Active,
    }
}

async fn signed_binding(service_id: &str) -> SelfIdentityBinding {
    signed_binding_with_roles(service_id, vec!["service".into()]).await
}

async fn signed_binding_with_roles(service_id: &str, roles: Vec<String>) -> SelfIdentityBinding {
    let vault = MemoryKeystore::new();
    let key = vault
        .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
        .await
        .unwrap();
    let public = vault.public_key(&key).await.unwrap();
    let did_sdk::keyvault_core::PublicKey::Sr25519(public) = public else {
        panic!("expected sr25519");
    };
    let authority = account_id_to_ss58(&public, 42);
    let mut binding = SelfIdentityBinding {
        version: 1,
        binding_id: "binding-1".into(),
        service_id: service_id.into(),
        subject_did: "did:key:service".into(),
        subject_kind: "service_did".into(),
        roles,
        scope_kind: "system".into(),
        scope_id: service_id.into(),
        authority_kind: "chain_account".into(),
        authority,
        issued_at: 1,
        valid_from: 0,
        valid_until: None,
        epoch: 1,
        signature: String::new(),
    };
    let preimage = binding.canonical_preimage();
    let signature = vault.sign(&key, preimage.as_bytes()).await.unwrap();
    binding.signature = hex::encode(signature.0);
    binding
}

#[tokio::test]
async fn credential_signature_and_time_validation() {
    let binding = signed_binding("service:base").await;
    assert!(binding.verify_signature().is_ok());
    assert!(binding.is_valid_at(1));
    assert!(binding.is_valid_at(1_000_000));

    let mut tampered = binding.clone();
    tampered.service_id = "service:other".into();
    assert!(tampered.verify_signature().is_err());

    let mut ambiguous_roles = binding.clone();
    ambiguous_roles.roles = vec!["service,bad".into()];
    assert!(ambiguous_roles.verify_signature().is_err());

    let mut injected_field = binding.clone();
    injected_field.scope_id = "scope\nextra".into();
    assert!(injected_field.verify_signature().is_err());

    let mut expired = binding;
    expired.valid_until = Some(10);
    assert!(!expired.is_valid_at(11));

    assert!(
        signed_binding_with_roles("service:base", Vec::new())
            .await
            .verify_signature()
            .is_ok()
    );
}

#[tokio::test]
async fn manager_reads_and_verifies_bindings() {
    let registry = TestRegistry {
        identity: identity("service:base"),
    };
    let manager = ServiceIdentityManager::new(
        did_manager(KeyNamespace::ServiceDid).await,
        did_manager(KeyNamespace::IssuerDid).await,
        Arc::new(registry),
    )
    .unwrap();
    let service = manager.service_identity("service:base").await.unwrap();
    assert_eq!(service.service_id, "service:base");
    assert_eq!(
        manager
            .active_service_dids("service:base")
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        manager
            .issuer_did("service:base")
            .await
            .unwrap()
            .unwrap()
            .did,
        "did:key:issuer"
    );

    let binding = signed_binding("service:base").await;
    let bytes = serde_json::to_vec(&binding).unwrap();
    assert!(
        manager
            .verify_service_binding("service:base", "did:key:service", &bytes)
            .await
            .unwrap()
            .valid
    );
    assert!(matches!(
        manager
            .verify_service_binding("service:base", "did:key:other", &bytes)
            .await,
        Err(ChainSdkError::ServiceIdentityBindingInvalid(_))
    ));
    assert!(
        manager
            .bindings("service:base")
            .await
            .unwrap()
            .iter()
            .any(|binding| binding.role == "issuer")
    );
    assert!(
        manager
            .verify_binding("service:base", "did:key:service", &bytes)
            .await
            .unwrap()
            .valid
    );
}

#[tokio::test]
async fn manager_generates_local_service_and_issuer_dids() {
    let registry = TestRegistry {
        identity: identity("service:base"),
    };
    let manager = ServiceIdentityManager::new(
        did_manager(KeyNamespace::ServiceDid).await,
        did_manager(KeyNamespace::IssuerDid).await,
        Arc::new(registry),
    )
    .unwrap();
    let service = manager
        .generate_local_service_did("service:base", Some("service"))
        .await
        .unwrap();
    let issuer = manager
        .generate_local_issuer_did("service:base", Some("issuer"))
        .await
        .unwrap();
    assert!(service.active_did.starts_with("did:key:"));
    assert!(issuer.active_did.starts_with("did:key:"));
    assert_ne!(service.active_did, issuer.active_did);
    assert_eq!(service.self_id, "service:base");
    assert_eq!(issuer.self_id, "service:base");
    let rotated = manager
        .rotate_local_service_did("service:base")
        .await
        .unwrap();
    assert_eq!(rotated.self_id, "service:base");
    assert_ne!(rotated.active_did, service.active_did);
}

#[tokio::test]
async fn local_generation_requires_a_non_empty_service_id() {
    let registry = TestRegistry {
        identity: identity("service:base"),
    };
    let manager = ServiceIdentityManager::new(
        did_manager(KeyNamespace::ServiceDid).await,
        did_manager(KeyNamespace::IssuerDid).await,
        Arc::new(registry),
    )
    .unwrap();
    let error = manager
        .generate_local_service_did("", Some("service"))
        .await
        .unwrap_err();
    assert!(
        matches!(error, chain_sdk::ChainSdkError::SignerUnavailable(_)),
        "empty ServiceID must not fall back to a DID-derived identity: {error:?}"
    );
}

#[tokio::test]
async fn expired_or_inactive_service_bindings_are_not_active() {
    let mut expired = identity("service:base");
    expired.service_dids[0].valid_until = Some(1);
    expired.issuer_did.as_mut().unwrap().valid_until = Some(1);
    let registry = TestRegistry { identity: expired };
    let manager = ServiceIdentityManager::new(
        did_manager(KeyNamespace::ServiceDid).await,
        did_manager(KeyNamespace::IssuerDid).await,
        Arc::new(registry),
    )
    .unwrap();
    assert!(
        manager
            .active_service_dids("service:base")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(manager.issuer_did("service:base").await.unwrap().is_none());
    assert!(manager.bindings("service:base").await.unwrap().is_empty());

    let mut revoked = identity("service:base");
    revoked.state = ServiceIdentityState::Revoked;
    let registry = TestRegistry { identity: revoked };
    let manager = ServiceIdentityManager::new(
        did_manager(KeyNamespace::ServiceDid).await,
        did_manager(KeyNamespace::IssuerDid).await,
        Arc::new(registry),
    )
    .unwrap();
    assert!(
        manager
            .active_service_dids("service:base")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(manager.issuer_did("service:base").await.unwrap().is_none());
    assert!(manager.bindings("service:base").await.unwrap().is_empty());
}

#[tokio::test]
async fn local_identity_helper_requires_explicit_adoption_and_persists_state() {
    let dir = tempfile::tempdir().unwrap();
    let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
    let existing = vault
        .generate(KeyNamespace::ServiceDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let service_path = dir.path().join("service-state.json");
    let issuer_path = dir.path().join("issuer-state.json");
    let helper = LocalServiceIdentity::open(
        Arc::clone(&vault),
        Arc::new(FileSelfIdentityStateStore::new(&service_path)),
        Arc::new(FileSelfIdentityStateStore::new(&issuer_path)),
    )
    .await
    .unwrap();

    assert!(helper.list_service_dids().await.unwrap().is_empty());
    let service = helper
        .adopt_service_did_key("service:base", &existing, None)
        .await
        .unwrap();
    assert_eq!(service.self_id, "service:base");
    assert!(helper.list_issuer_dids().await.unwrap().is_empty());
    assert_eq!(
        helper
            .find_active_service_did(&existing.0)
            .await
            .unwrap()
            .unwrap()
            .key_id,
        existing
    );
    drop(helper);

    let reopened = LocalServiceIdentity::open(
        vault,
        Arc::new(FileSelfIdentityStateStore::new(&service_path)),
        Arc::new(FileSelfIdentityStateStore::new(&issuer_path)),
    )
    .await
    .unwrap();
    assert_eq!(reopened.list_service_dids().await.unwrap().len(), 1);
    assert!(
        reopened
            .find_active_service_did(&existing.0)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn service_manager_factory_wires_the_binding_provider() {
    let registry = TestRegistry {
        identity: identity("service:base"),
    };
    let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
    let manager = ServiceIdentityManager::from_vault(
        vault,
        Arc::new(MemorySelfIdentityStateStore::new()),
        Arc::new(MemorySelfIdentityStateStore::new()),
        Arc::new(registry),
    )
    .await
    .unwrap();
    let bindings = manager.local_bindings("service:base").await.unwrap();
    assert!(bindings.iter().any(|binding| binding.role == "service"));
    assert!(bindings.iter().any(|binding| binding.role == "issuer"));
    let binding = signed_binding("service:base").await;
    let bytes = serde_json::to_vec(&binding).unwrap();
    let verification = manager
        .local_verify_binding("service:base", "did:key:service", &bytes)
        .await
        .unwrap();
    assert!(verification.valid);
}
