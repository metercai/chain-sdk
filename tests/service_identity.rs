//! Service identity runtime, credential verification, and anchor service_id tests.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use async_trait::async_trait;
use chain_sdk::{
    ChainSdkError, SelfIdentityBinding, ServiceBindingVerification, ServiceDidBinding,
    ServiceDidRole, ServiceDidState, ServiceIdentity, ServiceIdentityManager,
    ServiceIdentityRegistry, ServiceIdentityState, ServiceKind,
};
use did_sdk::keyvault_core::crypto::account_id_to_ss58;
use did_sdk::keyvault_core::{KeyAlgorithm, KeyNamespace, KeyVault, MemoryKeystore};
use did_sdk::{SelfIdentityBindingProvider, SelfIdentityManager};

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

fn did_manager(namespace: KeyNamespace) -> Arc<SelfIdentityManager> {
    Arc::new(SelfIdentityManager::new(
        Arc::new(MemoryKeystore::new()),
        namespace,
        None,
    ))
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
        roles: vec!["service".into()],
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

    let mut expired = binding;
    expired.valid_until = Some(10);
    assert!(!expired.is_valid_at(11));
}

#[tokio::test]
async fn manager_reads_and_verifies_bindings() {
    let registry = TestRegistry {
        identity: identity("service:base"),
    };
    let manager = ServiceIdentityManager::new(
        did_manager(KeyNamespace::ServiceDid),
        did_manager(KeyNamespace::IssuerDid),
        Arc::new(registry),
    );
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
        did_manager(KeyNamespace::ServiceDid),
        did_manager(KeyNamespace::IssuerDid),
        Arc::new(registry),
    );
    let service = manager
        .generate_local_service_did(Some("service"))
        .await
        .unwrap();
    let issuer = manager
        .generate_local_issuer_did(Some("issuer"))
        .await
        .unwrap();
    assert!(service.active_did.starts_with("did:key:"));
    assert!(issuer.active_did.starts_with("did:key:"));
    assert_ne!(service.active_did, issuer.active_did);
}
