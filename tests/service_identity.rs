//! Service identity (`did:web` ServiceID) model, verification, and stateless signer tests.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use async_trait::async_trait;
use chain_sdk::{
    AnchorProof, AttestedService, AttestedServiceHostBinding, ChainSdkError, DidDocument, HostRef,
    ServiceBindingVerification, ServiceDidWebResolver, ServiceHostBindingEvidence, ServiceIdentity,
    ServiceIdentityRegistry, ServiceIdentityState, ServiceKind, ServiceRole, ServiceRoleBinding,
    ServiceRoleBindingState, ServiceSigner, VerificationMethod, validate_service_id,
    validate_service_role_scope, validate_verification_method, verify_service_did_web_method,
    verify_service_role_binding, verify_service_role_signature,
};
use did_sdk::AnchorProofRoots;
use did_sdk::keyvault_core::crypto::ed25519::sign_with_seed;
use did_sdk::keyvault_core::crypto::ed25519_dalek::SigningKey;
use did_sdk::keyvault_core::crypto::encode_did_key;
use did_sdk::keyvault_core::{
    KeyAlgorithm, KeyId, KeyNamespace, KeyVault, MemoryKeystore, PublicKey,
};

const SERVICE_ID: &str = "did:web:gateway.example.com";
const ISSUER_MAIL: &str = "did:web:gateway.example.com#issuer-mail";
const ISSUER_MAIL_2: &str = "did:web:gateway.example.com#issuer-mail-2";
const SERVICE_METHOD: &str = "did:web:gateway.example.com#service";

const ATTESTATION_ROOT_SEED: [u8; 32] = [0x77; 32];

fn attestation_root() -> String {
    let key = SigningKey::from_bytes(&ATTESTATION_ROOT_SEED);
    encode_did_key(&key.verifying_key().to_bytes())
}

fn attestation_roots() -> AnchorProofRoots {
    AnchorProofRoots::from_dids([attestation_root()]).unwrap()
}

fn executing_host() -> HostRef {
    let key = SigningKey::from_bytes(&[0x42; 32]);
    HostRef {
        host_id: encode_did_key(&key.verifying_key().to_bytes()),
        host_key_binding_hash:
            "blake2b:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
    }
}

fn service_attestation(identity: &ServiceIdentity, nonce: &str) -> AttestedService {
    let service_json = serde_json::to_string(identity).unwrap();
    let attested_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let input = format!("ServiceAttestation-v1\n{nonce}\n{attested_at}\n{service_json}");
    AttestedService {
        service_json,
        proof: AnchorProof {
            version: 1,
            nonce: nonce.to_string(),
            attested_at,
            signer: attestation_root(),
            signature: hex::encode(sign_with_seed(&ATTESTATION_ROOT_SEED, input.as_bytes())),
        },
    }
}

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
        service_id: &str,
        nonce: &str,
    ) -> Result<AttestedService, ChainSdkError> {
        if service_id != self.identity.service_id {
            return Err(ChainSdkError::ServiceIdentityNotFound(
                service_id.to_string(),
            ));
        }
        Ok(service_attestation(&self.identity, nonce))
    }

    async fn service_host_binding_attested(
        &self,
        service_id: &str,
        host_id: &str,
        nonce: &str,
    ) -> Result<Option<AttestedServiceHostBinding>, ChainSdkError> {
        if service_id != self.identity.service_id || host_id != executing_host().host_id {
            return Ok(None);
        }
        let evidence = ServiceHostBindingEvidence {
            service_id: service_id.to_string(),
            host_id: host_id.to_string(),
            host_key_binding_hash: executing_host().host_key_binding_hash,
            binding_hash:
                "blake2b:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            valid_until: None,
        };
        let binding_json = serde_json::to_string(&evidence).unwrap();
        let attested_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let input =
            format!("ServiceHostBindingAttestation-v1\n{nonce}\n{attested_at}\n{binding_json}");
        Ok(Some(AttestedServiceHostBinding {
            binding_json,
            proof: AnchorProof {
                version: 1,
                nonce: nonce.to_string(),
                attested_at,
                signer: attestation_root(),
                signature: hex::encode(sign_with_seed(&ATTESTATION_ROOT_SEED, input.as_bytes())),
            },
        }))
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
        _anchor_proof_roots: &AnchorProofRoots,
    ) -> Result<ServiceBindingVerification, ChainSdkError> {
        Ok(ServiceBindingVerification {
            valid: true,
            reason: None,
        })
    }
}

struct TestResolver {
    document: DidDocument,
}

#[async_trait]
impl ServiceDidWebResolver for TestResolver {
    async fn resolve_service_document(
        &self,
        service_id: &str,
    ) -> Result<DidDocument, ChainSdkError> {
        if service_id == self.document.id {
            Ok(self.document.clone())
        } else {
            Err(ChainSdkError::ServiceIdentityNotFound(service_id.into()))
        }
    }
}

fn binding(
    verification_method: &str,
    role: ServiceRole,
    scope: Option<&str>,
    state: ServiceRoleBindingState,
    valid_until: Option<u64>,
) -> ServiceRoleBinding {
    ServiceRoleBinding {
        verification_method: verification_method.to_string(),
        role,
        scope: scope.map(str::to_string),
        state,
        authority: "authority".into(),
        epoch: 1,
        valid_from: 0,
        valid_until,
    }
}

fn identity(bindings: Vec<ServiceRoleBinding>) -> ServiceIdentity {
    ServiceIdentity {
        service_id: SERVICE_ID.into(),
        service_name: None,
        service_kind: ServiceKind::BaseGateway,
        role_bindings: bindings,
        state: ServiceIdentityState::Active,
    }
}

fn default_identity() -> ServiceIdentity {
    identity(vec![
        binding(
            SERVICE_METHOD,
            ServiceRole::Service,
            None,
            ServiceRoleBindingState::Active,
            None,
        ),
        binding(
            ISSUER_MAIL,
            ServiceRole::Issuer,
            Some("mail"),
            ServiceRoleBindingState::Active,
            None,
        ),
    ])
}

async fn generate_key(vault: &MemoryKeystore) -> (KeyId, [u8; 32]) {
    let key = vault
        .generate(KeyNamespace::ServiceDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let PublicKey::Ed25519(public) = vault.public_key(&key).await.unwrap() else {
        panic!("expected ed25519");
    };
    (key, public)
}

fn method(service_id: &str, fragment: &str, public: [u8; 32]) -> VerificationMethod {
    let did_key = encode_did_key(&public);
    VerificationMethod {
        id: format!("{service_id}#{fragment}"),
        controller: service_id.into(),
        public_key_bytes: did_key
            .strip_prefix("did:key:")
            .map(|encoded| {
                did_sdk::did::decode_multibase_key(encoded)
                    .unwrap()
                    .to_vec()
            })
            .unwrap(),
    }
}

fn document(service_id: &str, methods: Vec<VerificationMethod>) -> DidDocument {
    DidDocument {
        id: service_id.into(),
        verification_methods: methods,
        authentication: vec![format!("{service_id}#service")],
        assertion_method: vec![
            format!("{service_id}#issuer-mail"),
            format!("{service_id}#issuer-mail-2"),
        ],
    }
}

#[test]
fn service_id_must_be_a_canonical_bare_did_web() {
    assert!(validate_service_id("did:web:gateway.example.com").is_ok());
    assert!(validate_service_id("did:web:gateway.example.com:tenant").is_ok());
    for invalid in [
        "service:base",
        "did:web:gateway.example.com#service",
        "did:web:gateway.example.com?x=1",
        "did:web:Gateway.example.com",
        "did:web:localhost",
        "did:web:127.0.0.1",
        "did:web:10.0.0.1",
        "did:web:gateway.example.com:",
    ] {
        assert!(
            validate_service_id(invalid).is_err(),
            "{invalid} must be rejected"
        );
    }
}

#[test]
fn verification_method_must_belong_to_the_service_id_and_have_a_fragment() {
    assert!(validate_verification_method(SERVICE_ID, ISSUER_MAIL).is_ok());
    assert!(validate_verification_method(SERVICE_ID, SERVICE_ID).is_err());
    assert!(
        validate_verification_method(SERVICE_ID, "did:web:other.example.com#issuer-mail").is_err()
    );
    assert!(validate_verification_method(SERVICE_ID, "did:web:gateway.example.com#").is_err());
}

#[test]
fn role_scope_consistency_is_enforced() {
    assert!(validate_service_role_scope(ServiceRole::Service, None).is_ok());
    assert!(validate_service_role_scope(ServiceRole::Service, Some("mail")).is_err());
    assert!(validate_service_role_scope(ServiceRole::Issuer, Some("mail")).is_ok());
    assert!(validate_service_role_scope(ServiceRole::Issuer, Some("mail")).is_ok());
    assert!(validate_service_role_scope(ServiceRole::Issuer, None).is_err());
    assert!(validate_service_role_scope(ServiceRole::Issuer, Some("")).is_err());
}

#[test]
fn did_document_relationship_and_controller_validation() {
    let public = [7u8; 32];
    let doc = document(
        SERVICE_ID,
        vec![
            method(SERVICE_ID, "service", public),
            method(SERVICE_ID, "issuer-mail", public),
        ],
    );
    assert!(
        verify_service_did_web_method(&doc, SERVICE_ID, SERVICE_METHOD, ServiceRole::Service)
            .is_ok()
    );
    assert!(
        verify_service_did_web_method(&doc, SERVICE_ID, ISSUER_MAIL, ServiceRole::Issuer).is_ok()
    );

    // A service method must not be authorized via assertionMethod, and vice versa.
    assert!(
        verify_service_did_web_method(&doc, SERVICE_ID, ISSUER_MAIL, ServiceRole::Service).is_err()
    );
    assert!(
        verify_service_did_web_method(&doc, SERVICE_ID, SERVICE_METHOD, ServiceRole::Issuer)
            .is_err()
    );
    // Missing method.
    assert!(
        verify_service_did_web_method(&doc, SERVICE_ID, ISSUER_MAIL_2, ServiceRole::Issuer)
            .is_err()
    );
    // Controller mismatch.
    let mut wrong_controller = doc.clone();
    wrong_controller.verification_methods[0].controller = "did:web:other.example.com".into();
    assert!(
        verify_service_did_web_method(
            &wrong_controller,
            SERVICE_ID,
            SERVICE_METHOD,
            ServiceRole::Service
        )
        .is_err()
    );
    // Document id mismatch.
    let mut wrong_id = doc.clone();
    wrong_id.id = "did:web:other.example.com".into();
    assert!(
        verify_service_did_web_method(&wrong_id, SERVICE_ID, SERVICE_METHOD, ServiceRole::Service)
            .is_err()
    );
}

#[test]
fn role_binding_requires_active_state_validity_role_and_scope() {
    let public = [7u8; 32];
    let doc = document(
        SERVICE_ID,
        vec![
            method(SERVICE_ID, "service", public),
            method(SERVICE_ID, "issuer-mail", public),
        ],
    );
    let identity = default_identity();
    assert!(
        verify_service_role_binding(
            &identity,
            &doc,
            SERVICE_METHOD,
            ServiceRole::Service,
            None,
            10
        )
        .is_ok()
    );
    assert!(
        verify_service_role_binding(
            &identity,
            &doc,
            ISSUER_MAIL,
            ServiceRole::Issuer,
            Some("mail"),
            10
        )
        .is_ok()
    );

    // Wrong scope / role.
    assert!(
        verify_service_role_binding(
            &identity,
            &doc,
            ISSUER_MAIL,
            ServiceRole::Issuer,
            Some("platform:acme"),
            10
        )
        .is_err()
    );
    assert!(
        verify_service_role_binding(&identity, &doc, ISSUER_MAIL, ServiceRole::Issuer, None, 10)
            .is_err()
    );

    // Revoked / expired binding.
    let mut revoked = default_identity();
    revoked.role_bindings[1].state = ServiceRoleBindingState::Revoked;
    assert!(
        verify_service_role_binding(
            &revoked,
            &doc,
            ISSUER_MAIL,
            ServiceRole::Issuer,
            Some("mail"),
            10
        )
        .is_err()
    );
    let mut expired = default_identity();
    expired.role_bindings[1].valid_until = Some(5);
    assert!(
        verify_service_role_binding(
            &expired,
            &doc,
            ISSUER_MAIL,
            ServiceRole::Issuer,
            Some("mail"),
            10
        )
        .is_err()
    );
    assert!(
        verify_service_role_binding(
            &expired,
            &doc,
            ISSUER_MAIL,
            ServiceRole::Issuer,
            Some("mail"),
            5
        )
        .is_ok()
    );

    // Suspended service identity.
    let mut suspended = default_identity();
    suspended.state = ServiceIdentityState::Suspended;
    assert!(suspended.active_role_bindings(10).is_empty());
    assert!(
        verify_service_role_binding(
            &suspended,
            &doc,
            ISSUER_MAIL,
            ServiceRole::Issuer,
            Some("mail"),
            10
        )
        .is_err()
    );
}

#[tokio::test]
async fn signature_verification_and_stateless_signer() {
    let vault = MemoryKeystore::new();
    let (key, public) = generate_key(&vault).await;
    let doc = document(SERVICE_ID, vec![method(SERVICE_ID, "issuer-mail", public)]);
    let registry = TestRegistry {
        identity: default_identity(),
    };
    let resolver = TestResolver {
        document: doc.clone(),
    };
    let signer = ServiceSigner::new(
        SERVICE_ID,
        key.clone(),
        ISSUER_MAIL,
        ServiceRole::Issuer,
        Some("mail".into()),
    )
    .unwrap()
    .with_trust_roots(attestation_roots())
    .with_expected_authority("authority")
    .with_min_epoch(1)
    .with_host_ref(executing_host());
    let payload = b"issue:mail";
    let signature = signer
        .sign(&vault, &registry, &resolver, payload)
        .await
        .unwrap();
    let verified = verify_service_role_signature(
        &registry.identity,
        &doc,
        ISSUER_MAIL,
        ServiceRole::Issuer,
        Some("mail"),
        10,
        payload,
        &signature.0,
    )
    .unwrap();
    assert_eq!(verified.verification_method, ISSUER_MAIL);

    // Wrong payload and wrong key both fail closed.
    assert!(
        verify_service_role_signature(
            &registry.identity,
            &doc,
            ISSUER_MAIL,
            ServiceRole::Issuer,
            Some("mail"),
            10,
            b"other",
            &signature.0,
        )
        .is_err()
    );
    let mut wrong_document = doc.clone();
    wrong_document.verification_methods[0].public_key_bytes = vec![9u8; 32];
    assert!(
        verify_service_role_signature(
            &registry.identity,
            &wrong_document,
            ISSUER_MAIL,
            ServiceRole::Issuer,
            Some("mail"),
            10,
            payload,
            &signature.0,
        )
        .is_err()
    );

    // Signing stops once the binding is revoked.
    let mut revoked = default_identity();
    revoked.role_bindings[1].state = ServiceRoleBindingState::Revoked;
    let revoked_registry = TestRegistry { identity: revoked };
    assert!(
        signer
            .sign(&vault, &revoked_registry, &resolver, payload)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn key_rotation_uses_a_new_method_and_overlapping_active_bindings() {
    let vault = MemoryKeystore::new();
    let (key1, public1) = generate_key(&vault).await;
    let (key2, public2) = generate_key(&vault).await;
    let doc = document(
        SERVICE_ID,
        vec![
            method(SERVICE_ID, "issuer-mail", public1),
            method(SERVICE_ID, "issuer-mail-2", public2),
        ],
    );
    let identity = identity(vec![
        binding(
            ISSUER_MAIL,
            ServiceRole::Issuer,
            Some("mail"),
            ServiceRoleBindingState::Active,
            None,
        ),
        binding(
            ISSUER_MAIL_2,
            ServiceRole::Issuer,
            Some("mail"),
            ServiceRoleBindingState::Active,
            None,
        ),
    ]);
    // Both old and new bindings are active during the overlap.
    assert_eq!(identity.active_role_bindings(10).len(), 2);
    let registry = TestRegistry {
        identity: identity.clone(),
    };
    let resolver = TestResolver {
        document: doc.clone(),
    };
    let signer1 = ServiceSigner::new(
        SERVICE_ID,
        key1,
        ISSUER_MAIL,
        ServiceRole::Issuer,
        Some("mail".into()),
    )
    .unwrap()
    .with_trust_roots(attestation_roots())
    .with_expected_authority("authority")
    .with_min_epoch(1)
    .with_host_ref(executing_host());
    let signer2 = ServiceSigner::new(
        SERVICE_ID,
        key2,
        ISSUER_MAIL_2,
        ServiceRole::Issuer,
        Some("mail".into()),
    )
    .unwrap()
    .with_trust_roots(attestation_roots())
    .with_expected_authority("authority")
    .with_min_epoch(1)
    .with_host_ref(executing_host());
    let signature1 = signer1
        .sign(&vault, &registry, &resolver, b"roll")
        .await
        .unwrap();
    let signature2 = signer2
        .sign(&vault, &registry, &resolver, b"roll")
        .await
        .unwrap();
    assert_ne!(signature1.0, signature2.0);

    // After the overlap the old binding is revoked; only the new method is accepted.
    let mut rotated = identity;
    rotated.role_bindings[0].state = ServiceRoleBindingState::Revoked;
    let rotated_registry = TestRegistry { identity: rotated };
    assert!(
        signer1
            .sign(&vault, &rotated_registry, &resolver, b"roll")
            .await
            .is_err()
    );
    assert!(
        signer2
            .sign(&vault, &rotated_registry, &resolver, b"roll")
            .await
            .is_ok()
    );
    assert!(
        verify_service_role_signature(
            &rotated_registry.identity,
            &doc,
            ISSUER_MAIL,
            ServiceRole::Issuer,
            Some("mail"),
            10,
            b"roll",
            &signature1.0,
        )
        .is_err()
    );
}

#[test]
fn service_signer_shape_validation() {
    assert!(
        ServiceSigner::new(
            SERVICE_ID,
            KeyId("service-did/key-1".into()),
            ISSUER_MAIL,
            ServiceRole::Issuer,
            Some("mail".into())
        )
        .is_ok()
    );
    assert!(
        ServiceSigner::new(
            "service:base",
            KeyId("service-did/key-1".into()),
            "did:web:gateway.example.com#issuer-mail",
            ServiceRole::Issuer,
            Some("mail".into())
        )
        .is_err()
    );
    assert!(
        ServiceSigner::new(
            SERVICE_ID,
            KeyId("service-did/key-1".into()),
            "did:web:gateway.example.com#issuer-mail",
            ServiceRole::Service,
            Some("mail".into())
        )
        .is_err()
    );
}

#[tokio::test]
async fn service_signer_without_trust_roots_fails_closed() {
    let vault = MemoryKeystore::new();
    let (key, public) = generate_key(&vault).await;
    let doc = document(SERVICE_ID, vec![method(SERVICE_ID, "issuer-mail", public)]);
    let registry = TestRegistry {
        identity: default_identity(),
    };
    let resolver = TestResolver { document: doc };
    let signer = ServiceSigner::new(
        SERVICE_ID,
        key,
        ISSUER_MAIL,
        ServiceRole::Issuer,
        Some("mail".into()),
    )
    .unwrap();
    let error = signer
        .sign(&vault, &registry, &resolver, b"issue:mail")
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::ConfigError(_)));
}

#[tokio::test]
async fn service_signer_rejects_wrong_authority_and_epoch() {
    let vault = MemoryKeystore::new();
    let (key, public) = generate_key(&vault).await;
    let doc = document(SERVICE_ID, vec![method(SERVICE_ID, "issuer-mail", public)]);
    let registry = TestRegistry {
        identity: default_identity(),
    };
    let resolver = TestResolver { document: doc };
    let base = ServiceSigner::new(
        SERVICE_ID,
        key,
        ISSUER_MAIL,
        ServiceRole::Issuer,
        Some("mail".into()),
    )
    .unwrap()
    .with_trust_roots(attestation_roots())
    .with_host_ref(executing_host());

    assert!(
        base.clone()
            .with_expected_authority("wrong-authority")
            .with_min_epoch(1)
            .sign(&vault, &registry, &resolver, b"issue:mail")
            .await
            .is_err()
    );
    assert!(
        base.clone()
            .with_expected_authority("authority")
            .with_min_epoch(2)
            .sign(&vault, &registry, &resolver, b"issue:mail")
            .await
            .is_err()
    );
    assert!(
        base.with_expected_authority("authority")
            .with_min_epoch(1)
            .sign(&vault, &registry, &resolver, b"issue:mail")
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn service_signer_requires_active_host_binding_for_executing_host() {
    let vault = MemoryKeystore::new();
    let (key, public) = generate_key(&vault).await;
    let doc = document(SERVICE_ID, vec![method(SERVICE_ID, "issuer-mail", public)]);
    let registry = TestRegistry {
        identity: default_identity(),
    };
    let resolver = TestResolver { document: doc };
    let signer = ServiceSigner::new(
        SERVICE_ID,
        key,
        ISSUER_MAIL,
        ServiceRole::Issuer,
        Some("mail".into()),
    )
    .unwrap()
    .with_trust_roots(attestation_roots())
    .with_expected_authority("authority")
    .with_min_epoch(1);

    // The configured HostRef is mandatory and must match the attested active binding.
    assert!(
        signer
            .clone()
            .sign(&vault, &registry, &resolver, b"issue:mail")
            .await
            .is_err()
    );
    let other_key = SigningKey::from_bytes(&[0x43; 32]);
    assert!(
        signer
            .clone()
            .with_host_ref(HostRef {
                host_id: encode_did_key(&other_key.verifying_key().to_bytes()),
                host_key_binding_hash: executing_host().host_key_binding_hash,
            })
            .sign(&vault, &registry, &resolver, b"issue:mail")
            .await
            .is_err()
    );
    assert!(
        signer
            .with_host_ref(executing_host())
            .sign(&vault, &registry, &resolver, b"issue:mail")
            .await
            .is_ok()
    );
}
