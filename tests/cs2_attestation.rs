//! CS-2: attested participant and service-identity reads.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use chain_sdk::config::{
    ChainSdkConfig, ChainSdkMode, DidConfig, ParticipantConfig, SdkRole,
    build_centralized_chain_sdk,
};
use chain_sdk::did_sdk::host::proof::payload_hash;
use chain_sdk::did_sdk::host::{HOST_EXECUTION_PROOF_PROFILE, HostExecutionProof};
use chain_sdk::did_sdk::{SERVICE_IDENTITY_BINDING_ISSUE_PURPOSE, ServiceIdentityBindingClaims};
use chain_sdk::{
    BusinessType, ChainRole, ChainSdk, ChainSdkError, ParticipantRecord, ServiceIdentity,
    ServiceIdentityRegistry, ServiceIdentityState, ServiceKind, ServiceRole, ServiceRoleBinding,
    ServiceRoleBindingState,
};
use did_sdk::crypto::ed25519::public_key_from_seed;
use did_sdk::keyvault_core::crypto::{account_id_to_ss58, ed25519, encode_did_key};
use did_sdk::keyvault_core::{
    KeyAlgorithm, KeyId, KeyNamespace, KeyVault, MemoryKeystore, PublicKey,
};
use serde_json::{Map, Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn temp_vc_path() -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    std::env::temp_dir().join(format!("chain-sdk-cs2-vc-{}-{seq}", std::process::id()))
}

fn config(server: &MockServer, trust_root: Option<String>) -> ChainSdkConfig {
    ChainSdkConfig {
        mode: ChainSdkMode::Centralized,
        role: SdkRole::Verifier,
        participant: ParticipantConfig {
            controller_did: "did:web:verifier.example.com".into(),
        },
        did: DidConfig {
            vc_storage_path: temp_vc_path(),
        },
        centralized_endpoint: server.uri(),
        attestation_trust_root: trust_root,
        ..Default::default()
    }
}

fn signer_did(seed: &[u8; 32]) -> String {
    encode_did_key(&public_key_from_seed(seed))
}

fn participant_record() -> ParticipantRecord {
    ParticipantRecord {
        participant_id: 4,
        controller_did: "did:web:mail.example.com:issuer".into(),
        operator: "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY".into(),
        chain_role: ChainRole::Issuer,
        business_types: vec![BusinessType::EmailBinding],
        authorized_domains: vec!["mail.example.com".into()],
        active: true,
    }
}

fn service_identity(authority: &str) -> ServiceIdentity {
    ServiceIdentity {
        service_id: "did:web:service.example.com".into(),
        service_kind: ServiceKind::BaseGateway,
        role_bindings: vec![ServiceRoleBinding {
            verification_method: "did:web:service.example.com#service".into(),
            role: ServiceRole::Service,
            scope: None,
            state: ServiceRoleBindingState::Active,
            authority: authority.to_string(),
            epoch: 1,
            valid_from: 1,
            valid_until: None,
        }],
        state: ServiceIdentityState::Active,
    }
}

async fn signed_service_identity_binding(
    vault: &MemoryKeystore,
    authority_key: &KeyId,
    authority: &str,
    service_id: &str,
    verification_method: &str,
    authority_host_key: &KeyId,
) -> chain_sdk::did_sdk::ServiceIdentityBinding {
    let PublicKey::Ed25519(host_public) = vault.public_key(authority_host_key).await.unwrap()
    else {
        panic!("expected ed25519 host key");
    };
    let host_did = encode_did_key(&host_public);
    let host_id = format!("host_{}", "1".repeat(64));
    let host_key_binding_hash = format!("blake2b:{}", "2".repeat(64));
    let claims = ServiceIdentityBindingClaims {
        binding_id: "binding-1".into(),
        service_id: service_id.into(),
        verification_method: verification_method.into(),
        role: "service".into(),
        scope: None,
        authority_kind: "chain_account".into(),
        authority: authority.into(),
        issued_at: 1,
        valid_from: 1,
        valid_until: None,
        epoch: 1,
        issuer_host: chain_sdk::HostRef {
            host_id: host_id.clone(),
            host_did: host_did.clone(),
            host_key_binding_hash: host_key_binding_hash.clone(),
            generation: 1,
        },
    };
    // A Host execution proof over the claims input, signed by a real Ed25519 HostDID.
    let input = claims.signing_input().unwrap();
    let mut proof = HostExecutionProof {
        profile: HOST_EXECUTION_PROOF_PROFILE.into(),
        purpose: SERVICE_IDENTITY_BINDING_ISSUE_PURPOSE.into(),
        payload_hash: payload_hash(&input),
        host_id,
        host_did,
        host_key_binding_hash,
        generation: 1,
        issued_at: now_unix(),
        nonce: "3".repeat(64),
        signature: vec![0; 64],
    };
    proof.signature = vault
        .sign(authority_host_key, &proof.signing_input())
        .await
        .unwrap()
        .0;
    let authority_signature = vault.sign(authority_key, &input).await.unwrap();
    chain_sdk::did_sdk::ServiceIdentityBinding {
        profile: chain_sdk::did_sdk::SERVICE_IDENTITY_BINDING_PROFILE.to_string(),
        claims,
        authority_proof: chain_sdk::did_sdk::ProviderAuthorityProof {
            scheme: chain_sdk::did_sdk::SERVICE_IDENTITY_BINDING_AUTHORITY_SCHEME.to_string(),
            data: json!({
                "signer": authority,
                "signature": hex::encode(authority_signature.0),
            }),
        },
        issuer_host_proof: proof,
    }
}

#[derive(Clone)]
struct AttestedResponder {
    seed: [u8; 32],
    signer: String,
    domain: &'static str,
    record_field: &'static str,
    record_json: String,
    attested_at: u64,
}

impl Respond for AttestedResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let nonce = request
            .url
            .query_pairs()
            .find(|(name, _)| name == "nonce")
            .map(|(_, value)| value.into_owned())
            .expect("nonce query parameter");
        let input = format!(
            "{}\n{}\n{}\n{}",
            self.domain, nonce, self.attested_at, self.record_json
        );
        let signature = hex::encode(ed25519::sign_with_seed(&self.seed, input.as_bytes()));
        let mut body = Map::new();
        body.insert(
            self.record_field.to_string(),
            Value::String(self.record_json.clone()),
        );
        body.insert(
            "proof".to_string(),
            json!({
                "version": 1,
                "nonce": nonce,
                "attested_at": self.attested_at,
                "signer": self.signer,
                "signature": signature
            }),
        );
        ResponseTemplate::new(200).set_body_json(Value::Object(body))
    }
}

fn participant_responder(seed: [u8; 32], signer: String, attested_at: u64) -> AttestedResponder {
    AttestedResponder {
        seed,
        signer,
        domain: "ParticipantAttestation-v1",
        record_field: "participant_json",
        record_json: serde_json::to_string(&participant_record()).unwrap(),
        attested_at,
    }
}

fn service_responder(
    seed: [u8; 32],
    signer: String,
    authority: &str,
    attested_at: u64,
) -> AttestedResponder {
    AttestedResponder {
        seed,
        signer,
        domain: "ServiceAttestation-v1",
        record_field: "service_json",
        record_json: serde_json::to_string(&service_identity(authority)).unwrap(),
        attested_at,
    }
}

#[tokio::test]
async fn participant_attested_reads_verify_dynamic_nonce_and_identity() {
    let seed = [7u8; 32];
    let root = signer_did(&seed);
    let server = MockServer::start().await;
    let responder = participant_responder(seed, root.clone(), now_unix());
    Mock::given(method("GET"))
        .and(path(
            "/participants/by-did/did:web:mail.example.com:issuer/attested",
        ))
        .respond_with(responder.clone())
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/participants/4/attested"))
        .respond_with(responder)
        .mount(&server)
        .await;

    let sdk = build_centralized_chain_sdk(&config(&server, Some(root))).unwrap();
    let by_did = sdk
        .get_participant_by_did_for_verification("did:web:mail.example.com:issuer")
        .await
        .unwrap()
        .expect("participant");
    assert_eq!(by_did.participant_id, 4);
    assert_eq!(by_did.chain_role, ChainRole::Issuer);
    let by_id = sdk.get_participant_for_verification(4).await.unwrap();
    assert_eq!(by_id.controller_did, by_did.controller_did);

    let raw = sdk
        .get_participant_attested(4, "known-nonce")
        .await
        .unwrap();
    assert_eq!(raw.proof.nonce, "known-nonce");
}

#[tokio::test]
async fn participant_attestation_fails_closed_without_root_or_with_bad_evidence() {
    let signing_seed = [7u8; 32];
    let signing_root = signer_did(&signing_seed);
    let other_root = signer_did(&[9u8; 32]);
    let server = MockServer::start().await;

    let missing = build_centralized_chain_sdk(&config(&server, None)).unwrap();
    assert!(matches!(
        missing
            .get_participant_by_did_attested("did:web:mail.example.com:issuer", "nonce")
            .await,
        Err(ChainSdkError::ConfigError(_))
    ));

    let responder = participant_responder(signing_seed, signing_root, now_unix());
    Mock::given(method("GET"))
        .and(path(
            "/participants/by-did/did:web:mail.example.com:issuer/attested",
        ))
        .respond_with(responder.clone())
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/participants/4/attested"))
        .respond_with(responder)
        .mount(&server)
        .await;

    let wrong_root = build_centralized_chain_sdk(&config(&server, Some(other_root))).unwrap();
    assert!(matches!(
        wrong_root.get_participant_for_verification(4).await,
        Err(ChainSdkError::AttestationInvalid(_))
    ));

    let stale_seed = [15u8; 32];
    let stale_root = signer_did(&stale_seed);
    let stale = participant_responder(stale_seed, stale_root.clone(), now_unix() - 3600);
    let stale_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/participants/4/attested"))
        .respond_with(stale)
        .mount(&stale_server)
        .await;
    let stale_sdk = build_centralized_chain_sdk(&config(&stale_server, Some(stale_root))).unwrap();
    assert!(matches!(
        stale_sdk.get_participant_attested(4, "nonce").await,
        Err(ChainSdkError::AttestationInvalid(_))
    ));

    let unsigned_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(
            "/participants/by-did/did:web:mail.example.com:issuer/attested",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(participant_record())))
        .mount(&unsigned_server)
        .await;
    let unsigned_sdk =
        build_centralized_chain_sdk(&config(&unsigned_server, Some(signer_did(&signing_seed))))
            .unwrap();
    assert!(
        unsigned_sdk
            .get_participant_by_did_for_verification("did:web:mail.example.com:issuer")
            .await
            .is_err()
    );
}

#[tokio::test]
async fn service_attestation_verifies_and_delegation_uses_it() {
    let signer_seed = [11u8; 32];
    let root = signer_did(&signer_seed);

    let vault = MemoryKeystore::new();
    let key = vault
        .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
        .await
        .unwrap();
    let public = vault.public_key(&key).await.unwrap();
    let PublicKey::Sr25519(public) = public else {
        panic!("expected sr25519 authority");
    };
    let authority = account_id_to_ss58(&public, 42);

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/services/did:web:service.example.com/attested"))
        .respond_with(service_responder(
            signer_seed,
            root.clone(),
            &authority,
            now_unix(),
        ))
        .mount(&server)
        .await;

    let sdk = build_centralized_chain_sdk(&config(&server, Some(root))).unwrap();
    let raw = sdk
        .service_identity_attested("did:web:service.example.com", "service-nonce")
        .await
        .unwrap();
    assert_eq!(raw.proof.nonce, "service-nonce");
    let identity = sdk
        .service_identity_for_verification("did:web:service.example.com")
        .await
        .unwrap();
    assert_eq!(identity.service_id, "did:web:service.example.com");

    let host_key = vault
        .generate(KeyNamespace::ParticipantDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let binding = signed_service_identity_binding(
        &vault,
        &key,
        &authority,
        "did:web:service.example.com",
        "did:web:service.example.com#service",
        &host_key,
    )
    .await;
    let credential = serde_json::to_vec(&binding).unwrap();
    let verification = sdk.verify_delegation(&credential).await.unwrap();
    assert!(verification.valid, "{:?}", verification.reason);
}

#[tokio::test]
async fn missing_attested_participant_and_service_are_not_found() {
    let seed = [13u8; 32];
    let root = signer_did(&seed);
    let server = MockServer::start().await;
    let sdk = build_centralized_chain_sdk(&config(&server, Some(root))).unwrap();
    assert!(
        sdk.get_participant_by_did_attested("did:web:missing.example", "nonce")
            .await
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        sdk.get_participant_attested(99, "nonce").await,
        Err(ChainSdkError::ParticipantNotFound(99))
    ));
    assert!(matches!(
        sdk.service_identity_attested("did:web:missing.example.com", "nonce")
            .await,
        Err(ChainSdkError::ServiceIdentityNotFound(_))
    ));
}

#[tokio::test]
async fn service_attestation_fails_closed_without_root_or_with_bad_evidence() {
    let signer_seed = [17u8; 32];
    let signer_root = signer_did(&signer_seed);
    let other_root = signer_did(&[21u8; 32]);
    let vault = MemoryKeystore::new();
    let key = vault
        .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
        .await
        .unwrap();
    let PublicKey::Sr25519(public) = vault.public_key(&key).await.unwrap() else {
        panic!("expected sr25519");
    };
    let authority = account_id_to_ss58(&public, 42);

    let no_root = MockServer::start().await;
    let no_root_sdk = build_centralized_chain_sdk(&config(&no_root, None)).unwrap();
    assert!(matches!(
        no_root_sdk
            .service_identity_attested("did:web:service.example.com", "nonce")
            .await,
        Err(ChainSdkError::ConfigError(_))
    ));

    let wrong_signer = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/services/did:web:service.example.com/attested"))
        .respond_with(service_responder(
            signer_seed,
            signer_root,
            &authority,
            now_unix(),
        ))
        .mount(&wrong_signer)
        .await;
    let wrong_root_sdk =
        build_centralized_chain_sdk(&config(&wrong_signer, Some(other_root))).unwrap();
    assert!(matches!(
        wrong_root_sdk
            .service_identity_for_verification("did:web:service.example.com")
            .await,
        Err(ChainSdkError::AttestationInvalid(_))
    ));

    let wrong_identity = MockServer::start().await;
    let mut other_identity = service_identity(&authority);
    other_identity.service_id = "did:web:other.example.com".into();
    Mock::given(method("GET"))
        .and(path("/services/did:web:service.example.com/attested"))
        .respond_with(AttestedResponder {
            seed: signer_seed,
            signer: signer_did(&signer_seed),
            domain: "ServiceAttestation-v1",
            record_field: "service_json",
            record_json: serde_json::to_string(&other_identity).unwrap(),
            attested_at: now_unix(),
        })
        .mount(&wrong_identity)
        .await;
    let wrong_identity_sdk =
        build_centralized_chain_sdk(&config(&wrong_identity, Some(signer_did(&signer_seed))))
            .unwrap();
    assert!(matches!(
        wrong_identity_sdk
            .service_identity_attested("did:web:service.example.com", "nonce")
            .await,
        Err(ChainSdkError::AttestationInvalid(_))
    ));

    let unsigned_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/services/did:web:service.example.com/attested"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(service_identity(&authority))))
        .mount(&unsigned_server)
        .await;
    let unsigned_sdk =
        build_centralized_chain_sdk(&config(&unsigned_server, Some(signer_did(&signer_seed))))
            .unwrap();
    assert!(
        unsigned_sdk
            .service_identity_for_verification("did:web:service.example.com")
            .await
            .is_err()
    );
}
