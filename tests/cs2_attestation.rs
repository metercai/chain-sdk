//! CS-2: attested participant and service-identity reads.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use chain_sdk::config::{
    ChainSdkConfig, ChainSdkMode, DidConfig, ParticipantConfig, SdkRole,
    build_centralized_chain_sdk,
};
use chain_sdk::{
    BusinessType, ChainRole, ChainSdk, ChainSdkError, ParticipantRecord, SelfIdentityBinding,
    ServiceDidBinding, ServiceDidRole, ServiceDidState, ServiceIdentity, ServiceIdentityRegistry,
    ServiceIdentityState, ServiceKind,
};
use did_sdk::crypto::ed25519::public_key_from_seed;
use did_sdk::keyvault_core::crypto::{account_id_to_ss58, ed25519, encode_did_key};
use did_sdk::keyvault_core::{KeyAlgorithm, KeyNamespace, KeyVault, MemoryKeystore, PublicKey};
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
    let binding = ServiceDidBinding {
        service_id: "service:base".into(),
        did: "did:key:service".into(),
        role: ServiceDidRole::Service,
        state: ServiceDidState::Active,
        authority: authority.to_string(),
        epoch: 1,
        valid_from: 0,
        valid_until: None,
    };
    ServiceIdentity {
        service_id: "service:base".into(),
        service_kind: ServiceKind::BaseGateway,
        service_dids: vec![binding],
        issuer_did: None,
        state: ServiceIdentityState::Active,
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
        .and(path("/services/service:base/attested"))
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
        .service_identity_attested("service:base", "service-nonce")
        .await
        .unwrap();
    assert_eq!(raw.proof.nonce, "service-nonce");
    let identity = sdk
        .service_identity_for_verification("service:base")
        .await
        .unwrap();
    assert_eq!(identity.service_id, "service:base");

    let mut binding = SelfIdentityBinding {
        version: 1,
        binding_id: "binding-1".into(),
        service_id: "service:base".into(),
        subject_did: "did:key:service".into(),
        subject_kind: "service_did".into(),
        roles: vec!["service".into()],
        scope_kind: "system".into(),
        scope_id: "service:base".into(),
        authority_kind: "chain_account".into(),
        authority: authority.clone(),
        issued_at: 1,
        valid_from: 0,
        valid_until: None,
        epoch: 1,
        signature: String::new(),
    };
    let preimage = binding.canonical_preimage();
    let signature = vault.sign(&key, preimage.as_bytes()).await.unwrap();
    binding.signature = hex::encode(signature.0);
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
        sdk.service_identity_attested("service:missing", "nonce")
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
            .service_identity_attested("service:base", "nonce")
            .await,
        Err(ChainSdkError::ConfigError(_))
    ));

    let wrong_signer = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/services/service:base/attested"))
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
            .service_identity_for_verification("service:base")
            .await,
        Err(ChainSdkError::AttestationInvalid(_))
    ));

    let wrong_identity = MockServer::start().await;
    let mut other_identity = service_identity(&authority);
    other_identity.service_id = "service:other".into();
    Mock::given(method("GET"))
        .and(path("/services/service:base/attested"))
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
            .service_identity_attested("service:base", "nonce")
            .await,
        Err(ChainSdkError::AttestationInvalid(_))
    ));

    let unsigned_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/services/service:base/attested"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(service_identity(&authority))))
        .mount(&unsigned_server)
        .await;
    let unsigned_sdk =
        build_centralized_chain_sdk(&config(&unsigned_server, Some(signer_did(&signer_seed))))
            .unwrap();
    assert!(
        unsigned_sdk
            .service_identity_for_verification("service:base")
            .await
            .is_err()
    );
}
