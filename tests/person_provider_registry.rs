//! Person Provider Registry reads and AnchorProof verification.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{SystemTime, UNIX_EPOCH};

use chain_sdk::config::{
    ChainSdkConfig, ChainSdkMode, DidConfig, ParticipantConfig, SdkRole,
    build_centralized_chain_sdk,
};
use chain_sdk::did_sdk::keyvault_core::crypto::{ed25519, encode_did_key};
use chain_sdk::did_sdk::{AnchorProof, AnchorProofRoots};
use chain_sdk::{
    AttestedPersonProvider, AttestedPersonProviderList, ChainSdk, ChainSdkError,
    PersonProviderRecord, PersonProviderState, verify_attested_person_provider,
    verify_attested_person_provider_list,
};
use did_sdk::crypto::ed25519::public_key_from_seed;
use serde_json::{Map, Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn temp_vc_path() -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    std::env::temp_dir().join(format!(
        "chain-sdk-person-provider-vc-{}-{seq}",
        std::process::id()
    ))
}

fn config(server: &MockServer) -> ChainSdkConfig {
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
        ..Default::default()
    }
}

fn signer_did(seed: &[u8; 32]) -> String {
    encode_did_key(&public_key_from_seed(seed))
}

fn record(
    provider_id: &str,
    state: PersonProviderState,
    is_default: bool,
    valid_from: u64,
    valid_until: Option<u64>,
) -> PersonProviderRecord {
    PersonProviderRecord {
        provider_id: provider_id.into(),
        display_name: format!("Provider {provider_id}"),
        service_id: "did:web:provider.example.com".into(),
        verification_method: "did:web:provider.example.com#person-identity".into(),
        assurance: vec!["phase1-simple".into()],
        auth_endpoint: "https://provider.example.com/enroll".into(),
        auth_metadata: Some(json!({ "enrollment": "ticket" })),
        state,
        is_default,
        revision: 3,
        valid_from,
        valid_until,
        created_at: 100,
        updated_at: 200,
    }
}

fn active_record(provider_id: &str, is_default: bool) -> PersonProviderRecord {
    let now = now_unix();
    record(
        provider_id,
        PersonProviderState::Active,
        is_default,
        now.saturating_sub(60),
        Some(now + 3600),
    )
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

fn provider_responder(
    seed: [u8; 32],
    signer: String,
    record: &PersonProviderRecord,
    attested_at: u64,
) -> AttestedResponder {
    AttestedResponder {
        seed,
        signer,
        domain: "PersonProviderAttestation-v1",
        record_field: "provider_json",
        record_json: serde_json::to_string(record).unwrap(),
        attested_at,
    }
}

fn provider_list_responder(
    seed: [u8; 32],
    signer: String,
    records: &[PersonProviderRecord],
    attested_at: u64,
) -> AttestedResponder {
    AttestedResponder {
        seed,
        signer,
        domain: "PersonProviderListAttestation-v1",
        record_field: "providers_json",
        record_json: serde_json::to_string(records).unwrap(),
        attested_at,
    }
}

#[tokio::test]
async fn discovery_lists_active_providers_and_filters_inactive_records() {
    let now = now_unix();
    let active = active_record("phase1-simple", true);
    let mut suspended = active.clone();
    suspended.provider_id = "suspended-provider".into();
    suspended.state = PersonProviderState::Suspended;
    suspended.is_default = false;
    let mut expired = active.clone();
    expired.provider_id = "expired-provider".into();
    expired.is_default = false;
    expired.valid_until = Some(now.saturating_sub(1));
    let mut future = active.clone();
    future.provider_id = "future-provider".into();
    future.is_default = false;
    future.valid_from = now + 3600;
    future.valid_until = None;

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/person-providers"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!([suspended, active, expired, future])),
        )
        .mount(&server)
        .await;

    let sdk = build_centralized_chain_sdk(&config(&server)).unwrap();
    let providers = sdk.person_providers().await.unwrap();
    assert_eq!(providers.len(), 1);
    let provider = &providers[0];
    assert_eq!(provider.provider_id, "phase1-simple");
    assert_eq!(provider.display_name, "Provider phase1-simple");
    assert_eq!(provider.service_id, "did:web:provider.example.com");
    assert_eq!(
        provider.verification_method,
        "did:web:provider.example.com#person-identity"
    );
    assert_eq!(provider.assurance, vec!["phase1-simple".to_string()]);
    assert_eq!(
        provider.auth_endpoint,
        "https://provider.example.com/enroll"
    );
    assert_eq!(
        provider.auth_metadata,
        Some(json!({ "enrollment": "ticket" }))
    );
    assert_eq!(provider.state, PersonProviderState::Active);
    assert!(provider.is_default);
    assert_eq!(provider.revision, 3);
    assert_eq!(provider.valid_from, active.valid_from);
    assert_eq!(provider.valid_until, active.valid_until);
    assert_eq!(provider.created_at, 100);
    assert_eq!(provider.updated_at, 200);

    // The pure availability predicate is inclusive of both validity boundaries.
    assert!(provider.is_active_at(active.valid_from));
    assert!(provider.is_active_at(active.valid_until.unwrap()));
    assert!(!provider.is_active_at(active.valid_from - 1));
    assert!(!provider.is_active_at(active.valid_until.unwrap() + 1));
    let mut no_expiry = active.clone();
    no_expiry.valid_until = None;
    assert!(no_expiry.is_active_at(u64::MAX));
    let mut suspended = active.clone();
    suspended.state = PersonProviderState::Suspended;
    assert!(!suspended.is_active_at(now));
    let mut revoked = active.clone();
    revoked.state = PersonProviderState::Revoked;
    assert!(!revoked.is_active_at(now));
}

#[tokio::test]
async fn by_id_returns_any_state_and_missing_id_is_typed_not_found() {
    let now = now_unix();
    let suspended = record(
        "suspended-provider",
        PersonProviderState::Suspended,
        false,
        now.saturating_sub(60),
        None,
    );
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/person-providers/suspended-provider"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(suspended)))
        .mount(&server)
        .await;

    let sdk = build_centralized_chain_sdk(&config(&server)).unwrap();
    let fetched = sdk.person_provider("suspended-provider").await.unwrap();
    assert_eq!(fetched.state, PersonProviderState::Suspended);
    assert_eq!(fetched.provider_id, "suspended-provider");
    assert!(!fetched.is_active_at(now));

    let missing = sdk.person_provider("missing-provider").await.unwrap_err();
    assert!(matches!(missing, ChainSdkError::PersonProviderNotFound(_)));
    // Reserved static route segments are rejected before issuing a request.
    assert!(matches!(
        sdk.person_provider("default").await,
        Err(ChainSdkError::InvalidArgument(_))
    ));
}

#[tokio::test]
async fn default_lookup_returns_record_or_none() {
    let now = now_unix();
    let default = active_record("phase1-simple", true);
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/person-providers/default"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(default)))
        .mount(&server)
        .await;
    let sdk = build_centralized_chain_sdk(&config(&server)).unwrap();
    let fetched = sdk
        .default_person_provider()
        .await
        .unwrap()
        .expect("default provider");
    assert_eq!(fetched.provider_id, "phase1-simple");
    assert!(fetched.is_default);
    assert!(fetched.is_active_at(now));

    // An unmatched default route is a 404 and maps to `None`.
    let empty_server = MockServer::start().await;
    let empty_sdk = build_centralized_chain_sdk(&config(&empty_server)).unwrap();
    assert!(empty_sdk.default_person_provider().await.unwrap().is_none());
    assert!(
        empty_sdk
            .default_person_provider_attested("nonce")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn attested_provider_read_verifies_nonce_signature_and_roots() {
    let seed = [0x51u8; 32];
    let root = signer_did(&seed);
    let provider = active_record("phase1-simple", true);
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/person-providers/phase1-simple/attested"))
        .respond_with(provider_responder(
            seed,
            root.clone(),
            &provider,
            now_unix(),
        ))
        .mount(&server)
        .await;

    let sdk = build_centralized_chain_sdk(&config(&server)).unwrap();
    let raw = sdk
        .person_provider_attested("phase1-simple", "caller-nonce")
        .await
        .unwrap();
    assert_eq!(raw.proof.nonce, "caller-nonce");
    let verified =
        verify_attested_person_provider(&raw, Some("phase1-simple"), "caller-nonce", &root)
            .unwrap();
    assert_eq!(verified, provider);

    assert!(matches!(
        verify_attested_person_provider(&raw, Some("phase1-simple"), "other-nonce", &root),
        Err(ChainSdkError::AttestationInvalid(_))
    ));
    let other_root = signer_did(&[0x52u8; 32]);
    assert!(matches!(
        verify_attested_person_provider(&raw, Some("phase1-simple"), "caller-nonce", &other_root),
        Err(ChainSdkError::AttestationInvalid(_))
    ));
    assert!(matches!(
        verify_attested_person_provider(&raw, Some("wrong-provider"), "caller-nonce", &root),
        Err(ChainSdkError::AttestationInvalid(_))
    ));

    let mut tampered = raw.clone();
    tampered.provider_json = tampered
        .provider_json
        .replace("phase1-simple", "tampered-provider");
    assert!(matches!(
        verify_attested_person_provider(&tampered, None, "caller-nonce", &root),
        Err(ChainSdkError::AttestationInvalid(_))
    ));

    let roots = AnchorProofRoots::from_dids([root.clone()]).unwrap();
    let with_roots = sdk
        .person_provider_with_roots("phase1-simple", &roots)
        .await
        .unwrap();
    assert_eq!(with_roots, provider);

    let untrusted_roots = AnchorProofRoots::from_dids([other_root]).unwrap();
    assert!(matches!(
        sdk.person_provider_with_roots("phase1-simple", &untrusted_roots)
            .await,
        Err(ChainSdkError::AttestationInvalid(_))
    ));
}

#[tokio::test]
async fn stale_and_wrong_domain_attestations_fail_closed() {
    let seed = [0x61u8; 32];
    let root = signer_did(&seed);
    let provider = active_record("phase1-simple", false);
    let stale_at = now_unix().saturating_sub(3600);
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/person-providers/phase1-simple/attested"))
        .respond_with(provider_responder(seed, root.clone(), &provider, stale_at))
        .mount(&server)
        .await;
    let sdk = build_centralized_chain_sdk(&config(&server)).unwrap();
    let roots = AnchorProofRoots::from_dids([root.clone()]).unwrap();
    assert!(matches!(
        sdk.person_provider_with_roots("phase1-simple", &roots)
            .await,
        Err(ChainSdkError::AttestationInvalid(_))
    ));

    // A signature over the wrong domain must not verify.
    let raw = sdk
        .person_provider_attested("phase1-simple", "domain-nonce")
        .await
        .unwrap();
    let input = format!(
        "ServiceAttestation-v1\n{}\n{}\n{}",
        raw.proof.nonce, raw.proof.attested_at, raw.provider_json
    );
    let mut wrong_domain = raw.clone();
    wrong_domain.proof.signature = hex::encode(ed25519::sign_with_seed(&seed, input.as_bytes()));
    assert!(matches!(
        verify_attested_person_provider(&wrong_domain, None, "domain-nonce", &root),
        Err(ChainSdkError::AttestationInvalid(_))
    ));
}

#[tokio::test]
async fn attested_list_verifies_and_filters_active_records() {
    let seed = [0x71u8; 32];
    let root = signer_did(&seed);
    let now = now_unix();
    let active = active_record("phase1-simple", true);
    let mut expired = active.clone();
    expired.provider_id = "expired-provider".into();
    expired.is_default = false;
    expired.valid_until = Some(now.saturating_sub(1));
    let signed_records = vec![active.clone(), expired];
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/person-providers/attested"))
        .respond_with(provider_list_responder(
            seed,
            root.clone(),
            &signed_records,
            now,
        ))
        .mount(&server)
        .await;

    let sdk = build_centralized_chain_sdk(&config(&server)).unwrap();
    let raw = sdk.person_providers_attested("list-nonce").await.unwrap();
    assert_eq!(raw.proof.nonce, "list-nonce");
    let verified = verify_attested_person_provider_list(&raw, "list-nonce", &root).unwrap();
    assert_eq!(verified, signed_records);
    assert!(matches!(
        verify_attested_person_provider_list(&raw, "wrong-nonce", &root),
        Err(ChainSdkError::AttestationInvalid(_))
    ));

    let mut tampered = raw.clone();
    tampered.providers_json = tampered.providers_json.replace("phase1-simple", "tampered");
    assert!(matches!(
        verify_attested_person_provider_list(&tampered, "list-nonce", &root),
        Err(ChainSdkError::AttestationInvalid(_))
    ));

    let roots = AnchorProofRoots::from_dids([root]).unwrap();
    let with_roots = sdk.person_providers_with_roots(&roots).await.unwrap();
    assert_eq!(with_roots, vec![active]);

    let untrusted_roots = AnchorProofRoots::from_dids([signer_did(&[0x72u8; 32])]).unwrap();
    assert!(matches!(
        sdk.person_providers_with_roots(&untrusted_roots).await,
        Err(ChainSdkError::AttestationInvalid(_))
    ));
}

#[tokio::test]
async fn attested_default_verifies_and_missing_default_is_none() {
    let seed = [0x81u8; 32];
    let root = signer_did(&seed);
    let default = active_record("phase1-simple", true);
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/person-providers/default/attested"))
        .respond_with(provider_responder(seed, root.clone(), &default, now_unix()))
        .mount(&server)
        .await;

    let sdk = build_centralized_chain_sdk(&config(&server)).unwrap();
    let raw = sdk
        .default_person_provider_attested("default-nonce")
        .await
        .unwrap()
        .expect("attested default");
    let verified = verify_attested_person_provider(&raw, None, "default-nonce", &root).unwrap();
    assert_eq!(verified, default);

    let roots = AnchorProofRoots::from_dids([root]).unwrap();
    assert_eq!(
        sdk.default_person_provider_with_roots(&roots)
            .await
            .unwrap(),
        Some(default)
    );

    let empty_server = MockServer::start().await;
    let empty_sdk = build_centralized_chain_sdk(&config(&empty_server)).unwrap();
    assert!(
        empty_sdk
            .default_person_provider_with_roots(&roots)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn raw_attested_types_are_plain_json_evidence() {
    // Exact field names match the chain-owner wire DTOs.
    let seed = [0x91u8; 32];
    let root = signer_did(&seed);
    let provider = active_record("phase1-simple", true);
    let provider_json = serde_json::to_string(&provider).unwrap();
    let input = format!(
        "PersonProviderAttestation-v1\nnonce\n{}\n{provider_json}",
        1_700_000_000u64
    );
    let attested = AttestedPersonProvider {
        provider_json: provider_json.clone(),
        proof: AnchorProof {
            version: 1,
            nonce: "nonce".into(),
            attested_at: 1_700_000_000,
            signer: root.clone(),
            signature: hex::encode(ed25519::sign_with_seed(&seed, input.as_bytes())),
        },
    };
    let value: Value = serde_json::to_value(&attested).unwrap();
    assert_eq!(value["provider_json"], provider_json);
    assert!(value["proof"]["signature"].is_string());

    let list = AttestedPersonProviderList {
        providers_json: serde_json::to_string(&vec![provider]).unwrap(),
        proof: attested.proof.clone(),
    };
    let value: Value = serde_json::to_value(&list).unwrap();
    assert!(value["providers_json"].is_string());
    assert!(value["proof"]["signer"].is_string());
}

#[tokio::test]
async fn mock_backend_keeps_registry_unsupported_by_default() {
    use chain_sdk::config::build_mock_chain_sdk;

    let config = ChainSdkConfig {
        mode: ChainSdkMode::Mock,
        role: SdkRole::Verifier,
        participant: ParticipantConfig {
            controller_did: "did:web:verifier.example.com".into(),
        },
        did: DidConfig {
            vc_storage_path: temp_vc_path(),
        },
        ..Default::default()
    };
    let sdk = build_mock_chain_sdk(&config).unwrap();
    assert!(matches!(
        sdk.person_providers().await,
        Err(ChainSdkError::Unsupported(_))
    ));
    assert!(matches!(
        sdk.person_provider_attested("phase1-simple", "nonce").await,
        Err(ChainSdkError::Unsupported(_))
    ));
}
