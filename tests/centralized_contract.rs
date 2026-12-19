//! S6：Centralized 端点 method + path + 查询参数契约（附录 C）。
//!
//! 覆盖：health、get_anchor（200/404/500）、list_anchors 过滤、participants
//! （含 by-did 编码）、resolve_did（200/404）。

#![allow(deprecated)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use chain_sdk::config::{
    ChainSdkConfig, ChainSdkMode, DidConfig, ParticipantConfig, SdkRole,
    build_centralized_chain_sdk,
};
use chain_sdk::{AnchorType, ChainRole, ChainSdk, ChainSdkError, ServiceIdentityRegistry};
use serde_json::json;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

struct DynamicAttested {
    seed: [u8; 32],
    signer: String,
    anchor_json: String,
}

impl Respond for DynamicAttested {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let nonce = request
            .url
            .query_pairs()
            .find(|(name, _)| name == "nonce")
            .map(|(_, value)| value.into_owned())
            .expect("nonce query parameter");
        let attested_at = 1_700_000_000u64;
        let input = format!(
            "AnchorAttestation-v1\n{nonce}\n{attested_at}\n{}",
            self.anchor_json
        );
        let signature = hex::encode(did_sdk::keyvault_core::crypto::ed25519::sign_with_seed(
            &self.seed,
            input.as_bytes(),
        ));
        ResponseTemplate::new(200).set_body_json(json!({
            "anchor_json": self.anchor_json,
            "proof": {
                "version": 1,
                "nonce": nonce,
                "attested_at": attested_at,
                "signer": self.signer,
                "signature": signature,
            }
        }))
    }
}

fn temp_vc_path() -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    std::env::temp_dir().join(format!("chain-sdk-vc-{}-{seq}", std::process::id()))
}

fn config(server: &MockServer, ttl_secs: u64) -> ChainSdkConfig {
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
        cache_ttl_secs: ttl_secs,
        ..Default::default()
    }
}

fn anchor_json(anchor_id: &str) -> serde_json::Value {
    json!({
        "anchor_id": anchor_id,
        "anchor_type": { "kind": "EmailBinding" },
        "submitter_id": 4,
        "issuer_did": "did:web:mail.example.com:issuer",
        "delegated_by_did": null,
        "payload_hash": "blake2b:deadbeef",
        "revoked": false,
        "created_at": 1000,
        "valid_until": 0
    })
}

fn participant_json() -> serde_json::Value {
    json!({
        "participant_id": 4,
        "controller_did": "did:web:mail.example.com:issuer",
        "operator": "5GrwvaEF...",
        "chain_role": "Issuer",
        "business_types": ["EmailBinding"],
        "authorized_domains": ["mail.example.com"],
        "active": true
    })
}

#[tokio::test]
async fn health_endpoint() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/health"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "healthy": true,
            "block_number": 42
        })))
        .mount(&server)
        .await;

    let sdk = build_centralized_chain_sdk(&config(&server, 60)).unwrap();
    let health = sdk.health_check().await.unwrap();
    assert!(health.healthy);
    assert_eq!(health.mode, "centralized");
    assert_eq!(health.block_number, Some(42));
}

#[tokio::test]
async fn health_endpoint_unreachable_reports_unhealthy() {
    let server = MockServer::start().await;
    let mut cfg = config(&server, 60);
    // 指向一个未监听的端口，验证健康检查不返回 Err。
    cfg.centralized_endpoint = "http://127.0.0.1:9".into();
    let sdk = build_centralized_chain_sdk(&cfg).unwrap();
    let health = sdk.health_check().await.unwrap();
    assert!(!health.healthy);
    assert!(health.detail.is_some());
}

#[tokio::test]
async fn get_anchor_ok_and_not_found_and_server_error() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/anchors/a1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(anchor_json("a1")))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/anchors/a2"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    let sdk = build_centralized_chain_sdk(&config(&server, 60)).unwrap();

    let anchor = sdk.get_anchor("a1").await.unwrap();
    assert_eq!(anchor.anchor_id, "a1");
    assert_eq!(anchor.submitter_id, 4);
    assert_eq!(anchor.anchor_type, AnchorType::EmailBinding);

    let error = sdk.get_anchor("missing").await.unwrap_err();
    assert!(matches!(error, ChainSdkError::AnchorNotFound(_)));

    let error = sdk.get_anchor("a2").await.unwrap_err();
    assert!(matches!(error, ChainSdkError::ChainUnavailable(_)));
}

#[tokio::test]
async fn list_anchors_passes_filters() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/anchors"))
        .and(query_param("anchor_type", "EmailBinding"))
        .and(query_param("submitter_id", "4"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([anchor_json("a1")])))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/anchors"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([anchor_json("a1")])))
        .mount(&server)
        .await;

    let sdk = build_centralized_chain_sdk(&config(&server, 0)).unwrap();
    let filtered = sdk
        .list_anchors(Some(AnchorType::EmailBinding), Some(4))
        .await
        .unwrap();
    assert_eq!(filtered.len(), 1);

    let all = sdk.list_anchors(None, None).await.unwrap();
    assert_eq!(all.len(), 1);
}

#[tokio::test]
async fn participant_endpoints() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/participants/4"))
        .respond_with(ResponseTemplate::new(200).set_body_json(participant_json()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/participants"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([participant_json()])))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/participants/by-did/did:web:mail.example.com:issuer"))
        .respond_with(ResponseTemplate::new(200).set_body_json(participant_json()))
        .mount(&server)
        .await;

    let sdk = build_centralized_chain_sdk(&config(&server, 60)).unwrap();

    let participant = sdk.get_participant(4).await.unwrap();
    assert_eq!(participant.chain_role, ChainRole::Issuer);

    let by_did = sdk
        .get_participant_by_did("did:web:mail.example.com:issuer")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(by_did.participant_id, 4);

    let missing = sdk
        .get_participant_by_did("did:web:unknown.example.com")
        .await
        .unwrap();
    assert!(missing.is_none());

    let participants = sdk.list_participants().await.unwrap();
    assert_eq!(participants.len(), 1);

    let error = sdk.get_participant(9).await.unwrap_err();
    assert!(matches!(error, ChainSdkError::ParticipantNotFound(9)));
}

#[tokio::test]
async fn resolve_did_ok_and_missing() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/dids/did:web:mail.example.com:issuer"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "did": "did:web:mail.example.com:issuer",
            "doc_hash": "blake2b:aa",
            "owner": null,
            "block_number": 7
        })))
        .mount(&server)
        .await;

    let sdk = build_centralized_chain_sdk(&config(&server, 60)).unwrap();
    let record = sdk
        .resolve_did("did:web:mail.example.com:issuer")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(record.block_number, Some(7));

    assert!(
        sdk.resolve_did("did:web:unknown.example.com")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn subject_anchor_listing_uses_public_projection() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/anchors"))
        .and(query_param("subject", "alice@example.com"))
        .and(query_param("anchor_type", "KeyEncryption"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {
                "anchor_id": "0xabc",
                "anchor_type": { "kind": "KeyEncryption" },
                "issuer_did": "did:web:mail.example.com:issuer",
                "payload_hash": "blake2b:deadbeef",
                "revoked": false,
                "created_at": 1000,
                "valid_until": 0,
                "subject": { "kind": "Email", "value": "alice@example.com" },
                "public_payload": { "enc_pub_b64": "AAAA" }
            },
            {
                "anchor_id": "0xdef",
                "anchor_type": { "kind": "KeyEncryption" },
                "issuer_did": "did:web:mail.example.com:issuer",
                "payload_hash": "blake2b:cafe",
                "revoked": false,
                "created_at": 1001,
                "valid_until": 0,
                "subject": { "kind": "Email", "value": "bob@example.com" },
                "public_payload": null
            }
        ])))
        .mount(&server)
        .await;

    let sdk = build_centralized_chain_sdk(&config(&server, 0)).unwrap();
    let listed = sdk
        .list_anchors_by_subject("alice@example.com", Some(AnchorType::KeyEncryption))
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].anchor_id, "0xabc");
    assert_eq!(
        listed[0].subject,
        Some(chain_sdk::AnchorSubject::Email("alice@example.com".into()))
    );

    let error = sdk.list_anchors_by_subject("   ", None).await.unwrap_err();
    assert!(matches!(error, ChainSdkError::InvalidArgument(_)));
}

#[tokio::test]
async fn attested_anchor_missing_and_service_identity_missing_are_not_found() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/anchors/missing/attested"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/services/missing"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;

    let signer = chain_sdk::keyvault_core::crypto::encode_did_key(
        &chain_sdk::keyvault_core::crypto::ed25519_dalek::SigningKey::from_bytes(&[0x11; 32])
            .verifying_key()
            .to_bytes(),
    );
    let mut cfg = config(&server, 0);
    cfg.attestation_trust_root = Some(signer);
    let sdk = build_centralized_chain_sdk(&cfg).unwrap();
    let error = sdk
        .get_anchor_attested("missing", "nonce")
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::AnchorNotFound(_)));

    let error = sdk.service_identity("missing").await.unwrap_err();
    assert!(matches!(error, ChainSdkError::ServiceIdentityNotFound(_)));
}

#[tokio::test]
async fn attested_anchor_requires_trust_root_and_verifies_when_pinned() {
    use chain_sdk::keyvault_core::crypto::{
        ed25519::sign_with_seed, ed25519_dalek::SigningKey, encode_did_key,
    };

    let server = MockServer::start().await;
    let seed = [0x44u8; 32];
    let signer = encode_did_key(&SigningKey::from_bytes(&seed).verifying_key().to_bytes());
    let nonce = "bm9uY2U";
    let attested_at = 1_700_000_000u64;
    let anchor_json = json!({
        "anchor_id": "a1",
        "anchor_type": { "kind": "EmailBinding" },
        "submitter_id": 4,
        "issuer_did": "did:web:mail.example.com:issuer",
        "delegated_by_did": null,
        "payload_hash": "blake2b:deadbeef",
        "revoked": false,
        "created_at": 1000,
        "valid_until": 0
    })
    .to_string();
    let input = format!("AnchorAttestation-v1\n{nonce}\n{attested_at}\n{anchor_json}");
    let signature = hex::encode(sign_with_seed(&seed, input.as_bytes()));
    Mock::given(method("GET"))
        .and(path("/anchors/a1/attested"))
        .and(query_param("nonce", nonce))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "anchor_json": anchor_json,
            "proof": {
                "version": 1,
                "nonce": nonce,
                "attested_at": attested_at,
                "signer": signer.clone(),
                "signature": signature.clone()
            }
        })))
        .mount(&server)
        .await;

    let pinned = build_centralized_chain_sdk(&{
        let mut cfg = config(&server, 0);
        cfg.attestation_trust_root = Some(signer.clone());
        cfg
    })
    .unwrap();
    let attested = pinned.get_anchor_attested("a1", nonce).await.unwrap();
    assert!(attested.proof.signature == signature);

    let unpinned = build_centralized_chain_sdk(&config(&server, 0)).unwrap();
    let error = unpinned.get_anchor_attested("a1", nonce).await.unwrap_err();
    assert!(matches!(error, ChainSdkError::ConfigError(_)));
}

#[tokio::test]
async fn verification_anchor_read_uses_dynamic_attestation() {
    use chain_sdk::keyvault_core::crypto::{ed25519_dalek::SigningKey, encode_did_key};

    let server = MockServer::start().await;
    let seed = [0x55u8; 32];
    let signer = encode_did_key(&SigningKey::from_bytes(&seed).verifying_key().to_bytes());
    let anchor_json = json!({
        "anchor_id": "a1",
        "anchor_type": { "kind": "EmailBinding" },
        "submitter_id": 4,
        "issuer_did": "did:web:mail.example.com:issuer",
        "delegated_by_did": null,
        "payload_hash": "blake2b:deadbeef",
        "revoked": false,
        "created_at": 1000,
        "valid_until": 0
    })
    .to_string();
    Mock::given(method("GET"))
        .and(path("/anchors/a1/attested"))
        .respond_with(DynamicAttested {
            seed,
            signer: signer.clone(),
            anchor_json,
        })
        .mount(&server)
        .await;

    let mut cfg = config(&server, 0);
    cfg.attestation_trust_root = Some(signer);
    let sdk = build_centralized_chain_sdk(&cfg).unwrap();
    let record = sdk.get_anchor_for_verification("a1").await.unwrap();
    assert_eq!(record.anchor_id, "a1");
    assert_eq!(record.anchor_type, AnchorType::EmailBinding);
}
