//! S7：Centralized 写请求签名 v2（method/path/timestamp/nonce/body）。
//!
//! 覆盖：
//! - 待签名字节绑定 method/path+query/op/timestamp/nonce/canonical body；
//! - 每个写端点 method + path 正确；
//! - `x-chain-*` 头存在且格式正确；
//! - Verifier 写操作在发出任何 HTTP 请求之前被拒绝（S9）。

#![allow(clippy::unwrap_used, clippy::expect_used)]

use chain_sdk::config::{
    ChainSdkConfig, ChainSdkMode, DidConfig, KeyVaultConfig, KeyVaultKeys, ParticipantConfig,
    SdkRole, build_centralized_chain_sdk,
};
use chain_sdk::request_auth::request_signing_input;
use chain_sdk::{
    AnchorCreateOptions, AnchorType, AttestedHostIdentityStatus, ChainSdk, ChainSdkError,
    HostBindingClaims, HostExecutionProof, HostIdentityAnchor, PrincipalHostBinding,
};
use did_sdk::host::{
    HOST_EXECUTION_PROOF_PROFILE, HOST_PRINCIPAL_BINDING_PROFILE, HostBindingAuthorityProof,
    HostBindingState, HostRef,
};
use did_sdk::keyvault_core::{FileKeystore, KeyAlgorithm, KeyNamespace, KeyVault, PublicKey};
use secrecy::SecretString;
use serde_json::Value;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn temp_vc_path() -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    std::env::temp_dir().join(format!("chain-sdk-vc-{}-{seq}", std::process::id()))
}

fn canonical(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|left, right| left.0.cmp(right.0));
            let fields: Vec<String> = entries
                .into_iter()
                .map(|(key, value)| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(key).unwrap(),
                        canonical(value)
                    )
                })
                .collect();
            format!("{{{}}}", fields.join(","))
        }
        Value::Array(items) => {
            let items: Vec<String> = items.iter().map(canonical).collect();
            format!("[{}]", items.join(","))
        }
        other => serde_json::to_string(other).unwrap(),
    }
}

struct IssuerFixture {
    _dir: tempfile::TempDir,
    config: ChainSdkConfig,
    chain_public: [u8; 32],
    signer_id: String,
}

async fn issuer_fixture(server: &MockServer, ttl_secs: u64) -> IssuerFixture {
    let dir = tempfile::tempdir().unwrap();
    let keys_dir = dir.path().join("keys");
    let password = SecretString::from("test-password".to_owned());

    let vault = FileKeystore::new(keys_dir.clone(), password.clone()).unwrap();
    let chain_key = vault
        .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
        .await
        .unwrap();
    let did_key = vault
        .generate(KeyNamespace::ParticipantDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let chain_public = match vault.public_key(&chain_key).await.unwrap() {
        PublicKey::Sr25519(bytes) => bytes,
        PublicKey::Ed25519(_) => panic!("chain-account key must be sr25519"),
        PublicKey::X25519(_) => panic!("chain-account key must be sr25519"),
    };
    drop(vault);

    let config = ChainSdkConfig {
        mode: ChainSdkMode::Centralized,
        role: SdkRole::Issuer,
        participant_id: 4,
        participant: ParticipantConfig {
            controller_did: "did:web:mail.example.com:issuer".into(),
        },
        did: DidConfig {
            vc_storage_path: temp_vc_path(),
        },
        key_vault: KeyVaultConfig {
            scheme: "file-keystore".into(),
            path: keys_dir,
            password_env: "CHAIN_SDK_TEST_UNSET_PASSWORD".into(),
            password_file: dir.path().join("keystore.password"),
            allow_auto_generate_password: false,
            keys: KeyVaultKeys {
                operator: chain_key.0.clone(),
                participant_did: did_key.0,
            },
        },
        resolved_password: Some(password),
        centralized_endpoint: server.uri(),
        cache_ttl_secs: ttl_secs,
        ..Default::default()
    };

    IssuerFixture {
        _dir: dir,
        config,
        chain_public,
        signer_id: chain_key.0,
    }
}

fn verifier_config(server: &MockServer) -> ChainSdkConfig {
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

#[tokio::test]
async fn create_anchor_signs_canonical_request() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/anchors"))
        .respond_with(
            ResponseTemplate::new(201)
                .set_body_json(serde_json::json!({ "anchor_id": "anchor:9" })),
        )
        .mount(&server)
        .await;

    let fixture = issuer_fixture(&server, 60).await;
    let sdk = build_centralized_chain_sdk(&fixture.config).unwrap();
    let anchor_id = sdk
        .create_anchor(AnchorType::EmailBinding, "blake2b:deadbeef", 100)
        .await
        .unwrap();
    assert_eq!(anchor_id, "anchor:9");

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];

    assert_eq!(
        request.headers.get("x-chain-op").unwrap().to_str().unwrap(),
        "create_anchor"
    );
    assert_eq!(
        request
            .headers
            .get("x-chain-version")
            .unwrap()
            .to_str()
            .unwrap(),
        "2"
    );
    let timestamp: u64 = request
        .headers
        .get("x-chain-timestamp")
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let nonce = request
        .headers
        .get("x-chain-nonce")
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(nonce.len(), 32);
    assert_eq!(
        request
            .headers
            .get("x-chain-signer")
            .unwrap()
            .to_str()
            .unwrap(),
        fixture.signer_id
    );

    let signature = hex::decode(
        request
            .headers
            .get("x-chain-signature")
            .unwrap()
            .to_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(signature.len(), 64);

    let body: Value = serde_json::from_slice(&request.body).unwrap();
    let canonical = canonical(&body);
    // 发出的 body 本身就是 canonical JSON；公开函数与测试实现一致。
    assert_eq!(request.body, canonical.as_bytes());
    assert_eq!(
        chain_sdk::canonical_json(&body).unwrap(),
        canonical.as_bytes()
    );

    let payload = request_signing_input(
        "POST",
        request.url.path(),
        "create_anchor",
        timestamp,
        nonce,
        canonical.as_bytes(),
    );
    assert!(
        did_sdk::keyvault_core::crypto::sr25519::verify(
            &fixture.chain_public,
            &payload,
            &signature
        ),
        "signature must verify over the v2 request preimage"
    );
}

fn sample_host_binding_claims() -> HostBindingClaims {
    let host_ref = HostRef {
        host_id: format!("host_{}", "0".repeat(64)),
        host_did: "did:key:test-host".into(),
        host_key_binding_hash: format!("blake2b:{}", "1".repeat(64)),
        generation: 1,
    };
    HostBindingClaims {
        issuer: "did:key:test-authority".into(),
        subject_kind: "service".into(),
        subject_id: "service:base".into(),
        host_id: host_ref.host_id.clone(),
        role: None,
        scope: None,
        workspace: None,
        valid_from: 1_700_000_000,
        valid_until: None,
        binding_state: HostBindingState::Active,
        initial_host_key_binding_hash: format!("blake2b:{}", "2".repeat(64)),
        initial_hkb_generation: 1,
        issuer_host: host_ref,
    }
}

fn sample_host_proof(host_ref: &HostRef) -> HostExecutionProof {
    HostExecutionProof {
        profile: HOST_EXECUTION_PROOF_PROFILE.into(),
        purpose: "host.principal-binding.accept".into(),
        payload_hash: format!("blake2b:{}", "3".repeat(64)),
        host_id: host_ref.host_id.clone(),
        host_did: host_ref.host_did.clone(),
        host_key_binding_hash: host_ref.host_key_binding_hash.clone(),
        generation: host_ref.generation,
        issued_at: 1_700_000_000,
        nonce: "4".repeat(64),
        signature: Vec::new(),
    }
}

#[tokio::test]
async fn service_host_binding_authority_requests_are_signed() {
    let server = MockServer::start().await;
    let claims = sample_host_binding_claims();
    let host_acceptance = sample_host_proof(&claims.issuer_host);
    let binding = PrincipalHostBinding {
        profile: HOST_PRINCIPAL_BINDING_PROFILE.into(),
        claims: claims.clone(),
        authority_proof: HostBindingAuthorityProof::did_key_ed25519(&claims.issuer, "00"),
        issuer_host_proof: sample_host_proof(&claims.issuer_host),
        host_acceptance: host_acceptance.clone(),
    };
    Mock::given(method("POST"))
        .and(path("/service-host-bindings/offer"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "claims": claims.clone() })),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/service-host-bindings"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::to_value(&binding).unwrap()),
        )
        .mount(&server)
        .await;

    let fixture = issuer_fixture(&server, 60).await;
    let sdk = build_centralized_chain_sdk(&fixture.config).unwrap();
    let offered = sdk
        .offer_service_host_binding(
            "service:base",
            &claims.host_id,
            &claims.initial_host_key_binding_hash,
            claims.initial_hkb_generation,
        )
        .await
        .unwrap();
    assert_eq!(offered, claims);
    let issued = sdk
        .issue_service_host_binding(&claims, &host_acceptance)
        .await
        .unwrap();
    assert_eq!(issued, binding);

    let requests = server.received_requests().await.unwrap();
    let offer = requests
        .iter()
        .find(|request| request.url.path() == "/service-host-bindings/offer")
        .unwrap();
    assert_eq!(
        offer.headers.get("x-chain-op").unwrap().to_str().unwrap(),
        "offer_service_host_binding"
    );
    let offer_body: Value = serde_json::from_slice(&offer.body).unwrap();
    assert_eq!(offer_body["service_id"], "service:base");
    assert_eq!(offer_body["host_id"], claims.host_id);
    assert_eq!(offer_body["initial_hkb_generation"], 1);
    let issue = requests
        .iter()
        .find(|request| request.url.path() == "/service-host-bindings")
        .unwrap();
    assert_eq!(
        issue.headers.get("x-chain-op").unwrap().to_str().unwrap(),
        "issue_service_host_binding"
    );
    let issue_body: Value = serde_json::from_slice(&issue.body).unwrap();
    assert_eq!(issue_body["claims"]["subject_id"], "service:base");
    assert!(issue_body.get("host_acceptance").is_some());
}

#[tokio::test]
async fn create_anchor_retries_ambiguous_failure_with_same_idempotency_key() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/anchors"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/anchors"))
        .respond_with(
            ResponseTemplate::new(201)
                .set_body_json(serde_json::json!({ "anchor_id": "anchor:retry" })),
        )
        .with_priority(2)
        .mount(&server)
        .await;

    let fixture = issuer_fixture(&server, 60).await;
    let sdk = build_centralized_chain_sdk(&fixture.config).unwrap();
    let options = AnchorCreateOptions {
        idempotency_key: Some("idem-retry-1".into()),
        ..Default::default()
    };
    let anchor_id = sdk
        .create_anchor_with_options(AnchorType::EmailBinding, "blake2b:retry", 100, options)
        .await
        .unwrap();
    assert_eq!(anchor_id, "anchor:retry");

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2, "one ambiguous failure must be retried");
    for request in requests {
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(body["idempotency_key"], serde_json::json!("idem-retry-1"));
    }
}

#[tokio::test]
async fn revoke_and_renew_hit_expected_paths_and_invalidate_cache() {
    let server = MockServer::start().await;
    let anchor = serde_json::json!({
        "anchor_id": "a1",
        "anchor_type": { "kind": "EmailBinding" },
        "submitter_id": 4,
        "issuer_did": "did:web:mail.example.com:issuer",
        "delegated_by_did": null,
        "payload_hash": "blake2b:deadbeef",
        "revoked": false,
        "created_at": 1000,
        "valid_until": 100
    });
    Mock::given(method("GET"))
        .and(path("/anchors/a1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&anchor))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/anchors/a1/revoke"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/anchors/a1/renew"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
        .expect(1)
        .mount(&server)
        .await;

    let fixture = issuer_fixture(&server, 60).await;
    let sdk = build_centralized_chain_sdk(&fixture.config).unwrap();

    sdk.get_anchor("a1").await.unwrap(); // GET 1（写缓存）
    sdk.revoke_anchor("a1").await.unwrap(); // POST + 失效
    sdk.get_anchor("a1").await.unwrap(); // GET 2
    sdk.renew_anchor("a1", 200).await.unwrap(); // POST

    server.verify().await;
}

#[tokio::test]
async fn participant_update_paths() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/participants/4/controller-did"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
        .expect(1)
        .mount(&server)
        .await;

    let fixture = issuer_fixture(&server, 60).await;
    let sdk = build_centralized_chain_sdk(&fixture.config).unwrap();
    sdk.update_controller_did(4, "did:web:new.example.com", b"proof")
        .await
        .unwrap();

    let requests = server.received_requests().await.unwrap();
    let controller_request = requests
        .iter()
        .find(|request| request.url.path() == "/participants/4/controller-did")
        .expect("controller-did request");
    let body: Value = serde_json::from_slice(&controller_request.body).unwrap();
    assert_eq!(
        body["new_did_signature"],
        serde_json::json!(hex::encode(b"proof"))
    );

    server.verify().await;
}

#[tokio::test]
async fn issuer_cannot_update_others() {
    let server = MockServer::start().await;
    let fixture = issuer_fixture(&server, 60).await;
    let sdk = build_centralized_chain_sdk(&fixture.config).unwrap();

    assert!(matches!(
        sdk.update_controller_did(999, "did:web:evil.example.com", b"proof")
            .await,
        Err(ChainSdkError::Unauthorized(_))
    ));
    assert!(
        server
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty()
    );
}

#[tokio::test]
async fn verifier_write_is_rejected_before_http() {
    let server = MockServer::start().await;
    let sdk = build_centralized_chain_sdk(&verifier_config(&server)).unwrap();

    let error = sdk
        .create_anchor(AnchorType::EmailBinding, "h", 0)
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::Unauthorized(_)));
    assert!(
        server
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty()
    );
}

fn dummy_host_identity_anchor() -> HostIdentityAnchor {
    let host_id = format!("host_{}", "0".repeat(64));
    let nonce = "0".repeat(64);
    let payload_hash = format!("blake2b:{}", "0".repeat(64));
    serde_json::from_value(serde_json::json!({
        "claim": {
            "profile": "host.identity-anchor/v1",
            "host_key_binding": {
                "profile": "host.key-binding/v1",
                "host_id": host_id,
                "host_did": "did:key:test",
                "generation": 1,
                "previous_binding_id": null,
                "previous_host_did": null,
                "issued_at": 100,
                "valid_from": 100,
                "valid_until": null,
                "key_nonce": nonce,
                "host_root_scheme": 1,
                "host_fingerprint_provider": "test.provider",
                "signature": [],
                "rotation_signature": null
            },
            "previous_anchor_id": null,
            "initial_authority_host_bindings": []
        },
        "host_proof": {
            "profile": "host.execution-proof/v1",
            "purpose": "host.identity-anchor",
            "payload_hash": payload_hash,
            "host_id": host_id,
            "host_did": "did:key:test",
            "host_key_binding_hash": payload_hash,
            "generation": 1,
            "issued_at": 100,
            "nonce": nonce,
            "signature": []
        }
    }))
    .unwrap()
}

#[tokio::test]
async fn register_host_identity_anchor_posts_the_host_signed_body() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/host-identity-anchors"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "anchor_id": "anchor:host",
            "attested_anchor": {
                "anchor_json": "{}",
                "proof": {
                    "version": 1,
                    "nonce": "write-nonce",
                    "attested_at": 100,
                    "signer": "did:key:test",
                    "signature": "00"
                }
            }
        })))
        .mount(&server)
        .await;

    let fixture = issuer_fixture(&server, 60).await;
    let sdk = build_centralized_chain_sdk(&fixture.config).unwrap();
    let anchor = dummy_host_identity_anchor();
    let registration = sdk.register_host_identity_anchor(&anchor).await.unwrap();
    assert_eq!(registration.anchor_id, "anchor:host");
    assert_eq!(registration.attested_anchor.proof.nonce, "write-nonce");
    assert_eq!(registration.attested_anchor.proof.signer, "did:key:test");

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(
        request.headers.get("x-chain-op").unwrap().to_str().unwrap(),
        "register_host_identity_anchor"
    );
    assert_eq!(request.url.path(), "/host-identity-anchors");
    let body: Value = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(body, serde_json::to_value(&anchor).unwrap());
}

#[tokio::test]
async fn get_host_identity_status_uses_nonce_get_and_does_not_assert_trust() {
    let server = MockServer::start().await;
    let host_id = format!("host_{}", "1".repeat(64));
    let nonce = "fresh-host-nonce";
    let status_json = serde_json::json!({
        "profile": "host.identity-status/v1",
        "host_id": host_id,
        "host_did": "did:key:test",
        "host_key_binding_hash": "blake2b:test",
        "generation": 1,
        "current_anchor_id": "anchor:host",
        "status": "active",
        "issued_at": 100,
        "valid_until": null
    })
    .to_string();
    let proof = serde_json::json!({
        "version": 1,
        "nonce": nonce,
        "attested_at": 100,
        "signer": "did:key:test",
        "signature": "00"
    });
    let response_body = serde_json::json!({
        "status_json": status_json,
        "proof": proof
    });
    Mock::given(method("GET"))
        .and(path(format!("/hosts/{host_id}/identity-status")))
        .and(query_param("nonce", nonce))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response_body))
        .mount(&server)
        .await;

    let fixture = issuer_fixture(&server, 60).await;
    let sdk = build_centralized_chain_sdk(&fixture.config).unwrap();
    let attested: AttestedHostIdentityStatus =
        sdk.get_host_identity_status(&host_id, nonce).await.unwrap();
    assert_eq!(serde_json::to_value(&attested).unwrap(), response_body);

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].url.path(),
        format!("/hosts/{host_id}/identity-status")
    );
    assert_eq!(requests[0].url.query(), Some("nonce=fresh-host-nonce"));
}
