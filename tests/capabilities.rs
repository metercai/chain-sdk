//! S17：按角色装配（did-resolution 两角色均有；KeyVault / 断言签名仅 Issuer）。
//!
//! 行为断言（集成测试）+ 内部装配断言（`src/config.rs` 单元测试）共同覆盖。

#![allow(deprecated)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use chain_sdk::config::{
    ChainSdkConfig, ChainSdkMode, DidConfig, KeyVaultConfig, ParticipantConfig, SdkRole,
};
use chain_sdk::{AnchorType, AssertionPurpose, ChainSdkError, SdIssueRequest, build_chain_sdk};

fn temp_vc_path() -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    std::env::temp_dir().join(format!("chain-sdk-vc-{}-{seq}", std::process::id()))
}

fn config(role: SdkRole) -> ChainSdkConfig {
    ChainSdkConfig {
        mode: ChainSdkMode::Mock,
        role,
        participant: ParticipantConfig {
            controller_did: "did:web:participant.example.com".into(),
        },
        did: DidConfig {
            vc_storage_path: temp_vc_path(),
        },
        key_vault: KeyVaultConfig {
            scheme: "memory-keystore".into(),
            ..Default::default()
        },
        ..Default::default()
    }
}

#[tokio::test]
async fn verifier_resolves_did_key_without_vault() {
    let sdk = build_chain_sdk(&config(SdkRole::Verifier)).unwrap();
    let public = [7u8; 32];
    let did = did_sdk::keyvault_core::crypto::encode_did_key(&public);
    let resolved = sdk.resolve_did_key(&did).unwrap();
    assert_eq!(resolved.0, public);
}

#[tokio::test]
async fn verifier_cannot_sign_or_write() {
    let sdk = build_chain_sdk(&config(SdkRole::Verifier)).unwrap();
    assert!(matches!(
        sdk.sign_participant_assertion(b"payload", AssertionPurpose::VcIssuance)
            .await,
        Err(ChainSdkError::SignerUnavailable(_))
    ));
    assert!(matches!(
        sdk.create_anchor(chain_sdk::AnchorType::EmailBinding, "h", 0)
            .await,
        Err(ChainSdkError::Unauthorized(_))
    ));
}

#[tokio::test]
async fn issuer_backend_is_readable() {
    let sdk = build_chain_sdk(&config(SdkRole::Issuer)).unwrap();
    // Mock 后端可用（空状态）。
    let error = sdk.get_anchor("anchor:missing").await.unwrap_err();
    assert!(matches!(error, ChainSdkError::AnchorNotFound(_)));
    assert_eq!(sdk.health_check().await.unwrap().mode, "mock");
}

#[tokio::test]
async fn did_web_resolution_rejects_invalid_did() {
    let sdk = build_chain_sdk(&config(SdkRole::Verifier)).unwrap();
    let error = sdk.resolve_did_web("did:web:").await.unwrap_err();
    assert!(matches!(error, ChainSdkError::InvalidArgument(_)));
}

#[tokio::test]
async fn did_web_resolution_rejects_private_hosts() {
    let sdk = build_chain_sdk(&config(SdkRole::Verifier)).unwrap();
    for did in ["did:web:localhost", "did:web:127.0.0.1", "did:web:10.0.0.1"] {
        let error = sdk.resolve_did_web(did).await.unwrap_err();
        assert!(matches!(error, ChainSdkError::InvalidArgument(_)));
    }
}

#[test]
fn build_requires_participant_did() {
    let mut config = config(SdkRole::Verifier);
    config.participant.controller_did.clear();
    let error = build_chain_sdk(&config).err().expect("expected error");
    assert!(matches!(error, ChainSdkError::ConfigError(_)));
}

#[tokio::test]
async fn issuer_signing_capability_gates_participant_assertions() {
    let mut cfg = config(SdkRole::Issuer);
    cfg.capabilities.issuer_signing = false;
    let sdk = build_chain_sdk(&cfg).unwrap();
    let error = sdk
        .sign_participant_assertion(b"payload", AssertionPurpose::VcIssuance)
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::SignerUnavailable(_)));
}

#[tokio::test]
async fn vc_wallet_capability_gates_service_issuance() {
    let mut cfg = config(SdkRole::Issuer);
    cfg.capabilities.vc_wallet = false;
    let sdk = build_chain_sdk(&cfg).unwrap();
    let request = SdIssueRequest {
        credential_type: "IDCardVC".into(),
        subject_did: "did:key:zHolder".into(),
        mandatory_claims: Default::default(),
        disclosable_claims: vec![("name".into(), serde_json::json!("Alice"))],
        anchor_type: AnchorType::IssuedVc,
        valid_until: 0,
        anchor_options: Default::default(),
        idempotency_key: None,
        expiration_date: None,
        credential_status: None,
    };
    let error = sdk.clone().issue_sd_credential(request).await.unwrap_err();
    assert!(matches!(error, ChainSdkError::Unsupported(_)));
}

#[tokio::test]
async fn disabled_issuer_signing_fails_before_anchor_side_effects() {
    let mut cfg = config(SdkRole::Issuer);
    cfg.capabilities.issuer_signing = false;
    let sdk = build_chain_sdk(&cfg).unwrap();
    let before = sdk.list_anchors(None, None).await.unwrap().len();
    let request = SdIssueRequest {
        credential_type: "IDCardVC".into(),
        subject_did: "did:key:zHolder".into(),
        mandatory_claims: Default::default(),
        disclosable_claims: vec![("name".into(), serde_json::json!("Alice"))],
        anchor_type: AnchorType::IssuedVc,
        valid_until: 0,
        anchor_options: Default::default(),
        idempotency_key: None,
        expiration_date: None,
        credential_status: None,
    };
    let error = sdk.clone().issue_sd_credential(request).await.unwrap_err();
    assert!(matches!(error, ChainSdkError::SignerUnavailable(_)));
    assert_eq!(sdk.list_anchors(None, None).await.unwrap().len(), before);
}

#[tokio::test]
async fn did_resolution_capability_gates_resolvers() {
    let mut cfg = config(SdkRole::Verifier);
    cfg.capabilities.did_resolution = false;
    let sdk = build_chain_sdk(&cfg).unwrap();
    let did = did_sdk::keyvault_core::crypto::encode_did_key(&[7u8; 32]);
    let error = sdk.resolve_did_key(&did).unwrap_err();
    assert!(matches!(error, ChainSdkError::Unsupported(_)));
}

#[tokio::test]
async fn preflight_rejects_centralized_verification_without_trust_root() {
    let mut cfg = config(SdkRole::Verifier);
    cfg.mode = ChainSdkMode::Centralized;
    cfg.centralized_endpoint = "http://127.0.0.1:8080".into();
    let sdk = build_chain_sdk(&cfg).unwrap();
    let error = sdk.preflight().await.unwrap_err();
    assert!(matches!(error, ChainSdkError::ConfigError(_)));
}
