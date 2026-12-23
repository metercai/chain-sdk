//! M3 scoped anchor creation retains subject/public_payload in the mock backend.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use chain_sdk::config::{
    ChainSdkConfig, ChainSdkMode, DidConfig, KeyVaultConfig, ParticipantConfig, SdkRole,
};
use chain_sdk::{
    AnchorCreateOptions, AnchorSubject, AnchorType, ChainSdk, HostExecutionProof, HostRef,
    MockState, build_mock_chain_sdk_with_state,
};
use serde_json::json;

fn temp_vc_path() -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    std::env::temp_dir().join(format!("chain-sdk-vc-{}-{seq}", std::process::id()))
}

fn issuer_config() -> ChainSdkConfig {
    ChainSdkConfig {
        mode: ChainSdkMode::Mock,
        role: SdkRole::Issuer,
        participant_id: 4,
        participant: ParticipantConfig {
            controller_did: "did:web:mail.example.com:issuer".into(),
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

fn fixture_state() -> MockState {
    let mut state = MockState::from_json_str(include_str!("fixtures/mock_state.json")).unwrap();
    state
        .registered_anchor_types
        .insert(AnchorType::KeyEncryption);
    state
}

#[tokio::test]
async fn scoped_create_retains_host_evidence_fields() {
    let sdk = build_mock_chain_sdk_with_state(&issuer_config(), fixture_state()).unwrap();
    let host_id = format!("host_{}", "11".repeat(32));
    let issuer_host = HostRef {
        host_id: host_id.clone(),
        host_did: "did:key:z6MkmFTQAcaCqUyvehNZtzRetuhE7Q1UBfGRRymhgNwSNUtP".into(),
        host_key_binding_hash: format!("blake2b:{}", "22".repeat(32)),
        generation: 1,
    };
    let host_proof = HostExecutionProof {
        profile: "host.execution-proof/v1".into(),
        purpose: "anchor.key-encryption.issue".into(),
        payload_hash: format!("blake2b:{}", "33".repeat(32)),
        host_id,
        host_did: issuer_host.host_did.clone(),
        host_key_binding_hash: issuer_host.host_key_binding_hash.clone(),
        generation: 1,
        issued_at: 1_700_000_000,
        nonce: "ab".repeat(32),
        signature: vec![0u8; 64],
    };
    let anchor_id = sdk
        .create_anchor_with_options(
            AnchorType::KeyEncryption,
            "blake2b:hostev",
            0,
            AnchorCreateOptions {
                subject: Some(AnchorSubject::Email("alice@example.com".into())),
                public_payload: Some(json!({"enc_pub_b64": "AAAA"})),
                service_id: Some("service:base".into()),
                profile: Some("anchor.key-encryption/v1".into()),
                issuer_host: Some(issuer_host.clone()),
                issuer_host_proof: Some(host_proof.clone()),
                subject_host: Some(format!("host_{}", "44".repeat(32))),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let record = sdk.get_anchor(&anchor_id).await.unwrap();
    assert_eq!(record.profile.as_deref(), Some("anchor.key-encryption/v1"));
    assert_eq!(record.issuer_host, Some(issuer_host));
    assert_eq!(record.issuer_host_proof, Some(host_proof));
    assert_eq!(
        record.subject_host.as_deref(),
        Some(format!("host_{}", "44".repeat(32)).as_str())
    );
}

#[tokio::test]
async fn scoped_create_persists_subject_and_public_payload() {
    let sdk = build_mock_chain_sdk_with_state(&issuer_config(), fixture_state()).unwrap();
    let anchor_id = sdk
        .create_anchor_with_options(
            AnchorType::KeyEncryption,
            "blake2b:abc",
            0,
            AnchorCreateOptions {
                subject: Some(AnchorSubject::Email("alice@example.com".into())),
                public_payload: Some(json!({"enc_pub_b64": "AAAA"})),
                service_id: Some("service:base".into()),
                idempotency_key: None,
                profile: None,
                issuer_host: None,
                issuer_host_proof: None,
                subject_host: None,
            },
        )
        .await
        .unwrap();

    let record = sdk.get_anchor(&anchor_id).await.unwrap();
    assert_eq!(record.anchor_type, AnchorType::KeyEncryption);
    assert_eq!(
        record.subject,
        Some(AnchorSubject::Email("alice@example.com".into()))
    );
    assert_eq!(record.public_payload, Some(json!({"enc_pub_b64": "AAAA"})));
    assert_eq!(record.service_id.as_deref(), Some("service:base"));
}

#[tokio::test]
async fn legacy_create_still_omits_optional_fields() {
    let sdk = build_mock_chain_sdk_with_state(&issuer_config(), fixture_state()).unwrap();
    let anchor_id = sdk
        .create_anchor(AnchorType::EmailBinding, "blake2b:def", 0)
        .await
        .unwrap();
    let record = sdk.get_anchor(&anchor_id).await.unwrap();
    assert_eq!(record.subject, None);
    assert_eq!(record.public_payload, None);
}

#[tokio::test]
async fn host_subject_anchor_can_be_listed() {
    let mut state = fixture_state();
    state
        .registered_anchor_types
        .insert(AnchorType::HostIdentityAnchor);
    let sdk = build_mock_chain_sdk_with_state(&issuer_config(), state).unwrap();
    let anchor_id = sdk
        .create_anchor_with_options(
            AnchorType::HostIdentityAnchor,
            "blake2b:host",
            0,
            AnchorCreateOptions {
                subject: Some(AnchorSubject::Host("host_abc".into())),
                public_payload: Some(json!({"profile": "host.identity-anchor/v1"})),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let listed = sdk
        .list_anchors_by_subject("HOST_ABC", Some(AnchorType::HostIdentityAnchor))
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].anchor_id, anchor_id);
    assert_eq!(
        listed[0].subject,
        Some(AnchorSubject::Host("host_abc".into()))
    );
}

#[tokio::test]
async fn subject_listing_is_filtered_to_active_subject_matches() {
    let sdk = build_mock_chain_sdk_with_state(&issuer_config(), fixture_state()).unwrap();
    let alice = sdk
        .create_anchor_with_options(
            AnchorType::KeyEncryption,
            "blake2b:alice",
            0,
            AnchorCreateOptions {
                subject: Some(AnchorSubject::Email("alice@example.com".into())),
                public_payload: Some(json!({"enc_pub_b64": "AAAA"})),
                service_id: None,
                idempotency_key: None,
                profile: None,
                issuer_host: None,
                issuer_host_proof: None,
                subject_host: None,
            },
        )
        .await
        .unwrap();
    sdk.create_anchor_with_options(
        AnchorType::KeyEncryption,
        "blake2b:bob",
        0,
        AnchorCreateOptions {
            subject: Some(AnchorSubject::Email("bob@example.com".into())),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let listed = sdk
        .list_anchors_by_subject("ALICE@EXAMPLE.COM", Some(AnchorType::KeyEncryption))
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].anchor_id, alice);
    assert_eq!(
        listed[0].public_payload,
        Some(json!({"enc_pub_b64": "AAAA"}))
    );

    sdk.revoke_anchor(&alice).await.unwrap();
    assert!(
        sdk.list_anchors_by_subject("alice@example.com", None)
            .await
            .unwrap()
            .is_empty()
    );
}
