//! W3C `credentialStatus.anchorId` resolution through chain anchors.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use chain_sdk::config::{
    ChainSdkConfig, ChainSdkMode, DidConfig, KeyVaultConfig, ParticipantConfig, SdkRole,
};
use chain_sdk::{
    AnchorCreateOptions, AnchorSubject, AnchorType, ChainSdk, ChainSdkError, CredentialStatus,
    FailureRule, MockState, VerifiableCredential, build_mock_chain_sdk_with_state,
};
use serde_json::json;

fn temp_vc_path() -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    std::env::temp_dir().join(format!("chain-sdk-vc-{}-{seq}", std::process::id()))
}

fn fixture_config() -> ChainSdkConfig {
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

fn credential(status: Option<serde_json::Value>) -> VerifiableCredential {
    VerifiableCredential {
        context: vec!["https://www.w3.org/ns/credentials/v2".into()],
        id: "urn:example:email-binding-vc:1".into(),
        types: vec!["VerifiableCredential".into(), "EmailBindingVC".into()],
        issuer: "did:web:mail.example.com:issuer".into(),
        issuance_date: "2026-01-01T00:00:00Z".into(),
        expiration_date: None,
        credential_subject: json!({"id": "did:key:zHolder", "email": "alice@example.com"}),
        proof: None,
        credential_status: status,
        anchor_id: None,
        host_proof: None,
    }
}

#[tokio::test]
async fn credential_status_resolves_active_revoked_and_missing_fact_anchors() {
    let state = MockState::from_json_str(include_str!("fixtures/mock_state.json")).unwrap();
    let sdk = build_mock_chain_sdk_with_state(&fixture_config(), state).unwrap();
    let fact_anchor = sdk
        .create_anchor_with_options(
            AnchorType::EmailBinding,
            "blake2b:fact",
            0,
            AnchorCreateOptions {
                subject: Some(AnchorSubject::Email("alice@example.com".into())),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let status = json!({
        "type": "EmailBindingStatus",
        "anchorId": fact_anchor.clone(),
    });
    let vc = credential(Some(status));
    assert_eq!(
        sdk.check_credential_status(&vc).await.unwrap(),
        Some(CredentialStatus::Valid)
    );
    assert_eq!(
        sdk.check_credential_status(&credential(None))
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        sdk.check_credential_status(&credential(Some(json!({
            "type": "EmailBindingStatus",
            "anchorId": "anchor:missing",
        }))))
        .await
        .unwrap(),
        Some(CredentialStatus::Unknown)
    );
    let oversized_entries = (0..9)
        .map(|index| json!({"anchorId": format!("anchor:{index}")}))
        .collect::<Vec<_>>();
    let oversized = credential(Some(serde_json::Value::Array(oversized_entries)));
    assert_eq!(
        sdk.check_credential_status(&oversized).await.unwrap(),
        Some(CredentialStatus::Unknown)
    );

    sdk.revoke_anchor(&fact_anchor).await.unwrap();
    assert_eq!(
        sdk.check_credential_status(&vc).await.unwrap(),
        Some(CredentialStatus::Revoked)
    );
}

#[tokio::test]
async fn credential_status_transport_error_fails_closed() {
    let state = MockState::from_json_str(include_str!("fixtures/mock_state.json")).unwrap();
    let sdk = build_mock_chain_sdk_with_state(&fixture_config(), state).unwrap();
    let fact_anchor = sdk
        .create_anchor_with_options(
            AnchorType::EmailBinding,
            "blake2b:fact",
            0,
            AnchorCreateOptions {
                subject: Some(AnchorSubject::Email("alice@example.com".into())),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let vc = credential(Some(json!({
        "type": "EmailBindingStatus",
        "anchorId": fact_anchor,
    })));
    sdk.add_failure(FailureRule::Specific {
        op: "get_anchor".into(),
        error: "chain read failed".into(),
    })
    .await;

    let error = sdk.check_credential_status(&vc).await.unwrap_err();
    assert!(matches!(error, ChainSdkError::NetworkError(_)));
}
