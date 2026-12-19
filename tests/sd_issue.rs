//! Selective-disclosure issuance (I1–I6): salted hashes, `_sd`, disclosures, unchanged anchor.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine as _;
use chain_sdk::config::{
    ChainSdkConfig, ChainSdkMode, DidConfig, KeyVaultConfig, KeyVaultKeys, ParticipantConfig,
    SdkRole,
};
use chain_sdk::sd::SdIssueRequest;
use chain_sdk::{
    AnchorType, ChainSdk, MockChainSdk, MockState, RequestHandler, SdDisclosure,
    SelectiveDisclosure, build_mock_chain_sdk_with_state,
};
use did_sdk::keyvault_core::{FileKeystore, KeyAlgorithm, KeyNamespace, KeyVault, PublicKey};
use did_sdk::server_request::{AuthorizationResponse, SignatureResponse, VpResponse};
use did_sdk::{
    AuthorizationRequest, AutoConfirmHandler, SignatureRequest, VcIssueRequest, VpRequest,
};
use secrecy::SecretString;

fn temp_vc_path() -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    std::env::temp_dir().join(format!("chain-sdk-vc-{}-{seq}", std::process::id()))
}

fn fixture_state() -> MockState {
    MockState::from_json_str(include_str!("fixtures/mock_state.json")).unwrap()
}

fn fixture_state_with_issuer(issuer: &str) -> MockState {
    let mut state = fixture_state();
    state
        .participants
        .get_mut(&4)
        .expect("fixture participant 4")
        .controller_did = issuer.to_string();
    state.did_participant.insert(issuer.to_string(), 4);
    state
}

struct IssueHandler {
    approve: bool,
    records: Mutex<Vec<(Option<serde_json::Value>, Option<String>)>>,
}

#[async_trait]
impl RequestHandler for IssueHandler {
    async fn on_challenge(
        &self,
        _request: &SignatureRequest<'_>,
    ) -> Result<SignatureResponse, did_sdk::DidSdkError> {
        Ok(SignatureResponse {
            approved: self.approve,
            reason: None,
        })
    }

    async fn on_vp_request(
        &self,
        _request: &VpRequest<'_>,
    ) -> Result<VpResponse, did_sdk::DidSdkError> {
        Ok(VpResponse {
            approved: true,
            reason: None,
        })
    }

    async fn on_authorization_request(
        &self,
        _request: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationResponse, did_sdk::DidSdkError> {
        Ok(AuthorizationResponse {
            approved: true,
            reason: None,
        })
    }

    async fn on_vc_issue(
        &self,
        request: &VcIssueRequest<'_>,
    ) -> Result<AuthorizationResponse, did_sdk::DidSdkError> {
        self.records.lock().unwrap().push((
            request.credential_status.cloned(),
            request.anchor_id.map(str::to_owned),
        ));
        Ok(AuthorizationResponse {
            approved: self.approve,
            reason: None,
        })
    }
}

pub(crate) async fn issuer_sdk() -> (tempfile::TempDir, Arc<MockChainSdk>) {
    issuer_sdk_with_handler(true).await
}

async fn issuer_sdk_with_handler(install_handler: bool) -> (tempfile::TempDir, Arc<MockChainSdk>) {
    let dir = tempfile::tempdir().unwrap();
    let password = SecretString::from("test-password".to_owned());
    let keys_dir = dir.path().join("keys");
    let vault = FileKeystore::new(keys_dir.clone(), password.clone()).unwrap();
    let chain_key = vault
        .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
        .await
        .unwrap();
    let did_key = vault
        .generate(KeyNamespace::ParticipantDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let did_public = match vault.public_key(&did_key).await.unwrap() {
        PublicKey::Ed25519(bytes) => bytes,
        PublicKey::Sr25519(_) => panic!("participant-did key must be ed25519"),
    };
    drop(vault);
    let issuer_did = did_sdk::keyvault_core::crypto::encode_did_key(&did_public);

    let config = ChainSdkConfig {
        mode: ChainSdkMode::Mock,
        role: SdkRole::Issuer,
        participant_id: 4,
        participant: ParticipantConfig {
            controller_did: issuer_did.clone(),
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
                operator: chain_key.0,
                participant_did: did_key.0,
            },
        },
        resolved_password: Some(password),
        ..Default::default()
    };
    let sdk =
        build_mock_chain_sdk_with_state(&config, fixture_state_with_issuer(&issuer_did)).unwrap();
    if install_handler {
        sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    }
    (dir, sdk)
}

pub(crate) fn id_card_request(subject: &str) -> SdIssueRequest {
    let mandatory = serde_json::json!({ "idCardNumber": "110101199001011234" });
    SdIssueRequest {
        credential_type: "IDCardVC".into(),
        subject_did: subject.into(),
        mandatory_claims: mandatory.as_object().cloned().unwrap(),
        disclosable_claims: vec![
            ("name".into(), serde_json::json!("张三")),
            ("gender".into(), serde_json::json!("男")),
            ("birthday".into(), serde_json::json!("1990-01-01")),
            ("blood_type".into(), serde_json::json!("A")),
            ("ethnicity".into(), serde_json::json!("汉族")),
            ("birth_place".into(), serde_json::json!("北京")),
        ],
        anchor_type: AnchorType::IssuedVc,
        valid_until: 0,
        anchor_options: Default::default(),
        expiration_date: Some("2036-01-01T00:00:00Z".into()),
        credential_status: None,
    }
}

#[tokio::test]
async fn issue_builds_sd_array_and_disclosures() {
    let (_dir, sdk) = issuer_sdk().await;
    let holder = did_sdk::keyvault_core::crypto::encode_did_key(&[9u8; 32]);
    let issued = sdk
        .clone()
        .issue_sd_credential(id_card_request(&holder))
        .await
        .unwrap();

    // I1/I2：_sd / _sd_alg 正确。
    let subject = &issued.credential.credential_subject;
    assert_eq!(subject["_sd"].as_array().unwrap().len(), 6);
    assert_eq!(subject["_sd_alg"], chain_sdk::sd::SD_ALG);
    assert_eq!(
        subject["idCardNumber"],
        serde_json::json!("110101199001011234")
    );
    assert_eq!(subject["id"], serde_json::json!(holder));

    // I4：Disclosure 形状与 16 字节盐。
    assert_eq!(issued.disclosures.len(), 6);
    for disclosure in &issued.disclosures {
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&disclosure.salt)
            .unwrap();
        assert_eq!(raw.len(), 16);
    }
    let salts: std::collections::HashSet<_> = issued
        .disclosures
        .iter()
        .map(|disclosure| disclosure.salt.clone())
        .collect();
    assert_eq!(salts.len(), 6);
    let digests: std::collections::HashSet<_> = subject["_sd"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap().to_string())
        .collect();
    assert_eq!(digests.len(), 6);

    // 未披露属性原文不进入 VC。
    let text = serde_json::to_string(&issued.credential).unwrap();
    for secret in ["张三", "1990-01-01", "汉族", "北京"] {
        assert!(!text.contains(secret), "VC must not contain {secret}");
    }

    // I5：锚定哈希覆盖 VC（含 _sd），且与链上记录一致。
    assert!(issued.payload_hash.starts_with("blake2b:"));
    let anchor = sdk.get_anchor(&issued.anchor_id).await.unwrap();
    assert_eq!(anchor.payload_hash, issued.payload_hash);
    assert_eq!(
        issued.credential.anchor_id.as_deref(),
        Some(issued.anchor_id.as_str())
    );
    assert!(!issued.credential.proof.as_ref().unwrap().jws.is_empty());
}

#[tokio::test]
async fn salts_are_independent_across_credentials() {
    let (_dir, sdk) = issuer_sdk().await;
    let holder = did_sdk::keyvault_core::crypto::encode_did_key(&[8u8; 32]);
    let first = sdk
        .clone()
        .issue_sd_credential(id_card_request(&holder))
        .await
        .unwrap();
    let second = sdk
        .clone()
        .issue_sd_credential(id_card_request(&holder))
        .await
        .unwrap();

    // P1：同一主体、同一属性，不同 VC 的盐/哈希不同。
    let names: Vec<&str> = first
        .disclosures
        .iter()
        .map(|disclosure| disclosure.name.as_str())
        .collect();
    for name in names {
        let left = first
            .disclosures
            .iter()
            .find(|disclosure| disclosure.name == name)
            .unwrap();
        let right = second
            .disclosures
            .iter()
            .find(|disclosure| disclosure.name == name)
            .unwrap();
        assert_ne!(left.salt, right.salt);
        assert_ne!(
            chain_sdk::sd::disclosure_digest(left).unwrap(),
            chain_sdk::sd::disclosure_digest(right).unwrap()
        );
    }
    assert_eq!(
        issued_disclosures_present(&first.disclosures),
        issued_disclosures_present(&second.disclosures)
    );
}

fn issued_disclosures_present(disclosures: &[SdDisclosure]) -> bool {
    !disclosures.is_empty()
}

#[tokio::test]
async fn handler_approval_receives_anchor_and_credential_status() {
    let (_dir, sdk) = issuer_sdk().await;
    let handler = Arc::new(IssueHandler {
        approve: true,
        records: Mutex::new(Vec::new()),
    });
    sdk.set_request_handler(handler.clone());
    let holder = did_sdk::keyvault_core::crypto::encode_did_key(&[7u8; 32]);
    let status = serde_json::json!({
        "type": "EmailBindingStatus",
        "anchorId": "fact-anchor:1",
    });
    let mut request = id_card_request(&holder);
    request.credential_status = Some(status.clone());
    request.anchor_options.service_id = Some("service:base".into());

    let issued = sdk.clone().issue_sd_credential(request).await.unwrap();

    assert_eq!(issued.credential.credential_status, Some(status.clone()));
    {
        let records = handler.records.lock().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].0, Some(status));
        assert_eq!(
            records[0].1.as_deref(),
            issued.credential.anchor_id.as_deref()
        );
    }
    let anchor = sdk.get_anchor(&issued.anchor_id).await.unwrap();
    assert_eq!(anchor.service_id.as_deref(), Some("service:base"));
}

#[tokio::test]
async fn handler_rejection_revokes_the_created_anchor() {
    let (_dir, sdk) = issuer_sdk().await;
    let handler = Arc::new(IssueHandler {
        approve: false,
        records: Mutex::new(Vec::new()),
    });
    sdk.set_request_handler(handler.clone());
    let holder = did_sdk::keyvault_core::crypto::encode_did_key(&[6u8; 32]);
    let before = sdk.list_anchors(None, None).await.unwrap().len();

    let error = sdk
        .clone()
        .issue_sd_credential(id_card_request(&holder))
        .await
        .unwrap_err();
    assert!(matches!(error, chain_sdk::ChainSdkError::UserRejected));

    let anchor_id = {
        let records = handler.records.lock().unwrap();
        assert_eq!(records.len(), 1);
        records[0].1.clone().expect("anchor id in issue event")
    };
    let anchor = sdk.get_anchor(&anchor_id).await.unwrap();
    assert!(anchor.revoked);
    let after = sdk.list_anchors(None, None).await.unwrap().len();
    assert_eq!(
        after,
        before + 1,
        "rejected issuance must revoke, not delete"
    );
}

#[tokio::test]
async fn missing_handler_fails_closed_and_revokes_the_created_anchor() {
    let (_dir, sdk) = issuer_sdk_with_handler(false).await;
    let holder = did_sdk::keyvault_core::crypto::encode_did_key(&[5u8; 32]);
    let before = sdk.list_anchors(None, None).await.unwrap();
    let error = sdk
        .clone()
        .issue_sd_credential(id_card_request(&holder))
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        chain_sdk::ChainSdkError::ConfirmationUnavailable
    ));

    let after = sdk.list_anchors(None, None).await.unwrap();
    assert_eq!(after.len(), before.len() + 1);
    let known: std::collections::HashSet<&str> = before
        .iter()
        .map(|anchor| anchor.anchor_id.as_str())
        .collect();
    let created = after
        .iter()
        .find(|anchor| !known.contains(anchor.anchor_id.as_str()))
        .expect("created anchor is recorded for compensation");
    assert!(created.revoked);
}

#[tokio::test]
async fn reserved_mandatory_claims_are_rejected_before_signing() {
    let (_dir, sdk) = issuer_sdk().await;
    let mut request = id_card_request("did:key:zHolder");
    request
        .mandatory_claims
        .insert("_sd".into(), serde_json::json!([]));
    let error = sdk.clone().issue_sd_credential(request).await.unwrap_err();
    assert!(matches!(
        error,
        chain_sdk::ChainSdkError::InvalidArgument(_)
    ));
}
