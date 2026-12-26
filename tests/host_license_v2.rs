//! HostLicense v2 is signed by an Advanced ServiceID did:web method, not a did:key issuer chain.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use chain_sdk::did_sdk::host::HostRef;
use chain_sdk::did_sdk::host::host_id_from_key_seed;
use chain_sdk::did_sdk::keyvault_core::crypto::encode_did_key;
use chain_sdk::did_sdk::keyvault_core::{
    KeyAlgorithm, KeyNamespace, KeyVault, MemoryKeystore, PublicKey,
};
use chain_sdk::{
    DidDocument, HOST_LICENSE_V2_GRANT_PROFILE, HostLicenseV2Claims, HostLicenseV2Grant,
    ServiceIdentity, ServiceIdentityState, ServiceKind, ServiceRole, ServiceRoleBinding,
    ServiceRoleBindingState, VerificationMethod,
};

const SERVICE_ID: &str = "did:web:gateway.example.com";
const ISSUER_MAIL: &str = "did:web:gateway.example.com#issuer-mail";

fn binding(scope: &str) -> ServiceRoleBinding {
    ServiceRoleBinding {
        verification_method: ISSUER_MAIL.into(),
        role: ServiceRole::Issuer,
        scope: Some(scope.into()),
        state: ServiceRoleBindingState::Active,
        authority: "authority".into(),
        epoch: 1,
        valid_from: 0,
        valid_until: None,
    }
}

fn identity(scope: &str) -> ServiceIdentity {
    ServiceIdentity {
        service_id: SERVICE_ID.into(),
        service_name: None,
        service_kind: ServiceKind::BaseGateway,
        role_bindings: vec![binding(scope)],
        state: ServiceIdentityState::Active,
    }
}

fn method(public: [u8; 32]) -> VerificationMethod {
    let did_key = encode_did_key(&public);
    VerificationMethod {
        id: ISSUER_MAIL.into(),
        controller: SERVICE_ID.into(),
        public_key_bytes: did_key
            .strip_prefix("did:key:")
            .map(|encoded| {
                chain_sdk::did_sdk::did::decode_multibase_key(encoded)
                    .unwrap()
                    .to_vec()
            })
            .unwrap(),
    }
}

fn document(public: [u8; 32]) -> DidDocument {
    DidDocument {
        id: SERVICE_ID.into(),
        verification_methods: vec![method(public)],
        authentication: vec![],
        assertion_method: vec![ISSUER_MAIL.into()],
    }
}

#[tokio::test]
async fn host_license_v2_issuer_signature_requires_service_role_binding() {
    let vault = MemoryKeystore::new();
    let key = vault
        .generate(KeyNamespace::ServiceDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let PublicKey::Ed25519(public) = vault.public_key(&key).await.unwrap() else {
        panic!("expected ed25519");
    };
    let host_id = host_id_from_key_seed(&[0x42; 32]);
    let claims = HostLicenseV2Claims {
        issuer_service_id: SERVICE_ID.into(),
        issuer_verification_method: ISSUER_MAIL.into(),
        host_id: host_id.clone(),
        subject_host: host_id.clone(),
        machine_pubkey: "machine".into(),
        hostname: "host.example".into(),
        admin_email: "admin@example.com".into(),
        product_id: "advanced".into(),
        max_domains: 1,
        max_addresses: 1,
        max_daily_emails: 1,
        max_attachments: 1,
        max_attachment_size: 1,
        max_whitelist_entries: 1,
        max_active_boards: 1,
        archive_retention_days: None,
        expires_at: 4_102_444_800,
        hmac_db_context: None,
        hmac_code_context: None,
        issuer_host: HostRef {
            host_id: host_id.clone(),
            host_key_binding_hash:
                "blake2b:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        },
    };
    let input = claims.signing_input().unwrap();
    let signature = vault.sign(&key, &input).await.unwrap().0;
    let grant = HostLicenseV2Grant {
        profile: HOST_LICENSE_V2_GRANT_PROFILE.into(),
        claims,
        issuer_signature: hex::encode(signature),
    };
    let doc = document(public);
    grant
        .verify_issuer_signature(&identity("mail"), &doc, 1_700_000_000)
        .unwrap();
    assert!(
        grant
            .verify_issuer_signature(&identity("other-scope"), &doc, 1_700_000_000)
            .is_err()
    );
}

#[cfg(feature = "test-host-provider")]
struct FixedFingerprintProvider;

#[cfg(feature = "test-host-provider")]
impl chain_sdk::did_sdk::host::HostFingerprintProvider for FixedFingerprintProvider {
    fn provider_id(&self) -> &str {
        "test.provider"
    }

    fn read(&self) -> Result<String, chain_sdk::did_sdk::DidSdkError> {
        Ok("test-fingerprint".into())
    }
}

#[cfg(feature = "test-host-provider")]
#[tokio::test]
async fn host_license_v2_grant_completes_and_delivery_decrypts_for_the_licensed_host() {
    use chain_sdk::did_sdk::host::HostRuntime;
    use chain_sdk::did_sdk::{DidStore, StoreConfig, StoreScope};
    use secrecy::SecretString;
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let store = DidStore::open_file_with_ports(
        &StoreConfig {
            root: dir.path().join("store"),
            scope: StoreScope::for_host_home(&home).unwrap(),
        },
        &SecretString::from("test-host-password".to_string()),
        Some(Arc::new(
            chain_sdk::did_sdk::keyvault_core::MemoryKeystore::new(),
        )),
        None,
    )
    .unwrap();
    let runtime = HostRuntime::initialize_main_with_providers(
        std::fs::canonicalize(&home).unwrap(),
        vec![Arc::new(FixedFingerprintProvider)],
        &store,
    )
    .await
    .unwrap();
    let host = runtime.context();

    let vault = MemoryKeystore::new();
    let key = vault
        .generate(KeyNamespace::ServiceDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let PublicKey::Ed25519(public) = vault.public_key(&key).await.unwrap() else {
        panic!("expected ed25519");
    };
    let claims = HostLicenseV2Claims {
        issuer_service_id: SERVICE_ID.into(),
        issuer_verification_method: ISSUER_MAIL.into(),
        host_id: host.host_id().to_string(),
        subject_host: host.host_id().to_string(),
        machine_pubkey: "machine".into(),
        hostname: "host.example".into(),
        admin_email: "admin@example.com".into(),
        product_id: "advanced".into(),
        max_domains: 1,
        max_addresses: 1,
        max_daily_emails: 1,
        max_attachments: 1,
        max_attachment_size: 1,
        max_whitelist_entries: 1,
        max_active_boards: 1,
        archive_retention_days: None,
        expires_at: 4_102_444_800,
        hmac_db_context: None,
        hmac_code_context: None,
        issuer_host: host.host_ref(),
    };
    let input = claims.signing_input().unwrap();
    let signature = vault.sign(&key, &input).await.unwrap().0;
    let grant = HostLicenseV2Grant {
        profile: HOST_LICENSE_V2_GRANT_PROFILE.into(),
        claims,
        issuer_signature: hex::encode(signature),
    };
    let doc = document(public);
    let identity = identity("mail");

    // The agreement binding is HostKey-signed and commits to the current HostRef.
    let agreement = host.host_key_agreement_binding().unwrap();
    agreement.verify_self().unwrap();
    let delivery = chain_sdk::did_sdk::host::seal_host_license_delivery(
        &agreement,
        serde_json::to_string(&grant).unwrap().as_bytes(),
    )
    .unwrap();
    let plain = host.open_host_license_delivery(&delivery).unwrap();
    let decrypted_grant: HostLicenseV2Grant = serde_json::from_slice(&plain).unwrap();
    assert_eq!(decrypted_grant, grant);

    let completed =
        chain_sdk::complete_host_license_v2_grant(&host, &grant, &identity, &doc, 1_700_000_000)
            .unwrap();
    completed
        .verify_with_context(&identity, &doc, Some(&host.host_ref()), 1_700_000_000)
        .unwrap();
    assert!(
        completed
            .verify_with_context(
                &identity,
                &doc,
                Some(&HostRef {
                    host_id: host.host_id().to_string(),
                    host_key_binding_hash:
                        "blake2b:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                            .into()
                }),
                1_700_000_000
            )
            .is_err()
    );
}
