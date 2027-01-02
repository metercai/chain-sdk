//! Strict chain-owner signed reads for Provider records and anchors.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use chain_sdk::did_sdk::keyvault_core::crypto::{
    ed25519::sign_with_seed, ed25519_dalek::SigningKey, encode_did_key,
};
use chain_sdk::did_sdk::{
    AnchorProof, AnchorProofRoots, AnchorRecord, AnchorType, VerifiableCredential,
    anchor_payload_hash, anchor_proof_v1_signing_input,
};
use chain_sdk::profile_host::{
    ProfileHostLoopbackAuth, ProfileHostTransportConfig, ProfileHostTransportMode,
};
use chain_sdk::{
    AttestedAnchor, AttestedPersonProvider, ChainOwnerSignedReadClient, ChainSdkError,
    PersonProviderRecord, PersonProviderState,
};
use serde::Serialize;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const NOW: u64 = 1_700_000_000;
const SIGNER: u8 = 0x41;
const OTHER: u8 = 0x42;
const PROVIDER_ID: &str = "phase1-simple";
const ANCHOR_ID: &str = "0x0000000000000000000000000000000000000000000000000000000000000001";
const OTHER_ANCHOR_ID: &str = "0x0000000000000000000000000000000000000000000000000000000000000002";
const PROVIDER_DOMAIN: &str = "PersonProviderAttestation-v1";
const ANCHOR_DOMAIN: &str = "AnchorProof-v1";

const TEST_TLS_ROOT_PEM: &str = concat!(
    "-----BEGIN CERTIFICATE-----\n",
    "MIIDTDCCAjSgAwIBAgIUV5u91Pox6XaknQZVpgf4IK0qsv8wDQYJKoZIhvcNAQEL\n",
    "BQAwGzEZMBcGA1UEAwwQY2hhaW4tb3duZXIudGVzdDAeFw0yNzAxMDIwNDUyNDNa\n",
    "Fw0zNjEyMzAwNDUyNDNaMBsxGTAXBgNVBAMMEGNoYWluLW93bmVyLnRlc3QwggEi\n",
    "MA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCrUOdinD0FUaFQjkNcDbxLLSTf\n",
    "/oscIUoIiB+vZYaekpaJe4wU4zDVlbMJp8DEV0CdqG9EJoBAzOIu7p3SVH4U+xMx\n",
    "jbM8zWijEPqCx8QjDOyoK22DrBUlTGM8IOUYIIgaju6yR3/PtreebzSp15hoBjoM\n",
    "z4ARPNQzoN1J7MzBhaoFd/v6lJiTmd/4MVvGfJDB8G6w2rahCwMd/pFMpZpn9tDU\n",
    "+QaJ9flBXqFKej5ONt0Pq2hm6AwhkDoRAEaa6X0vCSOf3T7k4dehvsS3gTogC3hW\n",
    "j6iRekDBNlhCX9yAFFXUnhl8o9XW5oR71lTzvuOabcPMiMfJ71V/KouJxW6/AgMB\n",
    "AAGjgYcwgYQwHQYDVR0OBBYEFKXaJbiLpH1LKnaQyxJ1b0xhfpJ3MB8GA1UdIwQY\n",
    "MBaAFKXaJbiLpH1LKnaQyxJ1b0xhfpJ3MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0P\n",
    "AQH/BAQDAgEGMCEGA1UdEQQaMBiCEGNoYWluLW93bmVyLnRlc3SHBH8AAAEwDQYJ\n",
    "KoZIhvcNAQELBQADggEBAKfWnA7dYIHfTA4T6bvoJEo5JOEyvAp1Nu1C7EaYoNFk\n",
    "ou2TbtE5Nb8V83uJns8ppKdwbPQVzBt3pFjbr1sLYyzEGP/5XGNllJCB/vxPyqVf\n",
    "ftHFdsRObal9l4lcVnbabBhX7nkvI4XzwRG7XOhwxCle20mn8HtvHrbWhdfTt08I\n",
    "BMIFEHhgYSBfPeaTnSXoipYtJZGlSQTGuKr/Haeg6wfDTovexTH//W8SXD+U8fkG\n",
    "BinZUbkasXPsBtNnKUMtLw69gBIfseRDFCeSELA/KpWjnTUeVvCpesH7f0xOgLpm\n",
    "DKFuhQ2J+hqp70stbSADoy/VH21pSa3BS+3IorjPoKc=\n",
    "-----END CERTIFICATE-----\n",
);

fn seed(tag: u8) -> [u8; 32] {
    [tag; 32]
}

fn signer_did(tag: u8) -> String {
    let key = SigningKey::from_bytes(&seed(tag));
    encode_did_key(&key.verifying_key().to_bytes())
}

fn roots(tag: u8) -> AnchorProofRoots {
    AnchorProofRoots::from_dids([signer_did(tag)]).unwrap()
}

fn nonce(tag: u8) -> String {
    format!("{tag:02x}").repeat(32)
}

fn sign_record(
    domain: &str,
    nonce: &str,
    attested_at: u64,
    record_json: &str,
    tag: u8,
) -> AnchorProof {
    let input = format!("{domain}\n{nonce}\n{attested_at}\n{record_json}");
    let signature = hex::encode(sign_with_seed(&seed(tag), input.as_bytes()));
    AnchorProof {
        version: 1,
        nonce: nonce.to_string(),
        attested_at,
        signer: signer_did(tag),
        signature,
    }
}

fn sign_anchor(nonce: &str, attested_at: u64, anchor_json: &str, tag: u8) -> AnchorProof {
    let input = anchor_proof_v1_signing_input(nonce, attested_at, anchor_json);
    let signature = hex::encode(sign_with_seed(&seed(tag), &input));
    AnchorProof {
        version: 1,
        nonce: nonce.to_string(),
        attested_at,
        signer: signer_did(tag),
        signature,
    }
}

fn provider_record() -> PersonProviderRecord {
    PersonProviderRecord {
        provider_id: PROVIDER_ID.into(),
        display_name: "Phase 1 Simple Provider".into(),
        service_id: "did:web:provider.example".into(),
        verification_method: "did:web:provider.example#person-identity".into(),
        assurance: vec!["phase1-simple".into()],
        auth_endpoint: "https://provider.example/enroll".into(),
        auth_metadata: None,
        state: PersonProviderState::Active,
        is_default: false,
        revision: 1,
        valid_from: 1,
        valid_until: None,
        created_at: 1,
        updated_at: 1,
    }
}

fn attested_provider(
    record: &PersonProviderRecord,
    domain: &str,
    nonce: &str,
    attested_at: u64,
    tag: u8,
) -> AttestedPersonProvider {
    let provider_json = serde_json::to_string(record).unwrap();
    let proof = sign_record(domain, nonce, attested_at, &provider_json, tag);
    AttestedPersonProvider {
        provider_json,
        proof,
    }
}

fn anchor_record(anchor_id: &str, revoked: bool, valid_until: u64) -> AnchorRecord {
    AnchorRecord {
        anchor_id: anchor_id.into(),
        anchor_type: AnchorType::IssuedVc,
        submitter_id: 1,
        issuer_did: "did:web:issuer.example".into(),
        delegated_by_did: None,
        payload_hash: "blake2b:aa".into(),
        revoked,
        created_at: 1,
        valid_until,
        subject: None,
        public_payload: None,
        service_id: None,
        profile: None,
        issuer_host: None,
        issuer_host_proof: None,
        subject_host: None,
    }
}

fn attested_anchor(
    anchor: &AnchorRecord,
    domain: &str,
    nonce: &str,
    attested_at: u64,
    tag: u8,
) -> AttestedAnchor {
    let anchor_json = serde_json::to_string(anchor).unwrap();
    let proof = if domain == ANCHOR_DOMAIN {
        sign_anchor(nonce, attested_at, &anchor_json, tag)
    } else {
        sign_record(domain, nonce, attested_at, &anchor_json, tag)
    };
    AttestedAnchor { anchor_json, proof }
}

fn issued_vc() -> VerifiableCredential {
    VerifiableCredential {
        context: vec!["https://www.w3.org/2018/credentials/v1".into()],
        id: "urn:uuid:strict-read-test".into(),
        types: vec!["VerifiableCredential".into()],
        issuer: "did:web:issuer.example".into(),
        issuance_date: "2023-11-14T22:13:20Z".into(),
        expiration_date: None,
        credential_subject: serde_json::json!({"id": "did:example:subject"}),
        credential_status: None,
        proof: None,
        anchor_id: Some(ANCHOR_ID.into()),
        host_proof: None,
    }
}

fn issued_vc_anchor() -> (VerifiableCredential, AnchorRecord) {
    let credential = issued_vc();
    let mut anchor = anchor_record(ANCHOR_ID, false, 0);
    anchor.payload_hash = anchor_payload_hash(&credential).unwrap();
    (credential, anchor)
}

fn json_response<T: Serialize>(value: &T) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("content-type", "application/json")
        .insert_header("cache-control", "no-store")
        .set_body_json(value)
}

fn client(server: &MockServer, roots: AnchorProofRoots) -> ChainOwnerSignedReadClient {
    ChainOwnerSignedReadClient::with_pinned_transport(
        server.uri(),
        roots,
        ProfileHostTransportConfig::new(Duration::from_secs(5))
            .with_loopback_auth(ProfileHostLoopbackAuth::bearer("test-loopback-token")),
    )
    .unwrap()
}

fn query_nonce(request: &Request) -> String {
    request
        .url
        .query_pairs()
        .find(|(name, _)| name == "nonce")
        .map(|(_, value)| value.into_owned())
        .expect("nonce query parameter")
}

struct SignedProviderResponder {
    record: PersonProviderRecord,
    attested_at: u64,
    tag: u8,
}

impl Respond for SignedProviderResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let nonce = query_nonce(request);
        let attested = attested_provider(
            &self.record,
            PROVIDER_DOMAIN,
            &nonce,
            self.attested_at,
            self.tag,
        );
        json_response(&attested)
    }
}

struct SignedAnchorResponder {
    anchor: AnchorRecord,
    attested_at: u64,
    tag: u8,
}

impl Respond for SignedAnchorResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let nonce = query_nonce(request);
        let attested = attested_anchor(
            &self.anchor,
            ANCHOR_DOMAIN,
            &nonce,
            self.attested_at,
            self.tag,
        );
        json_response(&attested)
    }
}

async fn mount_provider(server: &MockServer, attested: &AttestedPersonProvider) {
    Mock::given(method("GET"))
        .and(path(format!("/person-providers/{PROVIDER_ID}/attested")))
        .respond_with(json_response(attested))
        .mount(server)
        .await;
}

async fn mount_anchor(server: &MockServer, anchor_id: &str, attested: &AttestedAnchor) {
    Mock::given(method("GET"))
        .and(path(format!("/anchors/{anchor_id}/attested")))
        .respond_with(json_response(attested))
        .mount(server)
        .await;
}

fn is_64_lower_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[test]
fn strict_transport_refuses_unpinned_https_remote_http_and_unauthenticated_loopback() {
    let timeout = Duration::from_secs(5);
    let trust = roots(SIGNER);

    assert!(matches!(
        ChainOwnerSignedReadClient::with_pinned_transport(
            "https://chain-owner.example",
            trust.clone(),
            ProfileHostTransportConfig::new(timeout),
        ),
        Err(ChainSdkError::ConfigError(_))
    ));

    let auth = ProfileHostLoopbackAuth::bearer("loopback-secret");
    assert!(matches!(
        ChainOwnerSignedReadClient::with_pinned_transport(
            "http://192.0.2.10:18090",
            trust.clone(),
            ProfileHostTransportConfig::new(timeout).with_loopback_auth(auth.clone()),
        ),
        Err(ChainSdkError::ConfigError(_))
    ));
    assert!(matches!(
        ChainOwnerSignedReadClient::with_pinned_transport(
            "http://localhost:18090",
            trust.clone(),
            ProfileHostTransportConfig::new(timeout).with_loopback_auth(auth.clone()),
        ),
        Err(ChainSdkError::ConfigError(_))
    ));
    assert!(matches!(
        ChainOwnerSignedReadClient::with_pinned_transport(
            "http://127.0.0.1:18090",
            trust.clone(),
            ProfileHostTransportConfig::new(timeout),
        ),
        Err(ChainSdkError::ConfigError(_))
    ));
    assert!(matches!(
        ChainOwnerSignedReadClient::with_pinned_transport(
            "http://127.0.0.1:18090?x=1",
            trust.clone(),
            ProfileHostTransportConfig::new(timeout).with_loopback_auth(auth.clone()),
        ),
        Err(ChainSdkError::ConfigError(_))
    ));
    assert!(matches!(
        ChainOwnerSignedReadClient::with_pinned_transport(
            "http://user:pass@127.0.0.1:18090",
            trust.clone(),
            ProfileHostTransportConfig::new(timeout).with_loopback_auth(auth.clone()),
        ),
        Err(ChainSdkError::ConfigError(_))
    ));

    let tls_config =
        ProfileHostTransportConfig::new(timeout).with_tls_root_pem(TEST_TLS_ROOT_PEM.as_bytes());
    let tls_info = tls_config
        .validate_for_endpoint("https://chain-owner.example")
        .unwrap();
    assert_eq!(tls_info.mode, ProfileHostTransportMode::HttpsPinnedRoots);
    let pinned = ChainOwnerSignedReadClient::with_pinned_transport(
        "https://chain-owner.example",
        trust.clone(),
        tls_config,
    )
    .unwrap();
    assert_eq!(
        pinned.transport_info().mode,
        ProfileHostTransportMode::HttpsPinnedRoots
    );
    assert_eq!(pinned.transport_info().pinned_tls_roots, 1);

    let loopback = ChainOwnerSignedReadClient::with_pinned_transport(
        "http://127.0.0.1:18090/",
        trust.clone(),
        ProfileHostTransportConfig::new(timeout).with_loopback_auth(auth),
    )
    .unwrap();
    assert_eq!(
        loopback.transport_info().mode,
        ProfileHostTransportMode::LoopbackAuthenticated
    );
    assert_eq!(loopback.endpoint(), "http://127.0.0.1:18090");
    assert_eq!(loopback.anchor_proof_roots(), &trust);
    assert_eq!(
        loopback.transport_info().loopback_auth_header.as_deref(),
        Some("authorization")
    );

    assert!(matches!(
        ChainOwnerSignedReadClient::with_pinned_transport(
            "http://127.0.0.1:18090",
            AnchorProofRoots::new(),
            ProfileHostTransportConfig::new(timeout)
                .with_loopback_auth(ProfileHostLoopbackAuth::bearer("loopback-secret")),
        ),
        Err(ChainSdkError::ConfigError(_))
    ));
}

#[tokio::test]
async fn person_provider_read_returns_exact_proof_and_record_and_asserts_request() {
    let server = MockServer::start().await;
    let nonce = nonce(0x11);
    let record = provider_record();
    let attested = attested_provider(&record, PROVIDER_DOMAIN, &nonce, NOW, SIGNER);
    Mock::given(method("GET"))
        .and(path(format!("/person-providers/{PROVIDER_ID}/attested")))
        .and(query_param("nonce", nonce.clone()))
        .respond_with(json_response(&attested))
        .mount(&server)
        .await;

    let verified = client(&server, roots(SIGNER))
        .person_provider_attested_with_nonce_at(PROVIDER_ID, &nonce, NOW)
        .await
        .unwrap();

    assert_eq!(verified.proof, attested.proof);
    assert_eq!(verified.provider_json, attested.provider_json);
    assert_eq!(verified.record, record);
    assert_eq!(verified.attested(), attested);

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.method.as_str(), "GET");
    assert_eq!(
        request.url.path(),
        format!("/person-providers/{PROVIDER_ID}/attested")
    );
    assert_eq!(query_nonce(request), nonce);
    assert_eq!(
        request
            .headers
            .get("cache-control")
            .unwrap()
            .to_str()
            .unwrap(),
        "no-store"
    );
    assert_eq!(
        request
            .headers
            .get("authorization")
            .unwrap()
            .to_str()
            .unwrap(),
        "Bearer test-loopback-token"
    );
}

#[tokio::test]
async fn signed_reads_generate_fresh_64_hex_nonces_per_call() {
    let provider_server = MockServer::start().await;
    let record = provider_record();
    Mock::given(method("GET"))
        .and(path(format!("/person-providers/{PROVIDER_ID}/attested")))
        .respond_with(SignedProviderResponder {
            record,
            attested_at: NOW,
            tag: SIGNER,
        })
        .mount(&provider_server)
        .await;
    let provider_client = client(&provider_server, roots(SIGNER));
    let first = provider_client
        .person_provider_attested_at(PROVIDER_ID, NOW)
        .await
        .unwrap();
    let second = provider_client
        .person_provider_attested_at(PROVIDER_ID, NOW)
        .await
        .unwrap();
    let requests = provider_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    let provider_nonces: Vec<String> = requests.iter().map(query_nonce).collect();
    assert!(provider_nonces.iter().all(|value| is_64_lower_hex(value)));
    assert_ne!(provider_nonces[0], provider_nonces[1]);
    assert_eq!(first.proof.nonce, provider_nonces[0]);
    assert_eq!(second.proof.nonce, provider_nonces[1]);

    let anchor_server = MockServer::start().await;
    let anchor = anchor_record(ANCHOR_ID, false, 0);
    Mock::given(method("GET"))
        .and(path(format!("/anchors/{ANCHOR_ID}/attested")))
        .respond_with(SignedAnchorResponder {
            anchor,
            attested_at: NOW,
            tag: SIGNER,
        })
        .mount(&anchor_server)
        .await;
    let anchor_client = client(&anchor_server, roots(SIGNER));
    let first = anchor_client
        .anchor_attested_at(ANCHOR_ID, NOW)
        .await
        .unwrap();
    let second = anchor_client
        .anchor_attested_at(ANCHOR_ID, NOW)
        .await
        .unwrap();
    let requests = anchor_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    let anchor_nonces: Vec<String> = requests.iter().map(query_nonce).collect();
    assert!(anchor_nonces.iter().all(|value| is_64_lower_hex(value)));
    assert_ne!(anchor_nonces[0], anchor_nonces[1]);
    assert_eq!(first.proof.nonce, anchor_nonces[0]);
    assert_eq!(second.proof.nonce, anchor_nonces[1]);
}

async fn provider_error(
    attested: &AttestedPersonProvider,
    roots_tag: u8,
    provider_id: &str,
    nonce: &str,
    now: u64,
) -> String {
    let server = MockServer::start().await;
    mount_provider(&server, attested).await;
    let error = client(&server, roots(roots_tag))
        .person_provider_attested_with_nonce_at(provider_id, nonce, now)
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::AttestationInvalid(_)));
    error.to_string()
}

#[tokio::test]
async fn person_provider_read_rejects_wrong_root_signer_domain_nonce_time_and_identity() {
    let record = provider_record();
    let read_nonce = nonce(0x11);
    let good = attested_provider(&record, PROVIDER_DOMAIN, &read_nonce, NOW, SIGNER);

    let message = provider_error(&good, OTHER, PROVIDER_ID, &read_nonce, NOW).await;
    assert!(message.contains("not a trusted chain-owner AnchorProof root"));
    let wrong_signer = attested_provider(&record, PROVIDER_DOMAIN, &read_nonce, NOW, OTHER);
    let message = provider_error(&wrong_signer, SIGNER, PROVIDER_ID, &read_nonce, NOW).await;
    assert!(message.contains("not a trusted chain-owner AnchorProof root"));
    let wrong_domain = attested_provider(&record, "WrongDomain-v1", &read_nonce, NOW, SIGNER);
    let message = provider_error(&wrong_domain, SIGNER, PROVIDER_ID, &read_nonce, NOW).await;
    assert!(message.contains("signature verification failed"));
    let wrong_nonce = attested_provider(&record, PROVIDER_DOMAIN, &nonce(0x22), NOW, SIGNER);
    let message = provider_error(&wrong_nonce, SIGNER, PROVIDER_ID, &read_nonce, NOW).await;
    assert!(message.contains("attestation nonce mismatch"));
    let stale = attested_provider(&record, PROVIDER_DOMAIN, &read_nonce, NOW - 301, SIGNER);
    let message = provider_error(&stale, SIGNER, PROVIDER_ID, &read_nonce, NOW).await;
    assert!(message.contains("freshness window"));
    let future = attested_provider(&record, PROVIDER_DOMAIN, &read_nonce, NOW + 301, SIGNER);
    let message = provider_error(&future, SIGNER, PROVIDER_ID, &read_nonce, NOW).await;
    assert!(message.contains("freshness window"));
    let mut wrong_record = record;
    wrong_record.provider_id = "other-provider".into();
    let wrong_id = attested_provider(&wrong_record, PROVIDER_DOMAIN, &read_nonce, NOW, SIGNER);
    let message = provider_error(&wrong_id, SIGNER, PROVIDER_ID, &read_nonce, NOW).await;
    assert!(message.contains("does not match requested"));
}

#[tokio::test]
async fn person_provider_read_does_not_filter_suspended_or_expired_records() {
    let server = MockServer::start().await;
    let nonce = nonce(0x12);
    let mut record = provider_record();
    record.state = PersonProviderState::Suspended;
    record.valid_until = Some(1);
    let attested = attested_provider(&record, PROVIDER_DOMAIN, &nonce, NOW, SIGNER);
    mount_provider(&server, &attested).await;

    let verified = client(&server, roots(SIGNER))
        .person_provider_attested_with_nonce_at(PROVIDER_ID, &nonce, NOW)
        .await
        .unwrap();
    assert_eq!(verified.record.state, PersonProviderState::Suspended);
    assert_eq!(verified.record.valid_until, Some(1));
    assert_eq!(verified.record, record);
}

#[tokio::test]
async fn strict_response_requires_no_store_json_content_type_and_bounded_body() {
    let nonce = nonce(0x13);
    let record = provider_record();
    let attested = attested_provider(&record, PROVIDER_DOMAIN, &nonce, NOW, SIGNER);

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/person-providers/{PROVIDER_ID}/attested")))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .set_body_json(&attested),
        )
        .mount(&server)
        .await;
    let error = client(&server, roots(SIGNER))
        .person_provider_attested_with_nonce_at(PROVIDER_ID, &nonce, NOW)
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::AttestationInvalid(_)));
    assert!(
        error
            .to_string()
            .contains("missing Cache-Control: no-store")
    );

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/person-providers/{PROVIDER_ID}/attested")))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/html")
                .insert_header("cache-control", "no-store")
                .set_body_string(serde_json::to_string(&attested).unwrap()),
        )
        .mount(&server)
        .await;
    let error = client(&server, roots(SIGNER))
        .person_provider_attested_with_nonce_at(PROVIDER_ID, &nonce, NOW)
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::AttestationInvalid(_)));
    assert!(
        error
            .to_string()
            .contains("Content-Type must be application/json")
    );

    let oversized = format!("{{\"pad\":\"{}\"}}", "x".repeat(1024 * 1024));
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/anchors/{ANCHOR_ID}/attested")))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .insert_header("cache-control", "no-store")
                .set_body_string(oversized),
        )
        .mount(&server)
        .await;
    let error = client(&server, roots(SIGNER))
        .anchor_attested_with_nonce_at(ANCHOR_ID, &nonce, NOW)
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::NetworkError(_)));
    assert!(error.to_string().contains("response body exceeds"));
}

#[tokio::test]
async fn redirects_are_refused_and_never_followed() {
    let redirect = MockServer::start().await;
    let target = MockServer::start().await;
    let nonce = nonce(0x14);
    let record = provider_record();
    let attested = attested_provider(&record, PROVIDER_DOMAIN, &nonce, NOW, SIGNER);
    Mock::given(method("GET"))
        .and(path(format!("/person-providers/{PROVIDER_ID}/attested")))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("location", format!("{}/redirected", target.uri())),
        )
        .mount(&redirect)
        .await;
    Mock::given(method("GET"))
        .and(path("/redirected"))
        .respond_with(json_response(&attested))
        .mount(&target)
        .await;

    let error = client(&redirect, roots(SIGNER))
        .person_provider_attested_with_nonce_at(PROVIDER_ID, &nonce, NOW)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ChainSdkError::ProfileHostRejected {
            status: 302,
            ref code,
            ..
        } if code == "UNEXPECTED_REDIRECT"
    ));
    assert!(target.received_requests().await.unwrap().is_empty());
    let requests = redirect.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method.as_str(), "GET");
}

#[tokio::test]
async fn anchor_read_returns_exact_proof_and_anchor_without_claim_or_lifecycle_filtering() {
    let server = MockServer::start().await;
    let nonce = nonce(0x15);
    let anchor = anchor_record(ANCHOR_ID, true, 1);
    let attested = attested_anchor(&anchor, ANCHOR_DOMAIN, &nonce, NOW, SIGNER);
    Mock::given(method("GET"))
        .and(path(format!("/anchors/{ANCHOR_ID}/attested")))
        .and(query_param("nonce", nonce.clone()))
        .respond_with(json_response(&attested))
        .mount(&server)
        .await;

    let verified = client(&server, roots(SIGNER))
        .anchor_attested_with_nonce_at(ANCHOR_ID, &nonce, NOW)
        .await
        .unwrap();
    assert_eq!(verified.proof, attested.proof);
    assert_eq!(verified.anchor_json, attested.anchor_json);
    assert_eq!(verified.anchor, anchor);
    assert_eq!(verified.attested(), attested);

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.method.as_str(), "GET");
    assert_eq!(request.url.path(), format!("/anchors/{ANCHOR_ID}/attested"));
    assert_eq!(query_nonce(request), nonce);
    assert_eq!(
        request
            .headers
            .get("cache-control")
            .unwrap()
            .to_str()
            .unwrap(),
        "no-store"
    );
    assert_eq!(
        request
            .headers
            .get("authorization")
            .unwrap()
            .to_str()
            .unwrap(),
        "Bearer test-loopback-token"
    );
}

async fn anchor_error(
    attested: &AttestedAnchor,
    roots_tag: u8,
    anchor_id: &str,
    nonce: &str,
    now: u64,
) -> String {
    let server = MockServer::start().await;
    mount_anchor(&server, anchor_id, attested).await;
    let error = client(&server, roots(roots_tag))
        .anchor_attested_with_nonce_at(anchor_id, nonce, now)
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::AttestationInvalid(_)));
    error.to_string()
}

#[tokio::test]
async fn anchor_read_rejects_wrong_root_signer_domain_nonce_time_and_identity() {
    let anchor = anchor_record(ANCHOR_ID, false, 0);
    let read_nonce = nonce(0x16);
    let good = attested_anchor(&anchor, ANCHOR_DOMAIN, &read_nonce, NOW, SIGNER);

    let message = anchor_error(&good, OTHER, ANCHOR_ID, &read_nonce, NOW).await;
    assert!(message.contains("not a trusted root"));
    let wrong_signer = attested_anchor(&anchor, ANCHOR_DOMAIN, &read_nonce, NOW, OTHER);
    let message = anchor_error(&wrong_signer, SIGNER, ANCHOR_ID, &read_nonce, NOW).await;
    assert!(message.contains("not a trusted root"));
    let wrong_domain = attested_anchor(&anchor, PROVIDER_DOMAIN, &read_nonce, NOW, SIGNER);
    let message = anchor_error(&wrong_domain, SIGNER, ANCHOR_ID, &read_nonce, NOW).await;
    assert!(message.contains("signature verification failed"));
    let wrong_nonce = attested_anchor(&anchor, ANCHOR_DOMAIN, &nonce(0x23), NOW, SIGNER);
    let message = anchor_error(&wrong_nonce, SIGNER, ANCHOR_ID, &read_nonce, NOW).await;
    assert!(message.contains("nonce does not match"));
    let stale = attested_anchor(&anchor, ANCHOR_DOMAIN, &read_nonce, NOW - 301, SIGNER);
    let message = anchor_error(&stale, SIGNER, ANCHOR_ID, &read_nonce, NOW).await;
    assert!(message.contains("freshness window"));
    let future = attested_anchor(&anchor, ANCHOR_DOMAIN, &read_nonce, NOW + 301, SIGNER);
    let message = anchor_error(&future, SIGNER, ANCHOR_ID, &read_nonce, NOW).await;
    assert!(message.contains("freshness window"));
    let other_id = anchor_record(OTHER_ANCHOR_ID, false, 0);
    let wrong_id = attested_anchor(&other_id, ANCHOR_DOMAIN, &read_nonce, NOW, SIGNER);
    let message = anchor_error(&wrong_id, SIGNER, ANCHOR_ID, &read_nonce, NOW).await;
    assert!(message.contains("anchor id mismatch"));
}

#[tokio::test]
async fn freshness_window_accepts_exact_300_second_edges_for_both_reads() {
    for offset in [-300i64, 300] {
        let attested_at = NOW.checked_add_signed(offset).unwrap();
        let nonce = nonce(0x17);
        let record = provider_record();
        let attested = attested_provider(&record, PROVIDER_DOMAIN, &nonce, attested_at, SIGNER);
        let server = MockServer::start().await;
        mount_provider(&server, &attested).await;
        client(&server, roots(SIGNER))
            .person_provider_attested_with_nonce_at(PROVIDER_ID, &nonce, NOW)
            .await
            .unwrap();

        let anchor = anchor_record(ANCHOR_ID, false, 0);
        let attested = attested_anchor(&anchor, ANCHOR_DOMAIN, &nonce, attested_at, SIGNER);
        let server = MockServer::start().await;
        mount_anchor(&server, ANCHOR_ID, &attested).await;
        client(&server, roots(SIGNER))
            .anchor_attested_with_nonce_at(ANCHOR_ID, &nonce, NOW)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn route_builders_reject_injection_and_keep_safe_routes() {
    let server = MockServer::start().await;
    let nonce = nonce(0x18);
    let client = client(&server, roots(SIGNER));
    for provider_id in [
        "../phase1-simple",
        "phase1/simple",
        "phase1?x=1",
        "phase1#frag",
        "phase1%2Fsimple",
        "default",
        "attested",
    ] {
        let error = client
            .person_provider_attested_with_nonce_at(provider_id, &nonce, NOW)
            .await
            .unwrap_err();
        assert!(
            matches!(error, ChainSdkError::InvalidArgument(_)),
            "{provider_id}: {error}"
        );
    }
    for anchor_id in [
        "../anchor",
        "anchor/1",
        "anchor?x=1",
        "anchor#frag",
        "anchor%2F1",
        ".",
        "..",
        "",
    ] {
        let error = client
            .anchor_attested_with_nonce_at(anchor_id, &nonce, NOW)
            .await
            .unwrap_err();
        assert!(
            matches!(error, ChainSdkError::InvalidArgument(_)),
            "{anchor_id}: {error}"
        );
    }
    assert!(server.received_requests().await.unwrap().is_empty());

    let anchor_id = "anchor:1";
    let anchor = anchor_record(anchor_id, false, 0);
    let attested = attested_anchor(&anchor, ANCHOR_DOMAIN, &nonce, NOW, SIGNER);
    Mock::given(method("GET"))
        .and(path(format!("/anchors/{anchor_id}/attested")))
        .and(query_param("nonce", nonce.clone()))
        .respond_with(json_response(&attested))
        .mount(&server)
        .await;
    let verified = client
        .anchor_attested_with_nonce_at(anchor_id, &nonce, NOW)
        .await
        .unwrap();
    assert_eq!(verified.anchor.anchor_id, anchor_id);
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url.path(), "/anchors/anchor:1/attested");
    assert_eq!(query_nonce(&requests[0]), nonce);
}

#[tokio::test]
async fn not_found_maps_to_provider_and_anchor_errors() {
    let nonce = nonce(0x19);
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/person-providers/{PROVIDER_ID}/attested")))
        .respond_with(
            ResponseTemplate::new(404)
                .insert_header("cache-control", "no-store")
                .insert_header("content-type", "application/json")
                .set_body_json(serde_json::json!({
                    "code": "PERSON_PROVIDER_NOT_FOUND",
                    "message": "missing provider"
                })),
        )
        .mount(&server)
        .await;
    let error = client(&server, roots(SIGNER))
        .person_provider_attested_with_nonce_at(PROVIDER_ID, &nonce, NOW)
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::PersonProviderNotFound(ref id) if id == PROVIDER_ID));

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/anchors/{ANCHOR_ID}/attested")))
        .respond_with(
            ResponseTemplate::new(404)
                .insert_header("cache-control", "no-store")
                .insert_header("content-type", "application/json")
                .set_body_json(serde_json::json!({
                    "code": "ANCHOR_NOT_FOUND",
                    "message": "missing anchor"
                })),
        )
        .mount(&server)
        .await;
    let error = client(&server, roots(SIGNER))
        .anchor_attested_with_nonce_at(ANCHOR_ID, &nonce, NOW)
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::AnchorNotFound(ref id) if id == ANCHOR_ID));
}

#[tokio::test]
async fn issued_vc_helper_checks_typed_claim_and_lifecycle() {
    let (credential, anchor) = issued_vc_anchor();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/anchors/{ANCHOR_ID}/attested")))
        .respond_with(SignedAnchorResponder {
            anchor: anchor.clone(),
            attested_at: NOW,
            tag: SIGNER,
        })
        .mount(&server)
        .await;
    let read_client = client(&server, roots(SIGNER));
    let verified = read_client
        .anchor_attested_issued_vc_at(ANCHOR_ID, &credential, NOW)
        .await
        .unwrap();
    assert_eq!(verified.anchor, anchor);
    assert_eq!(verified.anchor.anchor_type, AnchorType::IssuedVc);

    let mut tampered = credential.clone();
    tampered.credential_subject = serde_json::json!({"id": "did:example:other"});
    let error = read_client
        .anchor_attested_issued_vc_at(ANCHOR_ID, &tampered, NOW)
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::AttestationInvalid(_)));

    let mut revoked = anchor.clone();
    revoked.revoked = true;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/anchors/{ANCHOR_ID}/attested")))
        .respond_with(SignedAnchorResponder {
            anchor: revoked,
            attested_at: NOW,
            tag: SIGNER,
        })
        .mount(&server)
        .await;
    let error = client(&server, roots(SIGNER))
        .anchor_attested_issued_vc_at(ANCHOR_ID, &credential, NOW)
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::AttestationInvalid(_)));
    assert!(error.to_string().contains("revoked"));
}

#[tokio::test]
async fn strict_provider_and_anchor_reads_reject_uppercase_signatures() {
    let read_nonce = nonce(0x1a);

    let record = provider_record();
    let mut provider_attested =
        attested_provider(&record, PROVIDER_DOMAIN, &read_nonce, NOW, SIGNER);
    let uppercase = provider_attested.proof.signature.to_ascii_uppercase();
    assert_ne!(uppercase, provider_attested.proof.signature);
    provider_attested.proof.signature = uppercase;
    let server = MockServer::start().await;
    mount_provider(&server, &provider_attested).await;
    let error = client(&server, roots(SIGNER))
        .person_provider_attested_with_nonce_at(PROVIDER_ID, &read_nonce, NOW)
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::AttestationInvalid(_)));
    assert!(
        error
            .to_string()
            .contains("signature must be exactly 128 lowercase hex characters")
    );

    let anchor = anchor_record(ANCHOR_ID, false, 0);
    let mut anchor_attested = attested_anchor(&anchor, ANCHOR_DOMAIN, &read_nonce, NOW, SIGNER);
    let uppercase = anchor_attested.proof.signature.to_ascii_uppercase();
    assert_ne!(uppercase, anchor_attested.proof.signature);
    anchor_attested.proof.signature = uppercase;
    let server = MockServer::start().await;
    mount_anchor(&server, ANCHOR_ID, &anchor_attested).await;
    let error = client(&server, roots(SIGNER))
        .anchor_attested_with_nonce_at(ANCHOR_ID, &read_nonce, NOW)
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::AttestationInvalid(_)));
    assert!(
        error
            .to_string()
            .contains("anchor proof signature must be exactly 128 lowercase hex characters")
    );
}

#[tokio::test]
async fn strict_provider_and_anchor_reads_reject_unknown_envelope_proof_and_record_fields() {
    let read_nonce = nonce(0x1b);
    let record = provider_record();
    let provider_attested = attested_provider(&record, PROVIDER_DOMAIN, &read_nonce, NOW, SIGNER);

    let mut extra_envelope = serde_json::to_value(&provider_attested).unwrap();
    extra_envelope
        .as_object_mut()
        .unwrap()
        .insert("extra".into(), true.into());
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/person-providers/{PROVIDER_ID}/attested")))
        .respond_with(json_response(&extra_envelope))
        .mount(&server)
        .await;
    let error = client(&server, roots(SIGNER))
        .person_provider_attested_with_nonce_at(PROVIDER_ID, &read_nonce, NOW)
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::AttestationInvalid(_)));
    assert!(error.to_string().contains("unknown field"));

    let mut extra_proof = serde_json::to_value(&provider_attested).unwrap();
    extra_proof["proof"]
        .as_object_mut()
        .unwrap()
        .insert("extra".into(), true.into());
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/person-providers/{PROVIDER_ID}/attested")))
        .respond_with(json_response(&extra_proof))
        .mount(&server)
        .await;
    let error = client(&server, roots(SIGNER))
        .person_provider_attested_with_nonce_at(PROVIDER_ID, &read_nonce, NOW)
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::AttestationInvalid(_)));
    assert!(error.to_string().contains("unknown field"));

    let mut extra_record = serde_json::to_value(&record).unwrap();
    extra_record
        .as_object_mut()
        .unwrap()
        .insert("extra".into(), true.into());
    let provider_json = serde_json::to_string(&extra_record).unwrap();
    let proof = sign_record(PROVIDER_DOMAIN, &read_nonce, NOW, &provider_json, SIGNER);
    let bad_record = AttestedPersonProvider {
        provider_json,
        proof,
    };
    let server = MockServer::start().await;
    mount_provider(&server, &bad_record).await;
    let error = client(&server, roots(SIGNER))
        .person_provider_attested_with_nonce_at(PROVIDER_ID, &read_nonce, NOW)
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::AttestationInvalid(_)));
    assert!(error.to_string().contains("unknown field"));

    let anchor = anchor_record(ANCHOR_ID, false, 0);
    let anchor_attested = attested_anchor(&anchor, ANCHOR_DOMAIN, &read_nonce, NOW, SIGNER);
    let mut extra_envelope = serde_json::to_value(&anchor_attested).unwrap();
    extra_envelope
        .as_object_mut()
        .unwrap()
        .insert("extra".into(), true.into());
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/anchors/{ANCHOR_ID}/attested")))
        .respond_with(json_response(&extra_envelope))
        .mount(&server)
        .await;
    let error = client(&server, roots(SIGNER))
        .anchor_attested_with_nonce_at(ANCHOR_ID, &read_nonce, NOW)
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::AttestationInvalid(_)));
    assert!(error.to_string().contains("unknown field"));

    let mut extra_proof = serde_json::to_value(&anchor_attested).unwrap();
    extra_proof["proof"]
        .as_object_mut()
        .unwrap()
        .insert("extra".into(), true.into());
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/anchors/{ANCHOR_ID}/attested")))
        .respond_with(json_response(&extra_proof))
        .mount(&server)
        .await;
    let error = client(&server, roots(SIGNER))
        .anchor_attested_with_nonce_at(ANCHOR_ID, &read_nonce, NOW)
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::AttestationInvalid(_)));
    assert!(error.to_string().contains("unknown field"));

    let mut extra_record = serde_json::to_value(&anchor).unwrap();
    extra_record
        .as_object_mut()
        .unwrap()
        .insert("extra".into(), true.into());
    let anchor_json = serde_json::to_string(&extra_record).unwrap();
    let bad_record = AttestedAnchor {
        anchor_json: anchor_json.clone(),
        proof: sign_anchor(&read_nonce, NOW, &anchor_json, SIGNER),
    };
    let server = MockServer::start().await;
    mount_anchor(&server, ANCHOR_ID, &bad_record).await;
    let error = client(&server, roots(SIGNER))
        .anchor_attested_with_nonce_at(ANCHOR_ID, &read_nonce, NOW)
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::AttestationInvalid(_)));
    assert!(error.to_string().contains("unknown field"));
}
