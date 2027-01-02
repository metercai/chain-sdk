//! Strict chain-owner signed reads for ServiceIdentity and ServiceHostBinding.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chain_sdk::did_sdk::keyvault_core::crypto::{
    ed25519::sign_with_seed, ed25519_dalek::SigningKey, encode_did_key,
};
use chain_sdk::did_sdk::{AnchorProof, AnchorProofRoots};
use chain_sdk::profile_host::{ProfileHostLoopbackAuth, ProfileHostTransportConfig};
use chain_sdk::{
    AttestedService, AttestedServiceHostBinding, ChainOwnerSignedReadClient, ChainSdkError,
    HostRef, ServiceHostBindingEvidence, ServiceIdentity, ServiceIdentityState, ServiceKind,
    ServiceRole, ServiceRoleBinding, ServiceRoleBindingState,
};
use serde::Serialize;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const NOW: u64 = 1_700_000_000;
const SIGNER: u8 = 0x41;
const OTHER: u8 = 0x42;
const HOST_SEED: u8 = 0x51;
const OTHER_HOST_SEED: u8 = 0x52;
const SERVICE_ID: &str = "did:web:gateway.example.com";
const OTHER_SERVICE_ID: &str = "did:web:other.example.com";
const SERVICE_DOMAIN: &str = "ServiceAttestation-v1";
const BINDING_DOMAIN: &str = "ServiceHostBindingAttestation-v1";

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

fn host_did(tag: u8) -> String {
    let key = SigningKey::from_bytes(&seed(tag));
    encode_did_key(&key.verifying_key().to_bytes())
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

fn role_binding(
    suffix: &str,
    role: ServiceRole,
    scope: Option<&str>,
    state: ServiceRoleBindingState,
    epoch: u64,
    valid_from: u64,
    valid_until: Option<u64>,
) -> ServiceRoleBinding {
    ServiceRoleBinding {
        verification_method: format!("{SERVICE_ID}#{suffix}"),
        role,
        scope: scope.map(str::to_owned),
        state,
        authority: format!("5Authority{epoch}"),
        epoch,
        valid_from,
        valid_until,
    }
}

fn service_identity() -> ServiceIdentity {
    ServiceIdentity {
        service_id: SERVICE_ID.into(),
        service_name: Some("Gateway Service".into()),
        service_kind: ServiceKind::BaseGateway,
        role_bindings: vec![
            role_binding(
                "gateway-service",
                ServiceRole::Service,
                None,
                ServiceRoleBindingState::Active,
                3,
                10,
                None,
            ),
            role_binding(
                "gateway-service-old",
                ServiceRole::Service,
                None,
                ServiceRoleBindingState::Revoked,
                2,
                1,
                Some(9),
            ),
            role_binding(
                "issuer-mail",
                ServiceRole::Issuer,
                Some("mail"),
                ServiceRoleBindingState::Active,
                4,
                10,
                Some(NOW + 10_000),
            ),
            role_binding(
                "issuer-legacy",
                ServiceRole::Issuer,
                Some("legacy"),
                ServiceRoleBindingState::Revoked,
                1,
                1,
                Some(5),
            ),
            role_binding(
                "issuer-archive",
                ServiceRole::Issuer,
                Some("archive"),
                ServiceRoleBindingState::Expired,
                1,
                1,
                Some(2),
            ),
        ],
        state: ServiceIdentityState::Active,
    }
}

fn binding_evidence(service_id: &str, host_id: &str) -> ServiceHostBindingEvidence {
    ServiceHostBindingEvidence {
        service_id: service_id.into(),
        host_id: host_id.into(),
        host_key_binding_hash: format!("blake2b:{}", "a".repeat(64)),
        binding_hash: format!("blake2b:{}", "b".repeat(64)),
        // Deliberately expired: this layer must preserve evidence, not enforce lifecycle policy.
        valid_until: Some(1),
    }
}

fn attested_service(
    identity: &ServiceIdentity,
    domain: &str,
    nonce: &str,
    attested_at: u64,
    tag: u8,
) -> AttestedService {
    let service_json = serde_json::to_string(identity).unwrap();
    let proof = sign_record(domain, nonce, attested_at, &service_json, tag);
    AttestedService {
        service_json,
        proof,
    }
}

fn attested_binding(
    binding: &ServiceHostBindingEvidence,
    domain: &str,
    nonce: &str,
    attested_at: u64,
    tag: u8,
) -> AttestedServiceHostBinding {
    let binding_json = serde_json::to_string(binding).unwrap();
    let proof = sign_record(domain, nonce, attested_at, &binding_json, tag);
    AttestedServiceHostBinding {
        binding_json,
        proof,
    }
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

fn assert_signed_get(request: &Request, expected_path: &str, expected_nonce: &str) {
    assert_eq!(request.method.as_str(), "GET");
    assert_eq!(request.url.path(), expected_path);
    assert_eq!(query_nonce(request), expected_nonce);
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

fn is_64_lower_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

struct SignedServiceResponder {
    identity: ServiceIdentity,
    attested_at: u64,
    tag: u8,
}

impl Respond for SignedServiceResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let nonce = query_nonce(request);
        let attested = attested_service(
            &self.identity,
            SERVICE_DOMAIN,
            &nonce,
            self.attested_at,
            self.tag,
        );
        json_response(&attested)
    }
}

struct SignedBindingResponder {
    binding: ServiceHostBindingEvidence,
    attested_at: u64,
    tag: u8,
}

impl Respond for SignedBindingResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let nonce = query_nonce(request);
        let attested = attested_binding(
            &self.binding,
            BINDING_DOMAIN,
            &nonce,
            self.attested_at,
            self.tag,
        );
        json_response(&attested)
    }
}

async fn mount_service(server: &MockServer, attested: &AttestedService) {
    Mock::given(method("GET"))
        .and(path(format!("/services/{SERVICE_ID}/attested")))
        .respond_with(json_response(attested))
        .mount(server)
        .await;
}

async fn mount_binding(server: &MockServer, host_id: &str, attested: &AttestedServiceHostBinding) {
    Mock::given(method("GET"))
        .and(path(format!(
            "/services/{SERVICE_ID}/host-bindings/{host_id}/attested"
        )))
        .respond_with(json_response(attested))
        .mount(server)
        .await;
}

#[tokio::test]
async fn service_identity_read_returns_exact_proof_and_full_role_history() {
    let server = MockServer::start().await;
    let read_nonce = nonce(0x61);
    let identity = service_identity();
    let attested = attested_service(&identity, SERVICE_DOMAIN, &read_nonce, NOW, SIGNER);
    Mock::given(method("GET"))
        .and(path(format!("/services/{SERVICE_ID}/attested")))
        .and(query_param("nonce", read_nonce.clone()))
        .respond_with(json_response(&attested))
        .mount(&server)
        .await;

    let verified = client(&server, roots(SIGNER))
        .service_identity_attested_with_nonce_at(SERVICE_ID, &read_nonce, NOW)
        .await
        .unwrap();

    assert_eq!(verified.proof, attested.proof);
    assert_eq!(verified.service_json, attested.service_json);
    assert_eq!(verified.identity, identity);
    assert_eq!(verified.identity.role_bindings, identity.role_bindings);
    assert_eq!(verified.identity.role_bindings.len(), 5);
    assert_eq!(
        verified
            .identity
            .role_bindings
            .iter()
            .map(|binding| binding.state)
            .collect::<Vec<_>>(),
        vec![
            ServiceRoleBindingState::Active,
            ServiceRoleBindingState::Revoked,
            ServiceRoleBindingState::Active,
            ServiceRoleBindingState::Revoked,
            ServiceRoleBindingState::Expired,
        ]
    );
    assert_eq!(
        verified
            .identity
            .role_bindings
            .iter()
            .map(|binding| binding.scope.as_deref())
            .collect::<Vec<_>>(),
        vec![None, None, Some("mail"), Some("legacy"), Some("archive")]
    );
    assert_eq!(verified.attested(), attested);
    assert_eq!(verified.into_attested(), attested);

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_signed_get(
        &requests[0],
        &format!("/services/{SERVICE_ID}/attested"),
        &read_nonce,
    );
}

#[tokio::test]
async fn service_host_binding_read_returns_exact_proof_and_evidence() {
    let server = MockServer::start().await;
    let host_id = host_did(HOST_SEED);
    let read_nonce = nonce(0x62);
    let evidence = binding_evidence(SERVICE_ID, &host_id);
    let attested = attested_binding(&evidence, BINDING_DOMAIN, &read_nonce, NOW, SIGNER);
    Mock::given(method("GET"))
        .and(path(format!(
            "/services/{SERVICE_ID}/host-bindings/{host_id}/attested"
        )))
        .and(query_param("nonce", read_nonce.clone()))
        .respond_with(json_response(&attested))
        .mount(&server)
        .await;

    let verified = client(&server, roots(SIGNER))
        .service_host_binding_attested_with_nonce_at(SERVICE_ID, &host_id, &read_nonce, NOW)
        .await
        .unwrap();

    assert_eq!(verified.proof, attested.proof);
    assert_eq!(verified.binding_json, attested.binding_json);
    assert_eq!(verified.binding, evidence);
    assert_eq!(verified.binding.valid_until, Some(1));
    assert_eq!(verified.attested(), attested);
    assert_eq!(verified.into_attested(), attested);

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_signed_get(
        &requests[0],
        &format!("/services/{SERVICE_ID}/host-bindings/{host_id}/attested"),
        &read_nonce,
    );
}

#[tokio::test]
async fn service_host_binding_for_host_binds_exact_host_ref_and_rejects_wrong_hkb() {
    let host_id = host_did(HOST_SEED);
    let read_nonce = nonce(0x71);
    let evidence = binding_evidence(SERVICE_ID, &host_id);
    let expected_host = HostRef {
        host_id: host_id.clone(),
        host_key_binding_hash: evidence.host_key_binding_hash.clone(),
    };
    let attested = attested_binding(&evidence, BINDING_DOMAIN, &read_nonce, NOW, SIGNER);
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/services/{SERVICE_ID}/host-bindings/{host_id}/attested"
        )))
        .and(query_param("nonce", read_nonce.clone()))
        .respond_with(json_response(&attested))
        .mount(&server)
        .await;

    let verified = client(&server, roots(SIGNER))
        .service_host_binding_attested_for_host_with_nonce_at(
            SERVICE_ID,
            &expected_host,
            &read_nonce,
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(verified.proof, attested.proof);
    assert_eq!(verified.binding_json, attested.binding_json);
    assert_eq!(verified.binding, evidence);
    assert_eq!(verified.attested(), attested);
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_signed_get(
        &requests[0],
        &format!("/services/{SERVICE_ID}/host-bindings/{host_id}/attested"),
        &read_nonce,
    );

    let responder_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/services/{SERVICE_ID}/host-bindings/{host_id}/attested"
        )))
        .respond_with(SignedBindingResponder {
            binding: evidence.clone(),
            attested_at: NOW,
            tag: SIGNER,
        })
        .mount(&responder_server)
        .await;
    let verified = client(&responder_server, roots(SIGNER))
        .service_host_binding_attested_for_host_at(SERVICE_ID, &expected_host, NOW)
        .await
        .unwrap();
    let requests = responder_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert!(is_64_lower_hex(&query_nonce(&requests[0])));
    assert_eq!(verified.proof.nonce, query_nonce(&requests[0]));

    let mut wrong_evidence = evidence.clone();
    wrong_evidence.host_key_binding_hash = format!("blake2b:{}", "c".repeat(64));
    let wrong_attested =
        attested_binding(&wrong_evidence, BINDING_DOMAIN, &read_nonce, NOW, SIGNER);
    let server = MockServer::start().await;
    mount_binding(&server, &host_id, &wrong_attested).await;
    let error = client(&server, roots(SIGNER))
        .service_host_binding_attested_for_host_with_nonce_at(
            SERVICE_ID,
            &expected_host,
            &read_nonce,
            NOW,
        )
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::AttestationInvalid(_)));
    assert!(
        error
            .to_string()
            .contains("does not match the requested service/HostRef")
    );
}

#[tokio::test]
async fn signed_service_reads_generate_fresh_64_hex_nonces_per_call() {
    let service_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/services/{SERVICE_ID}/attested")))
        .respond_with(SignedServiceResponder {
            identity: service_identity(),
            attested_at: NOW,
            tag: SIGNER,
        })
        .mount(&service_server)
        .await;
    let service_client = client(&service_server, roots(SIGNER));
    let first = service_client
        .service_identity_attested_at(SERVICE_ID, NOW)
        .await
        .unwrap();
    let second = service_client
        .service_identity_attested_at(SERVICE_ID, NOW)
        .await
        .unwrap();
    let requests = service_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    let service_nonces: Vec<String> = requests.iter().map(query_nonce).collect();
    assert!(service_nonces.iter().all(|value| is_64_lower_hex(value)));
    assert_ne!(service_nonces[0], service_nonces[1]);
    assert_eq!(first.proof.nonce, service_nonces[0]);
    assert_eq!(second.proof.nonce, service_nonces[1]);

    let binding_server = MockServer::start().await;
    let host_id = host_did(HOST_SEED);
    Mock::given(method("GET"))
        .and(path(format!(
            "/services/{SERVICE_ID}/host-bindings/{host_id}/attested"
        )))
        .respond_with(SignedBindingResponder {
            binding: binding_evidence(SERVICE_ID, &host_id),
            attested_at: NOW,
            tag: SIGNER,
        })
        .mount(&binding_server)
        .await;
    let binding_client = client(&binding_server, roots(SIGNER));
    let first = binding_client
        .service_host_binding_attested_at(SERVICE_ID, &host_id, NOW)
        .await
        .unwrap();
    let second = binding_client
        .service_host_binding_attested_at(SERVICE_ID, &host_id, NOW)
        .await
        .unwrap();
    let requests = binding_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    let binding_nonces: Vec<String> = requests.iter().map(query_nonce).collect();
    assert!(binding_nonces.iter().all(|value| is_64_lower_hex(value)));
    assert_ne!(binding_nonces[0], binding_nonces[1]);
    assert_eq!(first.proof.nonce, binding_nonces[0]);
    assert_eq!(second.proof.nonce, binding_nonces[1]);
}

#[tokio::test]
async fn wall_clock_service_wrappers_read_with_fresh_nonces() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let service_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/services/{SERVICE_ID}/attested")))
        .respond_with(SignedServiceResponder {
            identity: service_identity(),
            attested_at: now,
            tag: SIGNER,
        })
        .mount(&service_server)
        .await;
    let verified = client(&service_server, roots(SIGNER))
        .service_identity_attested(SERVICE_ID)
        .await
        .unwrap();
    let requests = service_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert!(is_64_lower_hex(&query_nonce(&requests[0])));
    assert_eq!(verified.proof.nonce, query_nonce(&requests[0]));

    let binding_server = MockServer::start().await;
    let host_id = host_did(HOST_SEED);
    Mock::given(method("GET"))
        .and(path(format!(
            "/services/{SERVICE_ID}/host-bindings/{host_id}/attested"
        )))
        .respond_with(SignedBindingResponder {
            binding: binding_evidence(SERVICE_ID, &host_id),
            attested_at: now,
            tag: SIGNER,
        })
        .mount(&binding_server)
        .await;
    let verified = client(&binding_server, roots(SIGNER))
        .service_host_binding_attested(SERVICE_ID, &host_id)
        .await
        .unwrap();
    let requests = binding_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert!(is_64_lower_hex(&query_nonce(&requests[0])));
    assert_eq!(verified.proof.nonce, query_nonce(&requests[0]));
}

async fn service_error(
    attested: &AttestedService,
    roots_tag: u8,
    service_id: &str,
    nonce: &str,
    now: u64,
) -> String {
    let server = MockServer::start().await;
    mount_service(&server, attested).await;
    let error = client(&server, roots(roots_tag))
        .service_identity_attested_with_nonce_at(service_id, nonce, now)
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::AttestationInvalid(_)));
    error.to_string()
}

async fn binding_error(
    attested: &AttestedServiceHostBinding,
    roots_tag: u8,
    host_id: &str,
    service_id: &str,
    nonce: &str,
    now: u64,
) -> String {
    let server = MockServer::start().await;
    mount_binding(&server, host_id, attested).await;
    let error = client(&server, roots(roots_tag))
        .service_host_binding_attested_with_nonce_at(service_id, host_id, nonce, now)
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::AttestationInvalid(_)));
    error.to_string()
}

async fn service_response_error(response: ResponseTemplate) -> ChainSdkError {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/services/{SERVICE_ID}/attested")))
        .respond_with(response)
        .mount(&server)
        .await;
    client(&server, roots(SIGNER))
        .service_identity_attested_with_nonce_at(SERVICE_ID, &nonce(0x6d), NOW)
        .await
        .unwrap_err()
}

async fn binding_response_error(host_id: &str, response: ResponseTemplate) -> ChainSdkError {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/services/{SERVICE_ID}/host-bindings/{host_id}/attested"
        )))
        .respond_with(response)
        .mount(&server)
        .await;
    client(&server, roots(SIGNER))
        .service_host_binding_attested_with_nonce_at(SERVICE_ID, host_id, &nonce(0x6d), NOW)
        .await
        .unwrap_err()
}

async fn assert_service_unknown_field_rejected(response: ResponseTemplate) {
    let error = service_response_error(response).await;
    assert!(matches!(error, ChainSdkError::AttestationInvalid(_)));
    assert!(error.to_string().contains("unknown field"), "{error}");
}

async fn assert_binding_unknown_field_rejected(host_id: &str, response: ResponseTemplate) {
    let error = binding_response_error(host_id, response).await;
    assert!(matches!(error, ChainSdkError::AttestationInvalid(_)));
    assert!(error.to_string().contains("unknown field"), "{error}");
}

#[tokio::test]
async fn service_identity_read_rejects_wrong_root_signer_domain_nonce_time_and_id() {
    let identity = service_identity();
    let read_nonce = nonce(0x63);
    let good = attested_service(&identity, SERVICE_DOMAIN, &read_nonce, NOW, SIGNER);

    let message = service_error(&good, OTHER, SERVICE_ID, &read_nonce, NOW).await;
    assert!(message.contains("not a trusted chain-owner AnchorProof root"));
    let wrong_signer = attested_service(&identity, SERVICE_DOMAIN, &read_nonce, NOW, OTHER);
    let message = service_error(&wrong_signer, SIGNER, SERVICE_ID, &read_nonce, NOW).await;
    assert!(message.contains("not a trusted chain-owner AnchorProof root"));
    let wrong_domain = attested_service(&identity, "WrongDomain-v1", &read_nonce, NOW, SIGNER);
    let message = service_error(&wrong_domain, SIGNER, SERVICE_ID, &read_nonce, NOW).await;
    assert!(message.contains("signature verification failed"));
    let wrong_nonce = attested_service(&identity, SERVICE_DOMAIN, &nonce(0x64), NOW, SIGNER);
    let message = service_error(&wrong_nonce, SIGNER, SERVICE_ID, &read_nonce, NOW).await;
    assert!(message.contains("attestation nonce mismatch"));
    let stale = attested_service(&identity, SERVICE_DOMAIN, &read_nonce, NOW - 301, SIGNER);
    let message = service_error(&stale, SIGNER, SERVICE_ID, &read_nonce, NOW).await;
    assert!(message.contains("freshness window"));
    let future = attested_service(&identity, SERVICE_DOMAIN, &read_nonce, NOW + 301, SIGNER);
    let message = service_error(&future, SIGNER, SERVICE_ID, &read_nonce, NOW).await;
    assert!(message.contains("freshness window"));
    let mut wrong_identity = identity.clone();
    wrong_identity.service_id = OTHER_SERVICE_ID.into();
    let wrong_id = attested_service(&wrong_identity, SERVICE_DOMAIN, &read_nonce, NOW, SIGNER);
    let message = service_error(&wrong_id, SIGNER, SERVICE_ID, &read_nonce, NOW).await;
    assert!(message.contains("does not match requested"));
    let mut wrong_version = good.clone();
    wrong_version.proof.version = 2;
    let message = service_error(&wrong_version, SIGNER, SERVICE_ID, &read_nonce, NOW).await;
    assert!(message.contains("unsupported attestation proof version"));
}

#[tokio::test]
async fn service_host_binding_read_rejects_wrong_root_signer_domain_nonce_time_and_ids() {
    let host_id = host_did(HOST_SEED);
    let other_host_id = host_did(OTHER_HOST_SEED);
    let read_nonce = nonce(0x65);
    let good_evidence = binding_evidence(SERVICE_ID, &host_id);
    let good = attested_binding(&good_evidence, BINDING_DOMAIN, &read_nonce, NOW, SIGNER);

    let message = binding_error(&good, OTHER, &host_id, SERVICE_ID, &read_nonce, NOW).await;
    assert!(message.contains("not a trusted chain-owner AnchorProof root"));
    let wrong_signer = attested_binding(&good_evidence, BINDING_DOMAIN, &read_nonce, NOW, OTHER);
    let message = binding_error(
        &wrong_signer,
        SIGNER,
        &host_id,
        SERVICE_ID,
        &read_nonce,
        NOW,
    )
    .await;
    assert!(message.contains("not a trusted chain-owner AnchorProof root"));
    let wrong_domain = attested_binding(&good_evidence, "WrongDomain-v1", &read_nonce, NOW, SIGNER);
    let message = binding_error(
        &wrong_domain,
        SIGNER,
        &host_id,
        SERVICE_ID,
        &read_nonce,
        NOW,
    )
    .await;
    assert!(message.contains("signature verification failed"));
    let wrong_nonce = attested_binding(&good_evidence, BINDING_DOMAIN, &nonce(0x66), NOW, SIGNER);
    let message = binding_error(&wrong_nonce, SIGNER, &host_id, SERVICE_ID, &read_nonce, NOW).await;
    assert!(message.contains("attestation nonce mismatch"));
    let stale = attested_binding(
        &good_evidence,
        BINDING_DOMAIN,
        &read_nonce,
        NOW - 301,
        SIGNER,
    );
    let message = binding_error(&stale, SIGNER, &host_id, SERVICE_ID, &read_nonce, NOW).await;
    assert!(message.contains("freshness window"));
    let future = attested_binding(
        &good_evidence,
        BINDING_DOMAIN,
        &read_nonce,
        NOW + 301,
        SIGNER,
    );
    let message = binding_error(&future, SIGNER, &host_id, SERVICE_ID, &read_nonce, NOW).await;
    assert!(message.contains("freshness window"));
    let wrong_service = attested_binding(
        &binding_evidence(OTHER_SERVICE_ID, &host_id),
        BINDING_DOMAIN,
        &read_nonce,
        NOW,
        SIGNER,
    );
    let message = binding_error(
        &wrong_service,
        SIGNER,
        &host_id,
        SERVICE_ID,
        &read_nonce,
        NOW,
    )
    .await;
    assert!(message.contains("does not match the requested service/host"));
    let wrong_host = attested_binding(
        &binding_evidence(SERVICE_ID, &other_host_id),
        BINDING_DOMAIN,
        &read_nonce,
        NOW,
        SIGNER,
    );
    let message = binding_error(&wrong_host, SIGNER, &host_id, SERVICE_ID, &read_nonce, NOW).await;
    assert!(message.contains("does not match the requested service/host"));
    let mut empty_binding_hash = good_evidence.clone();
    empty_binding_hash.binding_hash = "   ".into();
    let empty_hash = attested_binding(
        &empty_binding_hash,
        BINDING_DOMAIN,
        &read_nonce,
        NOW,
        SIGNER,
    );
    let message = binding_error(&empty_hash, SIGNER, &host_id, SERVICE_ID, &read_nonce, NOW).await;
    assert!(message.contains("binding_hash must be exactly blake2b:<64 lowercase hex>"));
    let mut empty_host_key_hash = good_evidence.clone();
    empty_host_key_hash.host_key_binding_hash = "   ".into();
    let empty_host_key = attested_binding(
        &empty_host_key_hash,
        BINDING_DOMAIN,
        &read_nonce,
        NOW,
        SIGNER,
    );
    let message = binding_error(
        &empty_host_key,
        SIGNER,
        &host_id,
        SERVICE_ID,
        &read_nonce,
        NOW,
    )
    .await;
    assert!(message.contains("host_key_binding_hash must be exactly blake2b:<64 lowercase hex>"));
    let mut wrong_version = good.clone();
    wrong_version.proof.version = 2;
    let message = binding_error(
        &wrong_version,
        SIGNER,
        &host_id,
        SERVICE_ID,
        &read_nonce,
        NOW,
    )
    .await;
    assert!(message.contains("unsupported attestation proof version"));
}

#[tokio::test]
async fn service_host_binding_digests_must_be_exact_blake2b_lowercase_hex() {
    let host_id = host_did(HOST_SEED);
    let read_nonce = nonce(0x70);
    let base = binding_evidence(SERVICE_ID, &host_id);
    for invalid in [
        "a".repeat(64),
        format!("blake2b:{}", "A".repeat(64)),
        format!("blake2b:{}", "a".repeat(63)),
        format!("blake2b:{}", "a".repeat(65)),
        format!("blake2b:{}", "g".repeat(64)),
        format!("BLAKE2B:{}", "a".repeat(64)),
    ] {
        let mut evidence = base.clone();
        evidence.binding_hash = invalid;
        let attested = attested_binding(&evidence, BINDING_DOMAIN, &read_nonce, NOW, SIGNER);
        let message =
            binding_error(&attested, SIGNER, &host_id, SERVICE_ID, &read_nonce, NOW).await;
        assert!(
            message.contains("binding_hash must be exactly blake2b:<64 lowercase hex>"),
            "{message}"
        );
    }
    for invalid in [
        "a".repeat(64),
        format!("blake2b:{}", "A".repeat(64)),
        format!("blake2b:{}", "a".repeat(63)),
        format!("blake2b:{}", "a".repeat(65)),
        format!("blake2b:{}", "g".repeat(64)),
        format!("BLAKE2B:{}", "a".repeat(64)),
    ] {
        let mut evidence = base.clone();
        evidence.host_key_binding_hash = invalid;
        let attested = attested_binding(&evidence, BINDING_DOMAIN, &read_nonce, NOW, SIGNER);
        let message =
            binding_error(&attested, SIGNER, &host_id, SERVICE_ID, &read_nonce, NOW).await;
        assert!(
            message.contains("host_key_binding_hash must be exactly blake2b:<64 lowercase hex>"),
            "{message}"
        );
    }
}

#[tokio::test]
async fn strict_service_reads_reject_unknown_envelope_proof_and_record_fields() {
    let read_nonce = nonce(0x6d);
    let host_id = host_did(HOST_SEED);
    let identity = service_identity();
    let service_attested = attested_service(&identity, SERVICE_DOMAIN, &read_nonce, NOW, SIGNER);
    let evidence = binding_evidence(SERVICE_ID, &host_id);
    let binding_attested = attested_binding(&evidence, BINDING_DOMAIN, &read_nonce, NOW, SIGNER);

    let mut extra_envelope = serde_json::to_value(&service_attested).unwrap();
    extra_envelope
        .as_object_mut()
        .unwrap()
        .insert("extra".into(), true.into());
    assert_service_unknown_field_rejected(json_response(&extra_envelope)).await;

    let mut extra_proof = serde_json::to_value(&service_attested).unwrap();
    extra_proof["proof"]
        .as_object_mut()
        .unwrap()
        .insert("extra".into(), true.into());
    assert_service_unknown_field_rejected(json_response(&extra_proof)).await;

    let mut extra_record = serde_json::to_value(&identity).unwrap();
    extra_record
        .as_object_mut()
        .unwrap()
        .insert("extra".into(), true.into());
    let service_json = serde_json::to_string(&extra_record).unwrap();
    let proof = sign_record(SERVICE_DOMAIN, &read_nonce, NOW, &service_json, SIGNER);
    let bad_record = AttestedService {
        service_json,
        proof,
    };
    assert_service_unknown_field_rejected(json_response(&bad_record)).await;

    let mut extra_role_binding = serde_json::to_value(&identity).unwrap();
    extra_role_binding["role_bindings"][0]
        .as_object_mut()
        .unwrap()
        .insert("extra".into(), true.into());
    let service_json = serde_json::to_string(&extra_role_binding).unwrap();
    let proof = sign_record(SERVICE_DOMAIN, &read_nonce, NOW, &service_json, SIGNER);
    let bad_role_binding = AttestedService {
        service_json,
        proof,
    };
    assert_service_unknown_field_rejected(json_response(&bad_role_binding)).await;

    let mut extra_binding_envelope = serde_json::to_value(&binding_attested).unwrap();
    extra_binding_envelope
        .as_object_mut()
        .unwrap()
        .insert("extra".into(), true.into());
    assert_binding_unknown_field_rejected(&host_id, json_response(&extra_binding_envelope)).await;

    let mut extra_binding_proof = serde_json::to_value(&binding_attested).unwrap();
    extra_binding_proof["proof"]
        .as_object_mut()
        .unwrap()
        .insert("extra".into(), true.into());
    assert_binding_unknown_field_rejected(&host_id, json_response(&extra_binding_proof)).await;

    let mut extra_binding_record = serde_json::to_value(&evidence).unwrap();
    extra_binding_record
        .as_object_mut()
        .unwrap()
        .insert("extra".into(), true.into());
    let binding_json = serde_json::to_string(&extra_binding_record).unwrap();
    let proof = sign_record(BINDING_DOMAIN, &read_nonce, NOW, &binding_json, SIGNER);
    let bad_binding_record = AttestedServiceHostBinding {
        binding_json,
        proof,
    };
    assert_binding_unknown_field_rejected(&host_id, json_response(&bad_binding_record)).await;
}

#[tokio::test]
async fn strict_service_reads_reject_uppercase_or_malformed_signatures() {
    let read_nonce = nonce(0x6d);
    let host_id = host_did(HOST_SEED);
    let identity = service_identity();
    let mut service_attested =
        attested_service(&identity, SERVICE_DOMAIN, &read_nonce, NOW, SIGNER);
    let uppercase = service_attested.proof.signature.to_ascii_uppercase();
    assert_ne!(uppercase, service_attested.proof.signature);
    service_attested.proof.signature = uppercase;
    let error = service_response_error(json_response(&service_attested)).await;
    assert!(matches!(error, ChainSdkError::AttestationInvalid(_)));
    assert!(
        error
            .to_string()
            .contains("signature must be exactly 128 lowercase hex characters")
    );

    let evidence = binding_evidence(SERVICE_ID, &host_id);
    let mut binding_attested =
        attested_binding(&evidence, BINDING_DOMAIN, &read_nonce, NOW, SIGNER);
    let uppercase = binding_attested.proof.signature.to_ascii_uppercase();
    assert_ne!(uppercase, binding_attested.proof.signature);
    binding_attested.proof.signature = uppercase;
    let error = binding_response_error(&host_id, json_response(&binding_attested)).await;
    assert!(matches!(error, ChainSdkError::AttestationInvalid(_)));
    assert!(
        error
            .to_string()
            .contains("signature must be exactly 128 lowercase hex characters")
    );

    let mut short_service = attested_service(&identity, SERVICE_DOMAIN, &read_nonce, NOW, SIGNER);
    short_service.proof.signature.truncate(127);
    let error = service_response_error(json_response(&short_service)).await;
    assert!(matches!(error, ChainSdkError::AttestationInvalid(_)));
    assert!(
        error
            .to_string()
            .contains("signature must be exactly 128 lowercase hex characters")
    );
}

#[tokio::test]
async fn strict_service_responses_require_no_store_json_content_type_and_bounded_body() {
    let read_nonce = nonce(0x67);
    let identity = service_identity();
    let attested = attested_service(&identity, SERVICE_DOMAIN, &read_nonce, NOW, SIGNER);
    let host_id = host_did(HOST_SEED);
    let evidence = binding_evidence(SERVICE_ID, &host_id);
    let binding = attested_binding(&evidence, BINDING_DOMAIN, &read_nonce, NOW, SIGNER);

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/services/{SERVICE_ID}/attested")))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .set_body_json(&attested),
        )
        .mount(&server)
        .await;
    let error = client(&server, roots(SIGNER))
        .service_identity_attested_with_nonce_at(SERVICE_ID, &read_nonce, NOW)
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
        .and(path(format!(
            "/services/{SERVICE_ID}/host-bindings/{host_id}/attested"
        )))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/html")
                .insert_header("cache-control", "no-store")
                .set_body_string(serde_json::to_string(&binding).unwrap()),
        )
        .mount(&server)
        .await;
    let error = client(&server, roots(SIGNER))
        .service_host_binding_attested_with_nonce_at(SERVICE_ID, &host_id, &read_nonce, NOW)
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
        .and(path(format!("/services/{SERVICE_ID}/attested")))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .insert_header("cache-control", "no-store")
                .set_body_string(oversized),
        )
        .mount(&server)
        .await;
    let error = client(&server, roots(SIGNER))
        .service_identity_attested_with_nonce_at(SERVICE_ID, &read_nonce, NOW)
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::NetworkError(_)));
    assert!(error.to_string().contains("response body exceeds"));
}

#[tokio::test]
async fn strict_service_reads_refuse_redirects() {
    let read_nonce = nonce(0x68);
    let host_id = host_did(HOST_SEED);
    let identity = service_identity();
    let service_attested = attested_service(&identity, SERVICE_DOMAIN, &read_nonce, NOW, SIGNER);
    let binding_attested = attested_binding(
        &binding_evidence(SERVICE_ID, &host_id),
        BINDING_DOMAIN,
        &read_nonce,
        NOW,
        SIGNER,
    );

    let redirect = MockServer::start().await;
    let target = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/services/{SERVICE_ID}/attested")))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("location", format!("{}/redirected", target.uri())),
        )
        .mount(&redirect)
        .await;
    Mock::given(method("GET"))
        .and(path("/redirected"))
        .respond_with(json_response(&service_attested))
        .mount(&target)
        .await;
    let error = client(&redirect, roots(SIGNER))
        .service_identity_attested_with_nonce_at(SERVICE_ID, &read_nonce, NOW)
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

    let redirect = MockServer::start().await;
    let target = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/services/{SERVICE_ID}/host-bindings/{host_id}/attested"
        )))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("location", format!("{}/redirected", target.uri())),
        )
        .mount(&redirect)
        .await;
    Mock::given(method("GET"))
        .and(path("/redirected"))
        .respond_with(json_response(&binding_attested))
        .mount(&target)
        .await;
    let error = client(&redirect, roots(SIGNER))
        .service_host_binding_attested_with_nonce_at(SERVICE_ID, &host_id, &read_nonce, NOW)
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
async fn service_reads_treat_404_as_errors_not_semantic_absence() {
    let read_nonce = nonce(0x69);
    let host_id = host_did(HOST_SEED);
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/services/{SERVICE_ID}/attested")))
        .respond_with(
            ResponseTemplate::new(404)
                .insert_header("cache-control", "no-store")
                .insert_header("content-type", "application/json")
                .set_body_json(serde_json::json!({
                    "code": "SERVICE_NOT_FOUND",
                    "message": "missing service"
                })),
        )
        .mount(&server)
        .await;
    let error = client(&server, roots(SIGNER))
        .service_identity_attested_with_nonce_at(SERVICE_ID, &read_nonce, NOW)
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::ServiceIdentityNotFound(ref id) if id == SERVICE_ID));

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/services/{SERVICE_ID}/host-bindings/{host_id}/attested"
        )))
        .respond_with(
            ResponseTemplate::new(404)
                .insert_header("cache-control", "no-store")
                .insert_header("content-type", "application/json")
                .set_body_json(serde_json::json!({
                    "code": "SERVICE_HOST_BINDING_NOT_ACTIVE",
                    "message": "no active binding"
                })),
        )
        .mount(&server)
        .await;
    let error = client(&server, roots(SIGNER))
        .service_host_binding_attested_with_nonce_at(SERVICE_ID, &host_id, &read_nonce, NOW)
        .await
        .unwrap_err();
    assert!(matches!(error, ChainSdkError::ChainUnavailable(_)));
    assert!(
        error
            .to_string()
            .contains("unsigned absence is not accepted")
    );
}

#[tokio::test]
async fn unsigned_proxy_malformed_and_mislabeled_errors_fail_closed() {
    let host_id = host_did(HOST_SEED);

    let error =
        service_response_error(ResponseTemplate::new(404).set_body_json(serde_json::json!({
            "code": "SERVICE_NOT_FOUND",
            "message": "missing service"
        })))
        .await;
    assert!(matches!(error, ChainSdkError::ChainUnavailable(_)));
    assert!(
        error
            .to_string()
            .contains("missing Cache-Control: no-store")
    );

    let error = service_response_error(
        ResponseTemplate::new(404)
            .insert_header("cache-control", "no-store")
            .insert_header("content-type", "text/html")
            .set_body_string("<html><body>proxy error</body></html>"),
    )
    .await;
    assert!(matches!(error, ChainSdkError::ChainUnavailable(_)));
    assert!(
        error
            .to_string()
            .contains("Content-Type must be application/json")
    );

    let error = service_response_error(
        ResponseTemplate::new(404)
            .insert_header("cache-control", "no-store")
            .insert_header("content-type", "application/json")
            .set_body_json(serde_json::json!({"message": "missing code"})),
    )
    .await;
    assert!(matches!(error, ChainSdkError::ChainUnavailable(_)));
    assert!(
        error
            .to_string()
            .contains("not a valid chain-owner error envelope")
    );

    let error = binding_response_error(
        &host_id,
        ResponseTemplate::new(404).set_body_json(serde_json::json!({
            "code": "SERVICE_HOST_BINDING_NOT_ACTIVE",
            "message": "no active binding"
        })),
    )
    .await;
    assert!(matches!(error, ChainSdkError::ChainUnavailable(_)));
    assert!(
        error
            .to_string()
            .contains("missing Cache-Control: no-store")
    );

    let error = binding_response_error(
        &host_id,
        ResponseTemplate::new(404)
            .insert_header("cache-control", "no-store")
            .insert_header("content-type", "text/plain")
            .set_body_string("proxy 404"),
    )
    .await;
    assert!(matches!(error, ChainSdkError::ChainUnavailable(_)));
    assert!(
        error
            .to_string()
            .contains("Content-Type must be application/json")
    );

    let error = service_response_error(
        ResponseTemplate::new(503)
            .insert_header("content-type", "text/html")
            .set_body_string("<html>proxy unavailable</html>"),
    )
    .await;
    assert!(matches!(error, ChainSdkError::ChainUnavailable(_)));
    assert!(
        error
            .to_string()
            .contains("missing Cache-Control: no-store")
    );

    let error = service_response_error(
        ResponseTemplate::new(503)
            .insert_header("cache-control", "no-store")
            .insert_header("content-type", "application/json")
            .set_body_json(serde_json::json!({
                "code": "UNAVAILABLE",
                "message": "chain-owner unavailable"
            })),
    )
    .await;
    assert!(matches!(
        error,
        ChainSdkError::ProfileHostRejected {
            status: 503,
            ref code,
            ..
        } if code == "UNAVAILABLE"
    ));
}

#[tokio::test]
async fn service_route_ids_reject_injection_and_malformed_values_before_any_request() {
    let server = MockServer::start().await;
    let read_nonce = nonce(0x6a);
    let host_id = host_did(HOST_SEED);
    let read_client = client(&server, roots(SIGNER));
    for service_id in [
        "",
        "not-a-did",
        "did:web:",
        "did:web:gateway.example.com/evil",
        "did:web:gateway.example.com?x=1",
        "did:web:gateway.example.com#frag",
        "did:web:gateway.example.com%2Fevil",
        "did:web:localhost",
        "did:web:127.0.0.1",
        "did:web:user@gateway.example.com",
        "did:web:gateway.example.com\n",
        "../services/other",
    ] {
        let error = read_client
            .service_identity_attested_with_nonce_at(service_id, &read_nonce, NOW)
            .await
            .unwrap_err();
        assert!(
            matches!(error, ChainSdkError::ServiceIdentityBindingInvalid(_)),
            "{service_id:?}: {error}"
        );
        let error = read_client
            .service_host_binding_attested_with_nonce_at(service_id, &host_id, &read_nonce, NOW)
            .await
            .unwrap_err();
        assert!(
            matches!(error, ChainSdkError::ServiceIdentityBindingInvalid(_)),
            "{service_id:?}: {error}"
        );
    }
    for host_id in [
        "",
        "../host",
        "host/1",
        "host?x=1",
        "host#frag",
        "host%2F1",
        "did:web:host.example",
        "did:key:",
        "did:key:zInvalid",
        "did:key:zInvalid\n",
    ] {
        let error = read_client
            .service_host_binding_attested_with_nonce_at(SERVICE_ID, host_id, &read_nonce, NOW)
            .await
            .unwrap_err();
        assert!(
            matches!(error, ChainSdkError::InvalidArgument(_)),
            "{host_id:?}: {error}"
        );
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn service_reads_preserve_suspended_state_and_inactive_role_bindings() {
    let server = MockServer::start().await;
    let read_nonce = nonce(0x6b);
    let mut identity = service_identity();
    identity.state = ServiceIdentityState::Suspended;
    for binding in &mut identity.role_bindings {
        binding.valid_until = Some(1);
        binding.valid_from = 1;
        if binding.state == ServiceRoleBindingState::Active {
            binding.state = ServiceRoleBindingState::Revoked;
        }
    }
    let expected = identity.clone();
    let attested = attested_service(&identity, SERVICE_DOMAIN, &read_nonce, NOW, SIGNER);
    mount_service(&server, &attested).await;

    let verified = client(&server, roots(SIGNER))
        .service_identity_attested_with_nonce_at(SERVICE_ID, &read_nonce, NOW)
        .await
        .unwrap();
    assert_eq!(verified.identity, expected);
    assert_eq!(verified.identity.state, ServiceIdentityState::Suspended);
    assert_eq!(verified.identity.role_bindings.len(), 5);
    assert!(verified.identity.active_role_bindings(NOW).is_empty());
    assert_eq!(verified.attested(), attested);
}

#[tokio::test]
async fn service_reads_preserve_active_role_binding_after_validity_elapsed() {
    let server = MockServer::start().await;
    let read_nonce = nonce(0x6e);
    let mut identity = service_identity();
    let elapsed = identity
        .role_bindings
        .iter_mut()
        .find(|binding| {
            binding.role == ServiceRole::Issuer && binding.state == ServiceRoleBindingState::Active
        })
        .unwrap();
    elapsed.valid_until = Some(NOW - 1);
    let expected = identity.clone();
    let attestation_doc = identity.clone();
    let attested = attested_service(&attestation_doc, SERVICE_DOMAIN, &read_nonce, NOW, SIGNER);
    mount_service(&server, &attested).await;

    let verified = client(&server, roots(SIGNER))
        .service_identity_attested_with_nonce_at(SERVICE_ID, &read_nonce, NOW)
        .await
        .unwrap();
    assert_eq!(verified.identity, expected);
    let stored = verified
        .identity
        .role_bindings
        .iter()
        .find(|binding| {
            binding.role == ServiceRole::Issuer && binding.scope.as_deref() == Some("mail")
        })
        .unwrap();
    assert_eq!(stored.state, ServiceRoleBindingState::Active);
    assert_eq!(stored.valid_until, Some(NOW - 1));
    assert!(!stored.is_active_at(NOW));
    assert_eq!(verified.attested(), attested);
}

#[tokio::test]
async fn service_freshness_window_accepts_exact_300_second_edges() {
    for offset in [-300i64, 300] {
        let attested_at = NOW.checked_add_signed(offset).unwrap();
        let read_nonce = nonce(0x6c);
        let identity = service_identity();
        let service_attested =
            attested_service(&identity, SERVICE_DOMAIN, &read_nonce, attested_at, SIGNER);
        let server = MockServer::start().await;
        mount_service(&server, &service_attested).await;
        client(&server, roots(SIGNER))
            .service_identity_attested_with_nonce_at(SERVICE_ID, &read_nonce, NOW)
            .await
            .unwrap();

        let host_id = host_did(HOST_SEED);
        let binding_attested = attested_binding(
            &binding_evidence(SERVICE_ID, &host_id),
            BINDING_DOMAIN,
            &read_nonce,
            attested_at,
            SIGNER,
        );
        let server = MockServer::start().await;
        mount_binding(&server, &host_id, &binding_attested).await;
        client(&server, roots(SIGNER))
            .service_host_binding_attested_with_nonce_at(SERVICE_ID, &host_id, &read_nonce, NOW)
            .await
            .unwrap();
    }
}
