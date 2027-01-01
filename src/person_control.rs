//! HTTP transport wrapper for chain-owner Person control routes.
//!
//! The wrapper never derives keys, signs Host operations or changes authority on its own. It only
//! sends the already-signed objects, parses the chain-owner response and verifies its attestation
//! against the trust root pinned at construction.

use std::time::{SystemTime, UNIX_EPOCH};

use did_sdk::keyvault_core::crypto::decode_did_key_pubkey;
use did_sdk::person_control::{
    AttestedHostCurrentCredential, AttestedHostOperationVerification, AttestedPersonControlState,
    AttestedPersonDeletionReceipt, AttestedRecoveryTransitionReceipt, BackupHeadAnchor,
    HostCurrentCredential, HostCurrentCredentialRequest, HostOperation, HostOperationVerification,
    InitialRegistration, PersonControlState, PersonDeletion, PersonDeletionReceipt,
    RecoveryTransition, RecoveryTransitionReceipt, verify_attested_host_current_credential,
    verify_attested_host_operation_verification, verify_attested_person_control_state,
    verify_attested_person_deletion_receipt, verify_attested_recovery_transition_receipt,
};
use reqwest::{Method, Url};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::ChainSdkError;

const DEFAULT_TIMEOUT_SECS: u64 = 10;
const MAX_ERROR_BODY_CHARS: usize = 512;

/// chain-owner HTTP client bound to a pinned set of chain-owner attestation trust roots.
#[derive(Clone)]
pub struct PersonControlClient {
    endpoint: String,
    trust_roots: Vec<String>,
    http: reqwest::Client,
}

impl PersonControlClient {
    /// Build a client for one chain-owner endpoint with a pinned Ed25519 trust root.
    ///
    /// The trust root must be supplied by trusted configuration. It is never read from a
    /// response, QR code or request body.
    pub fn new(
        endpoint: impl Into<String>,
        trust_root: impl Into<String>,
    ) -> Result<Self, ChainSdkError> {
        Self::with_trust_roots(endpoint, [trust_root])
    }

    /// Build a client for one chain-owner endpoint with a pinned set of trust roots.
    ///
    /// The set comes from trusted configuration/distribution. It is never read from a
    /// response, QR code or request body. Each response is accepted only when its proof signer
    /// is one of these roots and verifies under that root.
    pub fn with_trust_roots<I, S>(
        endpoint: impl Into<String>,
        trust_roots: I,
    ) -> Result<Self, ChainSdkError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut pinned = Vec::new();
        for trust_root in trust_roots {
            let trust_root = trust_root.into();
            decode_did_key_pubkey(&trust_root).map_err(|_| {
                ChainSdkError::ConfigError(
                    "Person control trust root must be an Ed25519 did:key".into(),
                )
            })?;
            if !pinned.contains(&trust_root) {
                pinned.push(trust_root);
            }
        }
        if pinned.is_empty() {
            return Err(ChainSdkError::ConfigError(
                "Person control requires at least one pinned trust root".into(),
            ));
        }
        let endpoint = endpoint.into();
        let url = Url::parse(endpoint.trim_end_matches('/')).map_err(|error| {
            ChainSdkError::ConfigError(format!("invalid Person control endpoint: {error}"))
        })?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(ChainSdkError::ConfigError(
                "Person control endpoint must be an http(s) URL without credentials, query or fragment"
                    .into(),
            ));
        }
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(DEFAULT_TIMEOUT_SECS))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| {
                ChainSdkError::ConfigError(format!("build Person control HTTP client: {error}"))
            })?;
        Ok(Self {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            trust_roots: pinned,
            http,
        })
    }

    /// Pinned chain-owner attestation trust roots.
    #[must_use]
    pub fn trusted_roots(&self) -> &[String] {
        &self.trust_roots
    }

    fn require_trusted_signer(&self, signer: &str) -> Result<&str, ChainSdkError> {
        self.trust_roots
            .iter()
            .find(|root| root.as_str() == signer)
            .map(String::as_str)
            .ok_or_else(|| {
                ChainSdkError::AttestationInvalid(
                    "attestation signer is not one of the pinned trust roots".into(),
                )
            })
    }

    fn url(&self, path_segments: &[&str]) -> Result<Url, ChainSdkError> {
        let mut url = Url::parse(&self.endpoint).map_err(|error| {
            ChainSdkError::ConfigError(format!("invalid Person control endpoint: {error}"))
        })?;
        {
            let mut segments = url.path_segments_mut().map_err(|()| {
                ChainSdkError::ConfigError(
                    "Person control endpoint cannot have path segments".into(),
                )
            })?;
            for segment in path_segments {
                segments.push(segment);
            }
        }
        Ok(url)
    }

    fn state_url(&self, person_id: &str, nonce: &str) -> Result<Url, ChainSdkError> {
        let mut url = self.url(&["person-control-states", person_id])?;
        url.query_pairs_mut().append_pair("nonce", nonce);
        Ok(url)
    }

    async fn get_json<T: DeserializeOwned>(
        &self,
        url: Url,
        context: &str,
    ) -> Result<T, ChainSdkError> {
        let response = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|error| ChainSdkError::ChainUnavailable(format!("{context}: {error}")))?;
        decode_response(response, context).await
    }

    async fn send_json<B: Serialize, T: DeserializeOwned>(
        &self,
        method: Method,
        url: Url,
        body: &B,
        context: &str,
    ) -> Result<T, ChainSdkError> {
        let response = self
            .http
            .request(method, url)
            .json(body)
            .send()
            .await
            .map_err(|error| ChainSdkError::ChainUnavailable(format!("{context}: {error}")))?;
        decode_response(response, context).await
    }

    /// Read and verify the attested current PersonControlState.
    pub async fn get_person_control_state(
        &self,
        person_id: &str,
        nonce: &str,
    ) -> Result<PersonControlState, ChainSdkError> {
        let url = self.state_url(person_id, nonce)?;
        let attested: AttestedPersonControlState =
            self.get_json(url, "person control state").await?;
        let trust_root = self.require_trusted_signer(&attested.proof.signer)?;
        verify_attested_person_control_state(&attested, trust_root, person_id, nonce, now_unix())
            .map_err(person_control_error)
    }

    /// Submit an initial epoch-1 registration and verify the returned state.
    pub async fn register_person_control_state(
        &self,
        registration: &InitialRegistration,
        nonce: &str,
    ) -> Result<PersonControlState, ChainSdkError> {
        let mut url = self.url(&["person-control-states"])?;
        url.query_pairs_mut().append_pair("nonce", nonce);
        let attested: AttestedPersonControlState = self
            .send_json(
                Method::POST,
                url,
                registration,
                "register person control state",
            )
            .await?;
        let trust_root = self.require_trusted_signer(&attested.proof.signer)?;
        let state = verify_attested_person_control_state(
            &attested,
            trust_root,
            &registration.body.person_id,
            nonce,
            now_unix(),
        )
        .map_err(person_control_error)?;
        if state.epoch != 1
            || state.person_id != registration.body.person_id
            || state.canonical_nickname != registration.body.canonical_nickname
            || state.active_host != registration.body.active_host
            || state.recovery_authority != registration.body.recovery_authority
        {
            return Err(ChainSdkError::AttestationInvalid(
                "returned PersonControlState does not match the initial registration".into(),
            ));
        }
        Ok(state)
    }

    /// Submit a recovery transition and verify the receipt belongs to this transition.
    pub async fn submit_recovery_transition(
        &self,
        transition: &RecoveryTransition,
    ) -> Result<RecoveryTransitionReceipt, ChainSdkError> {
        let url = self.url(&[
            "person-control-states",
            &transition.body.person_id,
            "recovery-transitions",
        ])?;
        let attested: AttestedRecoveryTransitionReceipt = self
            .send_json(Method::POST, url, transition, "recovery transition")
            .await?;
        let trust_root = self.require_trusted_signer(&attested.proof.signer)?;
        let receipt = verify_attested_recovery_transition_receipt(&attested, trust_root)
            .map_err(person_control_error)?;
        let transition_digest = transition
            .transition_digest()
            .map_err(person_control_error)?;
        if attested.proof.nonce != transition.body.nonce
            || receipt.person_id != transition.body.person_id
            || receipt.transition_digest != transition_digest
            || receipt.previous_epoch != transition.body.previous_epoch
            || receipt.previous_state_digest != transition.body.previous_state_digest
            || receipt.current_active_host != transition.body.new_active_host
            || receipt.current_recovery_authority != transition.body.new_recovery_authority
        {
            return Err(ChainSdkError::AttestationInvalid(
                "transition receipt does not match the submitted transition".into(),
            ));
        }
        Ok(receipt)
    }

    /// Permanently delete a Person and free its current Host.
    ///
    /// Sends the already-signed `PersonDeletion` to
    /// `POST /person-control-states/{person_id}/deletions?nonce={body.nonce}` and verifies the
    /// returned receipt against the pinned chain-owner trust roots. The receipt must name the
    /// exact Person, previous epoch, previous state digest and deletion digest. Redirects are
    /// disabled at client construction and there is no plaintext or alternative-endpoint fallback.
    ///
    /// The receipt's `host_id` is not part of the signed deletion body, so callers that need to
    /// pin the freed Host must compare it with their last verified current state.
    pub async fn delete_person(
        &self,
        deletion: &PersonDeletion,
    ) -> Result<PersonDeletionReceipt, ChainSdkError> {
        let expected_digest = deletion.deletion_digest().map_err(person_control_error)?;
        let mut url = self.url(&[
            "person-control-states",
            &deletion.body.person_id,
            "deletions",
        ])?;
        url.query_pairs_mut()
            .append_pair("nonce", &deletion.body.nonce);
        let attested: AttestedPersonDeletionReceipt = self
            .send_json(Method::POST, url, deletion, "person deletion")
            .await?;
        let trust_root = self.require_trusted_signer(&attested.proof.signer)?;
        let receipt = verify_attested_person_deletion_receipt(
            &attested,
            trust_root,
            &deletion.body.person_id,
            &deletion.body.nonce,
        )
        .map_err(person_control_error)?;
        if attested.proof.nonce != deletion.body.nonce
            || receipt.person_id != deletion.body.person_id
            || receipt.previous_epoch != deletion.body.previous_epoch
            || receipt.previous_state_digest != deletion.body.previous_state_digest
            || receipt.deletion_digest != expected_digest
        {
            return Err(ChainSdkError::AttestationInvalid(
                "deletion receipt does not match the submitted Person deletion".into(),
            ));
        }
        Ok(receipt)
    }

    /// Anchor a backup head and verify the returned state reflects that anchor.
    pub async fn anchor_backup_head(
        &self,
        anchor: &BackupHeadAnchor,
    ) -> Result<PersonControlState, ChainSdkError> {
        let url = self.url(&["backup-heads", &anchor.body.backup_set_id])?;
        let attested: AttestedPersonControlState = self
            .send_json(Method::PUT, url, anchor, "backup head anchor")
            .await?;
        let trust_root = self.require_trusted_signer(&attested.proof.signer)?;
        let state = verify_attested_person_control_state(
            &attested,
            trust_root,
            &anchor.body.person_id,
            &anchor.body.nonce,
            now_unix(),
        )
        .map_err(person_control_error)?;
        let Some(head) = state.backup_head.as_ref() else {
            return Err(ChainSdkError::AttestationInvalid(
                "returned state has no anchored backup head".into(),
            ));
        };
        if state.active_backup_set_id.as_deref() != Some(anchor.body.backup_set_id.as_str())
            || head.revision != anchor.body.revision
            || head.digest != anchor.body.digest
        {
            return Err(ChainSdkError::AttestationInvalid(
                "returned PersonControlState does not match the anchored head".into(),
            ));
        }
        Ok(state)
    }

    /// Request and verify a short-lived ordinary-operation credential.
    pub async fn issue_host_current_credential(
        &self,
        request: &HostCurrentCredentialRequest,
    ) -> Result<HostCurrentCredential, ChainSdkError> {
        let url = self.url(&["host-current-credentials"])?;
        let attested: AttestedHostCurrentCredential = self
            .send_json(Method::POST, url, request, "host current credential")
            .await?;
        let trust_root = self.require_trusted_signer(&attested.proof.signer)?;
        let credential = verify_attested_host_current_credential(
            &attested,
            trust_root,
            &request.body.person_id,
            now_unix(),
        )
        .map_err(person_control_error)?;
        if attested.proof.nonce != request.body.nonce
            || credential.host_id != request.body.host_id
            || credential.hia_id != request.body.hia_id
            || credential.host_key_binding_hash != request.body.host_key_binding_hash
        {
            return Err(ChainSdkError::AttestationInvalid(
                "returned credential does not match the current-host request".into(),
            ));
        }
        Ok(credential)
    }

    /// Request and verify online current-host verification for a high-risk operation.
    pub async fn verify_host_operation(
        &self,
        operation: &HostOperation,
    ) -> Result<HostOperationVerification, ChainSdkError> {
        let url = self.url(&["host-operations", "verify"])?;
        let attested: AttestedHostOperationVerification = self
            .send_json(Method::POST, url, operation, "host operation verification")
            .await?;
        let trust_root = self.require_trusted_signer(&attested.proof.signer)?;
        verify_attested_host_operation_verification(&attested, trust_root, operation, now_unix())
            .map_err(person_control_error)
    }
}

fn person_control_error(error: did_sdk::person_control::PersonControlError) -> ChainSdkError {
    use did_sdk::person_control::PersonControlError as E;
    match error {
        E::InvalidField { .. } | E::InvalidNickname(_) => {
            ChainSdkError::InvalidArgument(error.to_string())
        }
        E::InvalidSignature(_) => ChainSdkError::Unauthorized(error.to_string()),
        E::OperationMismatch(_) | E::HostProofMismatch(_) | E::DeletionMismatch(_) => {
            ChainSdkError::InvalidArgument(error.to_string())
        }
        E::DeletionStale => ChainSdkError::Unauthorized(error.to_string()),
        _ => ChainSdkError::AttestationInvalid(error.to_string()),
    }
}

async fn decode_response<T: DeserializeOwned>(
    response: reqwest::Response,
    context: &str,
) -> Result<T, ChainSdkError> {
    let status = response.status();
    let bytes = response
        .bytes()
        .await
        .map_err(|error| ChainSdkError::NetworkError(format!("{context} response: {error}")))?;
    if !status.is_success() {
        let text = String::from_utf8_lossy(&bytes);
        let text: String = text.chars().take(MAX_ERROR_BODY_CHARS).collect();
        let message = format!("{context} failed with HTTP {status}: {text}");
        return Err(match status.as_u16() {
            401 | 403 => ChainSdkError::Unauthorized(message),
            400 | 404 | 409 | 410 | 422 => ChainSdkError::InvalidArgument(message),
            _ => ChainSdkError::ChainUnavailable(message),
        });
    }
    serde_json::from_slice(&bytes)
        .map_err(|error| ChainSdkError::InvalidArgument(format!("{context} response: {error}")))
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use did_sdk::anchor::AnchorProof;
    use did_sdk::host::host_id_from_key_seed;
    use did_sdk::keyvault_core::crypto::ed25519::sign_with_seed;
    use did_sdk::person_control::{
        InitialRegistrationBody, PERSON_CONTROL_STATE_ATTESTATION_DOMAIN,
        PERSON_DELETION_RECEIPT_ATTESTATION_DOMAIN, PersonActiveHost, PersonControlState,
        PersonDeletion, PersonDeletionBody, PersonDeletionReceipt,
    };
    use serde_json::json;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const ROOT_SEED: [u8; 32] = [0x11; 32];
    const PERSON_ID: &str = "person:00112233445566778899aabbccddeeff";

    fn root_did() -> String {
        host_id_from_key_seed(&ROOT_SEED)
    }

    fn registration_body() -> InitialRegistrationBody {
        InitialRegistrationBody {
            provider_id: "did:web:provider.example.com".into(),
            person_id: PERSON_ID.into(),
            canonical_nickname: "alice test".into(),
            active_host: PersonActiveHost {
                host_id: host_id_from_key_seed(&[0x22; 32]),
                host_key_binding_hash: format!("blake2b:{}", hex::encode([0x33; 32])),
                hia_id: format!("0x{}", "0".repeat(63) + "1"),
                person_authority: host_id_from_key_seed(&[0x44; 32]),
            },
            recovery_authority: host_id_from_key_seed(&[0x55; 32]),
        }
    }

    fn state() -> PersonControlState {
        PersonControlState::initial(&registration_body()).unwrap()
    }

    fn deletion() -> PersonDeletion {
        let state = state();
        PersonDeletion::sign(
            PersonDeletionBody {
                person_id: state.person_id,
                previous_epoch: state.epoch,
                previous_state_digest: state.state_digest,
                nonce: "00112233445566778899aabbccddee51".into(),
                issued_at: now_unix(),
            },
            &[0x22; 32],
            &[0x55; 32],
        )
        .unwrap()
    }

    fn deletion_receipt(deletion: &PersonDeletion) -> PersonDeletionReceipt {
        PersonDeletionReceipt {
            person_id: deletion.body.person_id.clone(),
            previous_epoch: deletion.body.previous_epoch,
            previous_state_digest: deletion.body.previous_state_digest.clone(),
            host_id: host_id_from_key_seed(&[0x22; 32]),
            retired_at: now_unix(),
            deletion_digest: deletion.deletion_digest().unwrap(),
        }
    }

    fn attested_deletion_receipt_json(
        receipt: &PersonDeletionReceipt,
        nonce: &str,
    ) -> serde_json::Value {
        let record_json = serde_json::to_string(receipt).unwrap();
        let attested_at = now_unix();
        let input = format!(
            "{PERSON_DELETION_RECEIPT_ATTESTATION_DOMAIN}\n{nonce}\n{attested_at}\n{record_json}"
        );
        json!({
            "receipt_json": record_json,
            "proof": AnchorProof {
                version: 1,
                nonce: nonce.into(),
                attested_at,
                signer: root_did(),
                signature: hex::encode(sign_with_seed(&ROOT_SEED, input.as_bytes())),
            }
        })
    }

    async fn serve_deletion_response(body: serde_json::Value, nonce: &str) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/person-control-states/{PERSON_ID}/deletions"
            )))
            .and(query_param("nonce", nonce))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
        server
    }

    fn attested_state_json(state: &PersonControlState, nonce: &str) -> serde_json::Value {
        let record_json = serde_json::to_string(state).unwrap();
        let attested_at = now_unix();
        let input = format!(
            "{PERSON_CONTROL_STATE_ATTESTATION_DOMAIN}\n{nonce}\n{attested_at}\n{record_json}"
        );
        json!({
            "state_json": record_json,
            "proof": AnchorProof {
                version: 1,
                nonce: nonce.into(),
                attested_at,
                signer: root_did(),
                signature: hex::encode(sign_with_seed(&ROOT_SEED, input.as_bytes())),
            }
        })
    }

    #[tokio::test]
    async fn client_reads_and_verifies_attested_state() {
        let server = MockServer::start().await;
        let state = state();
        let nonce = "00112233445566778899aabbccddee41";
        let body = attested_state_json(&state, nonce);
        Mock::given(method("GET"))
            .and(path(format!("/person-control-states/{PERSON_ID}")))
            .and(query_param("nonce", nonce))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
        let client = PersonControlClient::new(server.uri(), root_did()).unwrap();
        let fetched = client
            .get_person_control_state(PERSON_ID, nonce)
            .await
            .unwrap();
        assert_eq!(fetched, state);
    }

    #[tokio::test]
    async fn client_rejects_wrong_trust_root_nonce_and_bad_state() {
        let server = MockServer::start().await;
        let state = state();
        let nonce = "00112233445566778899aabbccddee42";
        let body = attested_state_json(&state, nonce);
        Mock::given(method("GET"))
            .and(path(format!("/person-control-states/{PERSON_ID}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;

        let wrong_root =
            PersonControlClient::new(server.uri(), host_id_from_key_seed(&[0x99; 32])).unwrap();
        assert!(matches!(
            wrong_root.get_person_control_state(PERSON_ID, nonce).await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));
        assert!(matches!(
            wrong_root
                .get_person_control_state(PERSON_ID, "00112233445566778899aabbccddee99")
                .await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));
        let client = PersonControlClient::new(server.uri(), root_did()).unwrap();
        assert!(
            client
                .get_person_control_state(PERSON_ID, "00112233445566778899aabbccddee99")
                .await
                .is_err()
        );
        assert!(matches!(
            PersonControlClient::new("http://user:pass@localhost:1", root_did()),
            Err(ChainSdkError::ConfigError(_))
        ));
        assert!(matches!(
            PersonControlClient::new(server.uri(), "did:web:not-a-did-key"),
            Err(ChainSdkError::ConfigError(_))
        ));
    }

    #[tokio::test]
    async fn client_accepts_any_pinned_trust_root_but_not_an_unpinned_signer() {
        let server = MockServer::start().await;
        let state = state();
        let nonce = "00112233445566778899aabbccddee43";
        let body = attested_state_json(&state, nonce);
        Mock::given(method("GET"))
            .and(path(format!("/person-control-states/{PERSON_ID}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
        let other_root = host_id_from_key_seed(&[0x77; 32]);
        let client = PersonControlClient::with_trust_roots(
            server.uri(),
            [other_root.clone(), root_did(), other_root],
        )
        .unwrap();
        assert_eq!(client.trusted_roots().len(), 2);
        assert_eq!(
            client
                .get_person_control_state(PERSON_ID, nonce)
                .await
                .unwrap(),
            state
        );
        let unpinned = PersonControlClient::with_trust_roots(
            server.uri(),
            [host_id_from_key_seed(&[0x77; 32])],
        )
        .unwrap();
        assert!(matches!(
            unpinned.get_person_control_state(PERSON_ID, nonce).await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));
        assert!(matches!(
            PersonControlClient::with_trust_roots(server.uri(), std::iter::empty::<String>()),
            Err(ChainSdkError::ConfigError(_))
        ));
    }

    #[tokio::test]
    async fn client_deletes_person_and_verifies_attested_receipt() {
        let deletion = deletion();
        let nonce = deletion.body.nonce.clone();
        let receipt = deletion_receipt(&deletion);
        let server =
            serve_deletion_response(attested_deletion_receipt_json(&receipt, &nonce), &nonce).await;
        let client = PersonControlClient::new(server.uri(), root_did()).unwrap();
        let deleted = client.delete_person(&deletion).await.unwrap();
        assert_eq!(deleted, receipt);
        assert_eq!(deleted.person_id, PERSON_ID);
        assert_eq!(deleted.previous_epoch, 1);
        assert_eq!(deleted.deletion_digest, deletion.deletion_digest().unwrap());
    }

    #[tokio::test]
    async fn client_rejects_deletion_receipt_binding_and_attestation_errors() {
        let deletion = deletion();
        let nonce = deletion.body.nonce.clone();
        let receipt = deletion_receipt(&deletion);

        let mut wrong_state = receipt.clone();
        wrong_state.previous_state_digest = format!("blake2b:{}", hex::encode([0x99; 32]));
        let server =
            serve_deletion_response(attested_deletion_receipt_json(&wrong_state, &nonce), &nonce)
                .await;
        let client = PersonControlClient::new(server.uri(), root_did()).unwrap();
        assert!(matches!(
            client.delete_person(&deletion).await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));

        let mut wrong_digest = receipt.clone();
        wrong_digest.deletion_digest = format!("blake2b:{}", hex::encode([0x98; 32]));
        let server = serve_deletion_response(
            attested_deletion_receipt_json(&wrong_digest, &nonce),
            &nonce,
        )
        .await;
        let client = PersonControlClient::new(server.uri(), root_did()).unwrap();
        assert!(matches!(
            client.delete_person(&deletion).await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));

        let mut wrong_epoch = receipt.clone();
        wrong_epoch.previous_epoch += 1;
        let server =
            serve_deletion_response(attested_deletion_receipt_json(&wrong_epoch, &nonce), &nonce)
                .await;
        let client = PersonControlClient::new(server.uri(), root_did()).unwrap();
        assert!(matches!(
            client.delete_person(&deletion).await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));

        let mut wrong_person = receipt.clone();
        wrong_person.person_id = "person:ffeeddccbbaa99887766554433221100".into();
        let server = serve_deletion_response(
            attested_deletion_receipt_json(&wrong_person, &nonce),
            &nonce,
        )
        .await;
        let client = PersonControlClient::new(server.uri(), root_did()).unwrap();
        assert!(matches!(
            client.delete_person(&deletion).await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));

        let server = serve_deletion_response(
            attested_deletion_receipt_json(&receipt, "00112233445566778899aabbccddee99"),
            &nonce,
        )
        .await;
        let client = PersonControlClient::new(server.uri(), root_did()).unwrap();
        assert!(matches!(
            client.delete_person(&deletion).await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));

        let mut unpinned = attested_deletion_receipt_json(&receipt, &nonce);
        unpinned["proof"]["signer"] = json!(host_id_from_key_seed(&[0x99; 32]));
        let server = serve_deletion_response(unpinned, &nonce).await;
        let client = PersonControlClient::new(server.uri(), root_did()).unwrap();
        assert!(matches!(
            client.delete_person(&deletion).await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));

        let server =
            serve_deletion_response(attested_deletion_receipt_json(&receipt, &nonce), &nonce).await;
        let wrong_root =
            PersonControlClient::new(server.uri(), host_id_from_key_seed(&[0x99; 32])).unwrap();
        assert!(matches!(
            wrong_root.delete_person(&deletion).await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));
    }

    #[tokio::test]
    async fn client_maps_deletion_conflicts_to_invalid_argument() {
        let deletion = deletion();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/person-control-states/{PERSON_ID}/deletions"
            )))
            .and(query_param("nonce", deletion.body.nonce.clone()))
            .respond_with(ResponseTemplate::new(409).set_body_json(json!({
                "code": "PERSON_CONTROL_STATE_DELETED",
                "message": "a different deletion already deleted this Person"
            })))
            .mount(&server)
            .await;
        let client = PersonControlClient::new(server.uri(), root_did()).unwrap();
        assert!(matches!(
            client.delete_person(&deletion).await,
            Err(ChainSdkError::InvalidArgument(_))
        ));
    }
}
