//! HTTP transport for the One-Person-One-Host Profile chain-owner routes.
//!
//! This client submits already-signed Profile Host objects and verifies every returned
//! [`HostProof`] against the chain-owner attestation signer DIDs pinned at construction. It never
//! signs, derives keys, redirects or falls back to another URL. The legacy
//! [`crate::person_control::PersonControlClient`] methods stay untouched; this module is the
//! current Profile Host path.
//!
//! Write receipts are verified for their exact envelope domain, operation nonce and payload, but
//! are not currentness reads: the same receipt may be returned by an exact replay. Fresh
//! lifecycle, currentness and retirement reads use the symmetric 300-second `HostProof` window
//! enforced by did-sdk.
//!
//! Methods whose names end in `_envelope` verify and return a [`VerifiedHostProof`] containing
//! both the exact signed `HostProof` returned by chain-owner and the decoded endpoint payload.
//! The corresponding method without that suffix returns only the decoded payload.
//!
//! Production services must construct clients with [`ProfileHostClient::with_pinned_transport`].
//! That constructor requires explicitly pinned TLS roots for HTTPS or an authenticated literal
//! loopback HTTP endpoint, never falls back to system TLS roots, and keeps redirects disabled.
//! [`ProfileHostClient::new`], [`ProfileHostClient::with_trust_roots`] and
//! [`ProfileHostClient::with_trust_roots_and_timeout`] remain available for development and tests.

use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use did_sdk::host_lifecycle::{
    AuthorityKeyBindingStatus, HOST_RESERVATION_HOST_KEY_DOMAIN,
    HOST_RESERVATION_PERSON_AUTHORITY_DOMAIN, HOST_RESERVATION_RECOVERY_AUTHORITY_DOMAIN, HiaState,
    HostClaim, HostClaimState, HostCurrentnessBundle, HostDeletionResultPayload,
    HostEnrollmentActivationReceiptPayload, HostLifecycleError, HostLifecycleStatus,
    HostMigrationActivationReceiptPayload, HostProof, HostReservation, HostReservationCancel,
    HostReservationCancelReceiptPayload, HostReservationReceiptPayload, HostRetirementAttestation,
    HostRetirementReason, ProfileHostBackupHeadAnchor, ProviderHostActivation,
    RECOVERY_TRANSITION_V2_HOST_KEY_DOMAIN, RECOVERY_TRANSITION_V2_PERSON_AUTHORITY_DOMAIN,
    RECOVERY_TRANSITION_V2_RECOVERY_AUTHORITY_DOMAIN, RecoveryTransitionV2, ReservationKind,
    RetirementClaimState, RetirementIdInput,
};
use did_sdk::keyvault_core::crypto::decode_did_key_pubkey;
use did_sdk::person_control::{
    AttestedPersonControlState, PersonControlError, PersonControlState, PersonDeletion,
    verify_attested_person_control_state, verify_object_signature,
};
use reqwest::Url;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use secrecy::zeroize::Zeroize;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};

use crate::ChainSdkError;

const DEFAULT_TIMEOUT_SECS: u64 = 10;
const MIN_TIMEOUT: Duration = Duration::from_millis(1);
const MAX_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_RESPONSE_BODY_BYTES: usize = 1024 * 1024;
const MAX_ERROR_MESSAGE_CHARS: usize = 512;
const REDIRECT_ERROR_CODE: &str = "UNEXPECTED_REDIRECT";
const HTTP_ERROR_CODE: &str = "HTTP_ERROR";

/// A verified chain-owner `HostProof` together with its decoded endpoint payload.
///
/// `host_proof` is the exact signed envelope returned by chain-owner, including its `payload`
/// JSON value and proof metadata, and is suitable for durable storage. `payload` is that same
/// envelope payload decoded into the endpoint's closed Rust type after verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHostProof<T> {
    /// Exact signed `HostProof` envelope returned by chain-owner.
    pub host_proof: HostProof,
    /// Verified, decoded endpoint payload.
    pub payload: T,
}

impl<T> VerifiedHostProof<T> {
    /// Split the wrapper into the exact signed envelope and decoded payload.
    #[must_use]
    pub fn into_parts(self) -> (HostProof, T) {
        (self.host_proof, self.payload)
    }
}

/// Effective transport security selected by [`ProfileHostClient::with_pinned_transport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileHostTransportMode {
    /// HTTPS with only explicitly pinned TLS roots and normal hostname validation.
    HttpsPinnedRoots,
    /// HTTP on a literal loopback address with a non-empty authentication header.
    LoopbackAuthenticated,
}

/// Non-secret summary of a validated strict Profile Host transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileHostTransportInfo {
    /// Selected strict transport mode.
    pub mode: ProfileHostTransportMode,
    /// Per-request timeout.
    pub timeout: Duration,
    /// Number of TLS root certificates parsed from the pinned PEM/DER inputs.
    pub pinned_tls_roots: usize,
    /// Header name used for loopback authentication, if configured.
    pub loopback_auth_header: Option<String>,
}

/// A TLS root certificate pinned for the strict Profile Host transport.
///
/// PEM input may contain one certificate or a bundle. System and webpki root stores are disabled
/// by [`ProfileHostClient::with_pinned_transport`]; only these certificates are trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileHostTlsRoot {
    /// PEM-encoded X.509 certificate or certificate bundle.
    Pem(Vec<u8>),
    /// DER-encoded X.509 certificate.
    Der(Vec<u8>),
}

impl ProfileHostTlsRoot {
    /// Build a pinned TLS root from PEM bytes.
    #[must_use]
    pub fn pem(pem: impl Into<Vec<u8>>) -> Self {
        Self::Pem(pem.into())
    }

    /// Build a pinned TLS root from DER bytes.
    #[must_use]
    pub fn der(der: impl Into<Vec<u8>>) -> Self {
        Self::Der(der.into())
    }
}

/// Authentication header for the strict loopback HTTP transport.
///
/// Secret values are held in zeroizing [`SecretString`]s and redacted from `Debug` output.
#[derive(Clone)]
pub enum ProfileHostLoopbackAuth {
    /// Sends `Authorization: Bearer <token>`.
    BearerToken(SecretString),
    /// Sends a deployment-selected HTTP header.
    DeploymentHeader {
        /// HTTP header name.
        name: String,
        /// Header value; held in a zeroizing secret.
        value: SecretString,
    },
}

impl ProfileHostLoopbackAuth {
    /// Build a bearer-token loopback authentication header.
    #[must_use]
    pub fn bearer(token: impl Into<String>) -> Self {
        Self::BearerToken(SecretString::from(token.into()))
    }

    /// Build a deployment-header loopback authentication header.
    #[must_use]
    pub fn deployment_header(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self::DeploymentHeader {
            name: name.into(),
            value: SecretString::from(value.into()),
        }
    }
}

impl fmt::Debug for ProfileHostLoopbackAuth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BearerToken(_) => formatter
                .debug_struct("ProfileHostLoopbackAuth")
                .field("kind", &"bearer_token")
                .field("value", &"[REDACTED]")
                .finish(),
            Self::DeploymentHeader { name, .. } => formatter
                .debug_struct("ProfileHostLoopbackAuth")
                .field("kind", &"deployment_header")
                .field("name", name)
                .field("value", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Strict transport configuration for [`ProfileHostClient::with_pinned_transport`].
///
/// HTTPS requires at least one explicitly pinned TLS root and never uses the system/webpki root
/// store. HTTP is accepted only for literal loopback addresses and requires a non-empty
/// [`ProfileHostLoopbackAuth`]. Timeout bounds are 1 millisecond through 300 seconds inclusive.
/// Custom signed readers can obtain the same strict `reqwest::Client` directly through
/// [`Self::build_strict_reqwest_client`].
#[derive(Clone)]
pub struct ProfileHostTransportConfig {
    timeout: Duration,
    tls_roots: Vec<ProfileHostTlsRoot>,
    loopback_auth: Option<ProfileHostLoopbackAuth>,
}

impl ProfileHostTransportConfig {
    /// Start a strict transport configuration with a bounded per-request timeout.
    #[must_use]
    pub fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            tls_roots: Vec::new(),
            loopback_auth: None,
        }
    }

    /// Add a pinned TLS root (PEM bundle or DER certificate).
    #[must_use]
    pub fn with_tls_root(mut self, root: ProfileHostTlsRoot) -> Self {
        self.tls_roots.push(root);
        self
    }

    /// Add a pinned PEM TLS root certificate or bundle.
    #[must_use]
    pub fn with_tls_root_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.tls_roots.push(ProfileHostTlsRoot::Pem(pem.into()));
        self
    }

    /// Add a pinned DER TLS root certificate.
    #[must_use]
    pub fn with_tls_root_der(mut self, der: impl Into<Vec<u8>>) -> Self {
        self.tls_roots.push(ProfileHostTlsRoot::Der(der.into()));
        self
    }

    /// Configure loopback authentication, required for strict HTTP loopback endpoints.
    #[must_use]
    pub fn with_loopback_auth(mut self, auth: ProfileHostLoopbackAuth) -> Self {
        self.loopback_auth = Some(auth);
        self
    }

    /// Validate this configuration for `endpoint` and return its non-secret transport summary.
    ///
    /// This checks endpoint strictness, timeout bounds, certificate parsing and authentication
    /// header validity without retaining a client.
    pub fn validate_for_endpoint(
        &self,
        endpoint: &str,
    ) -> Result<ProfileHostTransportInfo, ChainSdkError> {
        let endpoint = endpoint.trim_end_matches('/');
        let (_, info) = self.build_strict_transport(endpoint)?;
        Ok(info)
    }

    /// Build a strict `reqwest::Client` for `endpoint` with the same transport boundary as
    /// [`ProfileHostClient::with_pinned_transport`].
    ///
    /// The returned client applies the HTTPS pinned-TLS-root/no-system-roots rule (with normal
    /// hostname validation), the literal-loopback HTTP plus authentication-header rule, the
    /// validated timeout, redirects disabled and the configured default authentication headers.
    /// It does not install a response body size limit: callers using the raw client MUST enforce
    /// their own bounded response bodies. The client holds the actual authentication header values
    /// from this config; callers MUST NOT log, debug-print or otherwise expose those headers even
    /// though this config's `Debug` output redacts them.
    pub fn build_strict_reqwest_client(
        &self,
        endpoint: &str,
    ) -> Result<reqwest::Client, ChainSdkError> {
        let endpoint = endpoint.trim_end_matches('/');
        let (client, _) = self.build_strict_transport(endpoint)?;
        Ok(client)
    }

    pub(crate) fn build_strict_transport(
        &self,
        endpoint: &str,
    ) -> Result<(reqwest::Client, ProfileHostTransportInfo), ChainSdkError> {
        validate_timeout(self.timeout)?;
        validate_endpoint(endpoint)?;
        let url = Url::parse(endpoint).map_err(|error| {
            ChainSdkError::ConfigError(format!("invalid Profile Host endpoint: {error}"))
        })?;
        let certificates = self.pinned_tls_certificates()?;
        let auth = build_loopback_auth_header(self.loopback_auth.as_ref())?;
        let mode = match url.scheme() {
            "https" => {
                if certificates.is_empty() {
                    return Err(ChainSdkError::ConfigError(
                        "Profile Host strict HTTPS transport requires at least one explicitly pinned TLS root certificate"
                            .into(),
                    ));
                }
                ProfileHostTransportMode::HttpsPinnedRoots
            }
            "http" => {
                if !is_literal_loopback_url(&url) {
                    return Err(ChainSdkError::ConfigError(
                        "Profile Host strict HTTP transport is allowed only for a literal loopback address"
                            .into(),
                    ));
                }
                if auth.is_none() {
                    return Err(ChainSdkError::ConfigError(
                        "Profile Host strict loopback HTTP transport requires a non-empty loopback authentication header"
                            .into(),
                    ));
                }
                ProfileHostTransportMode::LoopbackAuthenticated
            }
            other => {
                return Err(ChainSdkError::ConfigError(format!(
                    "Profile Host endpoint scheme must be http or https, got {other}"
                )));
            }
        };
        let pinned_tls_roots = certificates.len();
        let loopback_auth_header = auth.as_ref().map(|(name, _)| name.as_str().to_string());
        let mut builder = reqwest::Client::builder()
            .timeout(self.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .tls_built_in_root_certs(false)
            .https_only(mode == ProfileHostTransportMode::HttpsPinnedRoots);
        for certificate in certificates {
            builder = builder.add_root_certificate(certificate);
        }
        if let Some((name, value)) = auth {
            let mut headers = HeaderMap::new();
            headers.insert(name, value);
            builder = builder.default_headers(headers);
        }
        let http = builder.build().map_err(|error| {
            ChainSdkError::ConfigError(format!(
                "build Profile Host pinned transport client: {error}"
            ))
        })?;
        Ok((
            http,
            ProfileHostTransportInfo {
                mode,
                timeout: self.timeout,
                pinned_tls_roots,
                loopback_auth_header,
            },
        ))
    }

    fn pinned_tls_certificates(&self) -> Result<Vec<reqwest::Certificate>, ChainSdkError> {
        let mut certificates = Vec::new();
        for root in &self.tls_roots {
            match root {
                ProfileHostTlsRoot::Pem(pem) => {
                    if pem.is_empty() {
                        return Err(ChainSdkError::ConfigError(
                            "Profile Host pinned TLS root PEM must not be empty".into(),
                        ));
                    }
                    let parsed = reqwest::Certificate::from_pem_bundle(pem).map_err(|_| {
                        ChainSdkError::ConfigError(
                            "Profile Host pinned TLS root is not valid PEM".into(),
                        )
                    })?;
                    if parsed.is_empty() {
                        return Err(ChainSdkError::ConfigError(
                            "Profile Host pinned TLS root PEM contains no certificates".into(),
                        ));
                    }
                    certificates.extend(parsed);
                }
                ProfileHostTlsRoot::Der(der) => {
                    if der.is_empty() {
                        return Err(ChainSdkError::ConfigError(
                            "Profile Host pinned TLS root DER must not be empty".into(),
                        ));
                    }
                    certificates.push(reqwest::Certificate::from_der(der).map_err(|_| {
                        ChainSdkError::ConfigError(
                            "Profile Host pinned TLS root is not valid DER".into(),
                        )
                    })?);
                }
            }
        }
        Ok(certificates)
    }
}

impl fmt::Debug for ProfileHostTransportConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProfileHostTransportConfig")
            .field("timeout", &self.timeout)
            .field("tls_root_count", &self.tls_roots.len())
            .field("loopback_auth", &self.loopback_auth)
            .finish()
    }
}

/// chain-owner HTTP client bound to a pinned set of chain-owner attestation trust roots.
#[derive(Clone)]
pub struct ProfileHostClient {
    endpoint: String,
    trust_roots: Vec<String>,
    http: reqwest::Client,
    strict_transport: Option<ProfileHostTransportInfo>,
}

impl ProfileHostClient {
    /// Build a client for one chain-owner endpoint with a pinned Ed25519 trust root.
    ///
    /// The trust root must come from trusted configuration/distribution. It is never read from a
    /// response, QR code or request body. The endpoint must use HTTPS, or HTTP only on loopback.
    ///
    /// This is the development/test-compatible constructor: it accepts public-CA HTTPS and
    /// unauthenticated loopback HTTP. Production services MUST use
    /// [`Self::with_pinned_transport`].
    pub fn new(
        endpoint: impl Into<String>,
        trust_root: impl Into<String>,
    ) -> Result<Self, ChainSdkError> {
        Self::with_trust_roots(endpoint, [trust_root])
    }

    /// Build a client for one chain-owner endpoint with a pinned set of trust roots.
    ///
    /// The set comes from trusted configuration/distribution and is never read from a response,
    /// QR code or request body. Each response proof signer must be one of these roots and verify
    /// under that root. Requests use the default 10-second timeout. This is the
    /// development/test-compatible constructor; production services MUST use
    /// [`Self::with_pinned_transport`].
    pub fn with_trust_roots<I, S>(
        endpoint: impl Into<String>,
        trust_roots: I,
    ) -> Result<Self, ChainSdkError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::with_trust_roots_and_timeout(
            endpoint,
            trust_roots,
            Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        )
    }

    /// Build a client for one chain-owner endpoint with pinned trust roots and a request timeout.
    ///
    /// The timeout applies to each HTTP request (connect/read/total) and must be between 1
    /// millisecond and 300 seconds inclusive. Redirects remain disabled. The trust roots come from
    /// trusted configuration/distribution and are never read from a response, QR code or request
    /// body. This is the development/test-compatible constructor; production services MUST use
    /// [`Self::with_pinned_transport`].
    pub fn with_trust_roots_and_timeout<I, S>(
        endpoint: impl Into<String>,
        trust_roots: I,
        timeout: Duration,
    ) -> Result<Self, ChainSdkError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        validate_timeout(timeout)?;
        let pinned = pin_trust_roots(trust_roots)?;
        let endpoint = endpoint.into();
        let endpoint = endpoint.trim_end_matches('/');
        validate_endpoint(endpoint)?;
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| {
                ChainSdkError::ConfigError(format!("build Profile Host HTTP client: {error}"))
            })?;
        Ok(Self {
            endpoint: endpoint.to_string(),
            trust_roots: pinned,
            http,
            strict_transport: None,
        })
    }

    /// Build a production client with explicitly pinned transport security and HostProof roots.
    ///
    /// The endpoint must be HTTPS with at least one pinned TLS root from `config` (no system or
    /// webpki root fallback; normal hostname validation remains enabled), or a literal loopback
    /// HTTP address with a non-empty loopback authentication header from `config`. Userinfo,
    /// query and fragment are rejected; redirects remain disabled and response bodies remain
    /// bounded. `hostproof_trust_roots` are the pinned Ed25519 chain-owner attestation signer
    /// DIDs used for all existing HostProof verification.
    pub fn with_pinned_transport<I, S>(
        endpoint: impl Into<String>,
        hostproof_trust_roots: I,
        config: ProfileHostTransportConfig,
    ) -> Result<Self, ChainSdkError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let pinned = pin_trust_roots(hostproof_trust_roots)?;
        let endpoint = endpoint.into();
        let endpoint = endpoint.trim_end_matches('/');
        let (http, transport) = config.build_strict_transport(endpoint)?;
        Ok(Self {
            endpoint: endpoint.to_string(),
            trust_roots: pinned,
            http,
            strict_transport: Some(transport),
        })
    }

    /// Pinned chain-owner attestation trust roots.
    #[must_use]
    pub fn trusted_roots(&self) -> &[String] {
        &self.trust_roots
    }

    /// Return the validated strict transport boundary, if this client was built with
    /// [`Self::with_pinned_transport`].
    #[must_use]
    pub fn pinned_transport_info(&self) -> Option<&ProfileHostTransportInfo> {
        self.strict_transport.as_ref()
    }

    /// Validate that this client was built with the strict pinned transport constructor.
    ///
    /// Clients built with the development/test-compatible constructors return a configuration
    /// error. Production services should assert this at startup and fail closed when it errors.
    pub fn validate_pinned_transport(&self) -> Result<ProfileHostTransportInfo, ChainSdkError> {
        self.strict_transport.clone().ok_or_else(|| {
            ChainSdkError::ConfigError(
                "ProfileHostClient was built with a development/test constructor; production services must use ProfileHostClient::with_pinned_transport"
                    .into(),
            )
        })
    }

    fn trusted_attestation_root(&self, signer: &str) -> Result<&str, ChainSdkError> {
        self.trust_roots
            .iter()
            .find(|root| root.as_str() == signer)
            .map(String::as_str)
            .ok_or_else(|| {
                invalid_proof(
                    "Profile Host backup-head receipt signer is not one of the pinned trust roots",
                )
            })
    }

    fn url(&self, path_segments: &[&str]) -> Result<Url, ChainSdkError> {
        let mut url = Url::parse(&self.endpoint).map_err(|error| {
            ChainSdkError::ConfigError(format!("invalid Profile Host endpoint: {error}"))
        })?;
        {
            let mut segments = url.path_segments_mut().map_err(|()| {
                ChainSdkError::ConfigError("Profile Host endpoint cannot have path segments".into())
            })?;
            for segment in path_segments {
                segments.push(segment);
            }
        }
        Ok(url)
    }

    fn url_with_nonce(&self, path_segments: &[&str], nonce: &str) -> Result<Url, ChainSdkError> {
        let mut url = self.url(path_segments)?;
        url.query_pairs_mut().append_pair("nonce", nonce);
        Ok(url)
    }

    async fn get_proof(&self, url: Url, context: &str) -> Result<HostProof, ChainSdkError> {
        let response = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|error| ChainSdkError::NetworkError(format!("{context}: {error}")))?;
        decode_proof_response(response, context).await
    }

    async fn post_proof<B: Serialize>(
        &self,
        url: Url,
        body: &B,
        context: &str,
    ) -> Result<HostProof, ChainSdkError> {
        let response = self
            .http
            .post(url)
            .json(body)
            .send()
            .await
            .map_err(|error| ChainSdkError::NetworkError(format!("{context}: {error}")))?;
        decode_proof_response(response, context).await
    }

    async fn put_attested_person_control_state<B: Serialize>(
        &self,
        url: Url,
        body: &B,
        context: &str,
    ) -> Result<AttestedPersonControlState, ChainSdkError> {
        let response = self
            .http
            .put(url)
            .json(body)
            .send()
            .await
            .map_err(|error| ChainSdkError::NetworkError(format!("{context}: {error}")))?;
        let status = response.status();
        let no_store = has_no_store_cache_control(response.headers());
        let body = read_bounded_body(response, context).await?;
        if !status.is_success() {
            return Err(chain_owner_rejection(status, &body, context));
        }
        if !no_store {
            return Err(invalid_proof(&format!(
                "{context}: success response is missing Cache-Control: no-store"
            )));
        }
        serde_json::from_slice::<AttestedPersonControlState>(&body).map_err(|error| {
            ChainSdkError::AttestationInvalid(format!(
                "{context}: response is not a valid AttestedPersonControlState: {error}"
            ))
        })
    }

    /// Read the signed authority key-role binding for `key_did` with a fresh `nonce`.
    ///
    /// The response is verified as a fresh `HostProof` with domain
    /// `aimail.authority-key-binding-status/v1`, decoded as [`AuthorityKeyBindingStatus`] and
    /// checked to name exactly the queried key DID. A signed `unbound` status is a valid result.
    pub async fn authority_key_binding_status_envelope(
        &self,
        key_did: &str,
        nonce: &str,
    ) -> Result<VerifiedHostProof<AuthorityKeyBindingStatus>, ChainSdkError> {
        validate_ed25519_did_key("key_did", key_did)?;
        validate_nonce("read nonce", nonce, 64)?;
        let url = self.url_with_nonce(&["authority-key-bindings", key_did], nonce)?;
        let proof = self.get_proof(url, "authority key binding status").await?;
        let status =
            AuthorityKeyBindingStatus::verify_proof(&proof, &self.trust_roots, nonce, now_unix())
                .map_err(|error| proof_error("authority key binding status", error))?;
        if status.key_did != key_did {
            return Err(invalid_proof(
                "authority key binding status does not name the requested key DID",
            ));
        }
        Ok(VerifiedHostProof {
            host_proof: proof,
            payload: status,
        })
    }

    /// Payload-only wrapper around [`Self::authority_key_binding_status_envelope`].
    pub async fn authority_key_binding_status(
        &self,
        key_did: &str,
        nonce: &str,
    ) -> Result<AuthorityKeyBindingStatus, ChainSdkError> {
        self.authority_key_binding_status_envelope(key_did, nonce)
            .await
            .map(|verified| verified.payload)
    }

    /// Submit an already-signed enrollment or migration reservation.
    ///
    /// The returned receipt is verified with domain `aimail.host-reservation-receipt/v1`, the
    /// reservation operation nonce and [`HostReservationReceiptPayload`]. The embedded signed
    /// reservation must exactly equal the submitted object; did-sdk additionally recomputes the
    /// reservation/HIA IDs, reservation digest, binding and reserved HostClaim linkage and
    /// verifies the chain-owner bootstrap binding and the available request role signatures.
    ///
    /// A migration reservation's current-R0 signature cannot be checked here because the current
    /// PersonControlState is not part of this transport call; chain-owner verifies it on the
    /// request.
    pub async fn create_host_reservation_envelope(
        &self,
        reservation: &HostReservation,
    ) -> Result<VerifiedHostProof<HostReservationReceiptPayload>, ChainSdkError> {
        reservation
            .validate()
            .map_err(|error| request_error("HostReservation", error))?;
        reservation
            .reservation_id()
            .map_err(|error| request_error("HostReservation reservation_id", error))?;
        reservation
            .reserved_hia_id()
            .map_err(|error| request_error("HostReservation reserved_hia_id", error))?;
        reservation
            .reservation_digest()
            .map_err(|error| request_error("HostReservation digest", error))?;
        verify_reservation_role_signatures(reservation)?;
        let nonce = reservation.body.reservation_nonce.clone();
        validate_nonce("HostReservation nonce", &nonce, 64)?;
        let url = self.url(&["host-reservations"])?;
        let proof = self
            .post_proof(url, reservation, "create host reservation")
            .await?;
        let payload =
            HostReservationReceiptPayload::verify_proof(&proof, &self.trust_roots, &nonce)
                .map_err(|error| proof_error("host reservation receipt", error))?;
        if payload.host_reservation != *reservation {
            return Err(invalid_proof(
                "host reservation receipt does not embed the submitted HostReservation",
            ));
        }
        Ok(VerifiedHostProof {
            host_proof: proof,
            payload,
        })
    }

    /// Payload-only wrapper around [`Self::create_host_reservation_envelope`].
    pub async fn create_host_reservation(
        &self,
        reservation: &HostReservation,
    ) -> Result<HostReservationReceiptPayload, ChainSdkError> {
        self.create_host_reservation_envelope(reservation)
            .await
            .map(|verified| verified.payload)
    }

    /// Submit the Provider-signed enrollment activation for a reserved enrollment.
    ///
    /// `reservation_nonce` must be the nonce of the stored signed reservation: the enrollment
    /// activation receipt echoes that nonce even though [`ProviderHostActivation`] does not carry
    /// it. Callers that hold the full signed reservation can use
    /// [`Self::activate_enrollment_for_reservation`] to derive both the path ID and the nonce.
    ///
    /// The response is verified as a write receipt with domain
    /// `aimail.host-enrollment-activation-receipt/v1` and
    /// [`HostEnrollmentActivationReceiptPayload`]. The returned epoch-1 PCS must equal the PCS
    /// deterministically built from the activation's initial registration, the returned HIA must
    /// equal the submitted HIA, and the active enrollment claim/reservation/Provider fields must
    /// match the path and activation. The receipt's top-level `state_version` and `audit_id` are
    /// the original activation commit's metadata and must be in the positive signed-64-bit range
    /// `1..=2^63-1`; they are preserved from the signed payload even when a replay carries a fresh
    /// `HostProof` timestamp and are not compared with current chain-owner state versions.
    pub async fn activate_enrollment_envelope(
        &self,
        reservation_id: &str,
        reservation_nonce: &str,
        activation: &ProviderHostActivation,
    ) -> Result<VerifiedHostProof<HostEnrollmentActivationReceiptPayload>, ChainSdkError> {
        validate_reservation_id("reservation_id", reservation_id)?;
        validate_nonce("stored reservation nonce", reservation_nonce, 64)?;
        activation
            .validate()
            .map_err(|error| request_error("ProviderHostActivation", error))?;
        if activation.reservation_id != reservation_id {
            return Err(ChainSdkError::InvalidArgument(
                "ProviderHostActivation reservation_id does not match the path reservation_id"
                    .into(),
            ));
        }
        activation
            .verify_host_signatures()
            .map_err(|error| request_error("ProviderHostActivation host signatures", error))?;
        activation
            .verify_bootstrap_binding_signature(&self.trust_roots)
            .map_err(|error| request_error("ProviderHostActivation bootstrap binding", error))?;
        let url = self.url(&["host-reservations", reservation_id, "enrollment-activation"])?;
        let proof = self
            .post_proof(url, activation, "activate enrollment")
            .await?;
        let payload = HostEnrollmentActivationReceiptPayload::verify_proof(
            &proof,
            &self.trust_roots,
            reservation_nonce,
        )
        .map_err(|error| proof_error("host enrollment activation receipt", error))?;
        validate_enrollment_activation_receipt_metadata(&payload)?;
        let expected_pcs = PersonControlState::initial(&activation.initial_registration.body)
            .map_err(|error| {
                ChainSdkError::InvalidArgument(format!(
                    "ProviderHostActivation initial registration: {error}"
                ))
            })?;
        if payload.person_control_state != expected_pcs {
            return Err(invalid_proof(
                "enrollment activation receipt PCS does not match the submitted initial registration",
            ));
        }
        if payload.host_identity_anchor != activation.host_identity_anchor {
            return Err(invalid_proof(
                "enrollment activation receipt HIA does not match the submitted HIA",
            ));
        }
        if payload.host_claim.reservation_id != reservation_id {
            return Err(invalid_proof(
                "enrollment activation receipt HostClaim does not match the path reservation_id",
            ));
        }
        if payload.host_claim.provider_id.as_deref() != Some(activation.provider_id.as_str()) {
            return Err(invalid_proof(
                "enrollment activation receipt HostClaim provider does not match the activation",
            ));
        }
        if payload.host_claim.person_id != activation.host_bootstrap_acceptance.person_id
            || payload.host_claim.person_authority
                != activation.host_bootstrap_acceptance.person_authority
            || payload.host_claim.recovery_authority
                != activation.host_bootstrap_acceptance.recovery_authority
        {
            return Err(invalid_proof(
                "enrollment activation receipt HostClaim authority fields do not match the bootstrap acceptance",
            ));
        }
        Ok(VerifiedHostProof {
            host_proof: proof,
            payload,
        })
    }

    /// Payload-only wrapper around [`Self::activate_enrollment_envelope`].
    pub async fn activate_enrollment(
        &self,
        reservation_id: &str,
        reservation_nonce: &str,
        activation: &ProviderHostActivation,
    ) -> Result<HostEnrollmentActivationReceiptPayload, ChainSdkError> {
        self.activate_enrollment_envelope(reservation_id, reservation_nonce, activation)
            .await
            .map(|verified| verified.payload)
    }

    /// Submit the Provider-signed enrollment activation for a known stored reservation.
    ///
    /// Convenience over [`Self::activate_enrollment`] that validates the full signed reservation,
    /// checks that the activation's IDs, bootstrap binding digest and acceptance/initial PCS
    /// authorities match that reservation, and then uses the reservation's stored nonce for the
    /// receipt proof check.
    pub async fn activate_enrollment_for_reservation_envelope(
        &self,
        reservation: &HostReservation,
        activation: &ProviderHostActivation,
    ) -> Result<VerifiedHostProof<HostEnrollmentActivationReceiptPayload>, ChainSdkError> {
        reservation
            .validate()
            .map_err(|error| request_error("HostReservation", error))?;
        if reservation.body.kind != ReservationKind::Enrollment {
            return Err(ChainSdkError::InvalidArgument(
                "activate_enrollment_for_reservation requires an enrollment reservation".into(),
            ));
        }
        let reservation_id = reservation
            .reservation_id()
            .map_err(|error| request_error("HostReservation reservation_id", error))?;
        let reservation_digest = reservation
            .reservation_digest()
            .map_err(|error| request_error("HostReservation digest", error))?;
        let reserved_hia_id = reservation
            .reserved_hia_id()
            .map_err(|error| request_error("HostReservation reserved_hia_id", error))?;
        verify_reservation_role_signatures(reservation)?;
        activation
            .validate()
            .map_err(|error| request_error("ProviderHostActivation", error))?;
        if activation.reservation_id != reservation_id {
            return Err(ChainSdkError::InvalidArgument(
                "ProviderHostActivation reservation_id does not match the stored reservation"
                    .into(),
            ));
        }
        if activation.reserved_hia_id != reserved_hia_id
            || activation.host_id != reservation.body.host_id
            || activation.host_key_binding_hash != reservation.body.host_key_binding_hash
        {
            return Err(ChainSdkError::InvalidArgument(
                "ProviderHostActivation Host/HIA fields do not match the stored reservation".into(),
            ));
        }
        if reservation.body.provider_id.as_deref() != Some(activation.provider_id.as_str()) {
            return Err(ChainSdkError::InvalidArgument(
                "ProviderHostActivation provider_id does not match the stored reservation".into(),
            ));
        }
        let acceptance = &activation.host_bootstrap_acceptance;
        if acceptance.person_id != reservation.body.person_id
            || acceptance.person_authority != reservation.body.person_authority
            || acceptance.recovery_authority != reservation.body.recovery_authority
        {
            return Err(ChainSdkError::InvalidArgument(
                "HostBootstrapAcceptance Person/authority fields do not match the stored reservation"
                    .into(),
            ));
        }
        let initial = &activation.initial_registration.body;
        if reservation.body.provider_id.as_deref() != Some(initial.provider_id.as_str())
            || initial.person_id != reservation.body.person_id
            || initial.active_host.host_id != reservation.body.host_id
            || initial.active_host.host_key_binding_hash != reservation.body.host_key_binding_hash
            || initial.active_host.hia_id != reserved_hia_id
            || initial.active_host.person_authority != reservation.body.person_authority
            || initial.recovery_authority != reservation.body.recovery_authority
        {
            return Err(ChainSdkError::InvalidArgument(
                "initial PersonControlState registration does not match the stored reservation"
                    .into(),
            ));
        }
        let binding = &activation.host_identity_anchor.host_bootstrap_binding;
        if binding.reservation_id != reservation_id
            || binding.reserved_hia_id != reserved_hia_id
            || binding.reservation_kind != ReservationKind::Enrollment
            || binding.reservation_digest != reservation_digest
            || binding.host_id != reservation.body.host_id
            || binding.host_key_binding_hash != reservation.body.host_key_binding_hash
        {
            return Err(ChainSdkError::InvalidArgument(
                "HIA bootstrap binding does not match the stored reservation".into(),
            ));
        }
        let verified = self
            .activate_enrollment_envelope(
                &reservation_id,
                &reservation.body.reservation_nonce,
                activation,
            )
            .await?;
        if verified.payload.host_claim.provider_authorization_digest
            != reservation.body.provider_authorization_digest
        {
            return Err(invalid_proof(
                "enrollment activation receipt HostClaim Provider authorization digest does not match the stored reservation",
            ));
        }
        Ok(verified)
    }

    /// Payload-only wrapper around [`Self::activate_enrollment_for_reservation_envelope`].
    pub async fn activate_enrollment_for_reservation(
        &self,
        reservation: &HostReservation,
        activation: &ProviderHostActivation,
    ) -> Result<HostEnrollmentActivationReceiptPayload, ChainSdkError> {
        self.activate_enrollment_for_reservation_envelope(reservation, activation)
            .await
            .map(|verified| verified.payload)
    }

    /// Submit a signed v2 migration activation for a reserved migration.
    ///
    /// The response is verified with domain `aimail.host-migration-activation-receipt/v1`, the
    /// transition nonce and [`HostMigrationActivationReceiptPayload`]. The returned target HIA
    /// must equal the submitted HIA; the target PCS/HostClaim must match the transition's target
    /// Host, HKB, HIA, A1/R1 and epoch/previous-digest references; the retired source HostClaim
    /// and retirement attestation must match each other and the transition nonce's deterministic
    /// retirement ID. The transition's current-R0 signature is verified by chain-owner, not here.
    pub async fn activate_migration_envelope(
        &self,
        reservation_id: &str,
        transition: &RecoveryTransitionV2,
    ) -> Result<VerifiedHostProof<HostMigrationActivationReceiptPayload>, ChainSdkError> {
        validate_reservation_id("reservation_id", reservation_id)?;
        validate_nonce("RecoveryTransition v2 nonce", &transition.body.nonce, 64)?;
        transition
            .validate()
            .map_err(|error| request_error("RecoveryTransition v2", error))?;
        if transition.body.reservation_id != reservation_id {
            return Err(ChainSdkError::InvalidArgument(
                "RecoveryTransition v2 reservation_id does not match the path reservation_id"
                    .into(),
            ));
        }
        transition
            .host_identity_anchor
            .verify_against_acceptance(&transition.host_bootstrap_acceptance)
            .map_err(|error| request_error("RecoveryTransition v2 HIA/acceptance", error))?;
        transition
            .host_identity_anchor
            .verify_bootstrap_binding_signature(&self.trust_roots)
            .map_err(|error| request_error("RecoveryTransition v2 bootstrap binding", error))?;
        verify_transition_role_signatures(transition)?;
        let nonce = transition.body.nonce.clone();
        let url = self.url(&["host-reservations", reservation_id, "migration-activation"])?;
        let proof = self
            .post_proof(url, transition, "activate migration")
            .await?;
        let payload =
            HostMigrationActivationReceiptPayload::verify_proof(&proof, &self.trust_roots, &nonce)
                .map_err(|error| proof_error("host migration activation receipt", error))?;
        if payload.host_identity_anchor != transition.host_identity_anchor {
            return Err(invalid_proof(
                "migration activation receipt HIA does not match the submitted HIA",
            ));
        }
        let body = &transition.body;
        if payload.host_claim.reservation_id != reservation_id
            || payload.host_claim.person_id != body.person_id
            || payload.host_claim.host_id != body.new_active_host.host_id
            || payload.host_claim.host_key_binding_hash
                != body.new_active_host.host_key_binding_hash
            || payload.host_claim.hia_id != body.new_active_host.hia_id
            || payload.host_claim.person_authority != body.new_active_host.person_authority
            || payload.host_claim.recovery_authority != body.new_recovery_authority
        {
            return Err(invalid_proof(
                "migration activation receipt HostClaim does not match the transition target",
            ));
        }
        let next_epoch = body.previous_epoch.checked_add(1).ok_or_else(|| {
            invalid_proof("RecoveryTransition v2 previous_epoch cannot be incremented")
        })?;
        let pcs = &payload.person_control_state;
        if pcs.person_id != body.person_id
            || pcs.epoch != next_epoch
            || pcs.previous_state_digest.as_deref() != Some(body.previous_state_digest.as_str())
            || pcs.active_host != body.new_active_host
            || pcs.recovery_authority != body.new_recovery_authority
        {
            return Err(invalid_proof(
                "migration activation receipt PCS does not match the transition's next state",
            ));
        }
        let previous = &payload.previous_host_claim;
        if previous.person_id != body.person_id
            || previous.retirement_reason != Some(HostRetirementReason::Migration)
        {
            return Err(invalid_proof(
                "migration activation receipt previous HostClaim does not match the transition Person",
            ));
        }
        let expected_retirement_id = verify_claim_retirement_id(
            previous,
            RetirementClaimState::Active,
            HostRetirementReason::Migration,
            &nonce,
            "migration activation previous HostClaim",
        )?;
        if payload.host_retirement_attestation.retirement_id != expected_retirement_id {
            return Err(invalid_proof(
                "migration activation retirement attestation does not match the deterministic retirement ID",
            ));
        }
        if payload.host_retirement_attestation.retired_at > proof.proof.attested_at {
            return Err(invalid_proof(
                "migration activation retirement attestation retired_at is later than the receipt proof",
            ));
        }
        Ok(VerifiedHostProof {
            host_proof: proof,
            payload,
        })
    }

    /// Payload-only wrapper around [`Self::activate_migration_envelope`].
    pub async fn activate_migration(
        &self,
        reservation_id: &str,
        transition: &RecoveryTransitionV2,
    ) -> Result<HostMigrationActivationReceiptPayload, ChainSdkError> {
        self.activate_migration_envelope(reservation_id, transition)
            .await
            .map(|verified| verified.payload)
    }

    /// Submit an already-signed current-R0 cancellation for a Reserved HostReservation.
    ///
    /// The response is verified with domain `aimail.host-reservation-cancel-receipt/v1`, the
    /// cancellation nonce and [`HostReservationCancelReceiptPayload`]. The returned cancellation
    /// must exactly equal the submitted object; the retired HostClaim must match it; enrollment
    /// cancellations carry a Person tombstone binding the exact cancellation digest while
    /// migration cancellations do not; and the deterministic retirement ID is recomputed from the
    /// cancellation nonce.
    ///
    /// For an enrollment cancellation did-sdk verifies the current-R0 signature against the
    /// returned retired HostClaim's stored recovery authority. A migration cancellation is signed
    /// by the current PersonControlState R0, which this payload does not carry; use
    /// [`Self::cancel_reservation_with_current_recovery_authority`] to complete signature
    /// verification against the stored current PCS R0.
    pub async fn cancel_reservation_envelope(
        &self,
        cancel: &HostReservationCancel,
    ) -> Result<VerifiedHostProof<HostReservationCancelReceiptPayload>, ChainSdkError> {
        cancel
            .validate()
            .map_err(|error| request_error("HostReservationCancel", error))?;
        validate_nonce("HostReservationCancel nonce", &cancel.nonce, 64)?;
        let url = self.url(&["host-reservations", &cancel.reservation_id, "cancel"])?;
        let proof = self
            .post_proof(url, cancel, "cancel host reservation")
            .await?;
        let payload = HostReservationCancelReceiptPayload::verify_proof(
            &proof,
            &self.trust_roots,
            &cancel.nonce,
        )
        .map_err(|error| proof_error("host reservation cancel receipt", error))?;
        verify_cancel_receipt(&payload, cancel)?;
        Ok(VerifiedHostProof {
            host_proof: proof,
            payload,
        })
    }

    /// Payload-only wrapper around [`Self::cancel_reservation_envelope`].
    pub async fn cancel_reservation(
        &self,
        cancel: &HostReservationCancel,
    ) -> Result<HostReservationCancelReceiptPayload, ChainSdkError> {
        self.cancel_reservation_envelope(cancel)
            .await
            .map(|verified| verified.payload)
    }

    /// Submit a cancellation and verify the current-R0 signature against a supplied R0.
    ///
    /// This is the migration-cancellation path: `current_recovery_authority` is the current
    /// PersonControlState R0 that chain-owner used to authorize the migration cancellation. For
    /// an enrollment cancellation the stored reserved HostClaim R0 may be supplied instead, but
    /// [`Self::cancel_reservation`] already verifies it from the returned HostClaim.
    pub async fn cancel_reservation_with_current_recovery_authority_envelope(
        &self,
        cancel: &HostReservationCancel,
        current_recovery_authority: &str,
    ) -> Result<VerifiedHostProof<HostReservationCancelReceiptPayload>, ChainSdkError> {
        cancel
            .validate()
            .map_err(|error| request_error("HostReservationCancel", error))?;
        validate_ed25519_did_key("current_recovery_authority", current_recovery_authority)?;
        validate_nonce("HostReservationCancel nonce", &cancel.nonce, 64)?;
        let url = self.url(&["host-reservations", &cancel.reservation_id, "cancel"])?;
        let proof = self
            .post_proof(url, cancel, "cancel host reservation")
            .await?;
        let payload =
            HostReservationCancelReceiptPayload::verify_proof_with_current_recovery_authority(
                &proof,
                &self.trust_roots,
                &cancel.nonce,
                current_recovery_authority,
            )
            .map_err(|error| proof_error("host reservation cancel receipt", error))?;
        verify_cancel_receipt(&payload, cancel)?;
        Ok(VerifiedHostProof {
            host_proof: proof,
            payload,
        })
    }

    /// Payload-only wrapper around
    /// [`Self::cancel_reservation_with_current_recovery_authority_envelope`].
    pub async fn cancel_reservation_with_current_recovery_authority(
        &self,
        cancel: &HostReservationCancel,
        current_recovery_authority: &str,
    ) -> Result<HostReservationCancelReceiptPayload, ChainSdkError> {
        self.cancel_reservation_with_current_recovery_authority_envelope(
            cancel,
            current_recovery_authority,
        )
        .await
        .map(|verified| verified.payload)
    }

    /// Read the Host-only lifecycle status with a fresh `nonce`.
    ///
    /// The response is verified as a fresh `HostProof` with domain `host.lifecycle-status/v1`
    /// and decoded as [`HostLifecycleStatus`]; the returned HostID must equal the requested
    /// HostID. Retired Hosts are valid lifecycle results. A lifecycle proof is not Person
    /// currentness.
    pub async fn host_lifecycle_status_envelope(
        &self,
        host_id: &str,
        nonce: &str,
    ) -> Result<VerifiedHostProof<HostLifecycleStatus>, ChainSdkError> {
        validate_ed25519_did_key("host_id", host_id)?;
        validate_nonce("read nonce", nonce, 64)?;
        let url = self.url_with_nonce(&["hosts", host_id, "lifecycle-status"], nonce)?;
        let proof = self.get_proof(url, "host lifecycle status").await?;
        let status =
            HostLifecycleStatus::verify_proof(&proof, &self.trust_roots, nonce, now_unix())
                .map_err(|error| proof_error("host lifecycle status", error))?;
        if status.host_id != host_id {
            return Err(invalid_proof(
                "host lifecycle status does not name the requested HostID",
            ));
        }
        Ok(VerifiedHostProof {
            host_proof: proof,
            payload: status,
        })
    }

    /// Payload-only wrapper around [`Self::host_lifecycle_status_envelope`].
    pub async fn host_lifecycle_status(
        &self,
        host_id: &str,
        nonce: &str,
    ) -> Result<HostLifecycleStatus, ChainSdkError> {
        self.host_lifecycle_status_envelope(host_id, nonce)
            .await
            .map(|verified| verified.payload)
    }

    /// Read and strictly verify the Person-aware Host currentness bundle with a fresh `nonce`.
    ///
    /// The response is verified as a fresh `HostProof` with domain
    /// `person.host-currentness/v1` and decoded as [`HostCurrentnessBundle`]. did-sdk verifies
    /// the same-state-version PCS/HostClaim/HIA/acceptance/lifecycle composition and embedded
    /// Host signatures. This method is strict currentness: an independently revoked/expired HIA,
    /// a retired/absent HIA, or any non-active HostClaim is rejected. The returned bundle's
    /// PersonID must equal the requested PersonID.
    pub async fn person_host_currentness_envelope(
        &self,
        person_id: &str,
        nonce: &str,
    ) -> Result<VerifiedHostProof<HostCurrentnessBundle>, ChainSdkError> {
        validate_person_id("person_id", person_id)?;
        validate_nonce("read nonce", nonce, 64)?;
        let url = self.url_with_nonce(
            &["person-control-states", person_id, "host-currentness"],
            nonce,
        )?;
        let proof = self.get_proof(url, "person host currentness").await?;
        let bundle =
            HostCurrentnessBundle::verify_proof(&proof, &self.trust_roots, nonce, now_unix())
                .map_err(|error| proof_error("person host currentness", error))?;
        if bundle.person_id != person_id {
            return Err(invalid_proof(
                "person host currentness bundle does not name the requested PersonID",
            ));
        }
        Ok(VerifiedHostProof {
            host_proof: proof,
            payload: bundle,
        })
    }

    /// Payload-only wrapper around [`Self::person_host_currentness_envelope`].
    pub async fn person_host_currentness(
        &self,
        person_id: &str,
        nonce: &str,
    ) -> Result<HostCurrentnessBundle, ChainSdkError> {
        self.person_host_currentness_envelope(person_id, nonce)
            .await
            .map(|verified| verified.payload)
    }

    /// Read and verify a lifecycle-only Person Host bundle with a fresh `nonce`.
    ///
    /// This is the same fresh signed read and same-state composition check as
    /// [`Self::person_host_currentness`], but uses did-sdk `verify_lifecycle_proof`: an Active
    /// HostClaim with HIA state `active`, `revoked` or `expired` is accepted. A `revoked` or
    /// `expired` result is committed-but-unusable lifecycle evidence; callers MUST NOT treat it
    /// as currentness or use it to authorize credentials, Service relationships or Profile
    /// operations. A retired or absent HIA and any non-active HostClaim remain invalid.
    pub async fn person_host_currentness_lifecycle_only_envelope(
        &self,
        person_id: &str,
        nonce: &str,
    ) -> Result<VerifiedHostProof<HostCurrentnessBundle>, ChainSdkError> {
        validate_person_id("person_id", person_id)?;
        validate_nonce("read nonce", nonce, 64)?;
        let url = self.url_with_nonce(
            &["person-control-states", person_id, "host-currentness"],
            nonce,
        )?;
        let proof = self
            .get_proof(url, "person host lifecycle-only currentness")
            .await?;
        let bundle = HostCurrentnessBundle::verify_lifecycle_proof(
            &proof,
            &self.trust_roots,
            nonce,
            now_unix(),
        )
        .map_err(|error| proof_error("person host lifecycle-only currentness", error))?;
        if bundle.person_id != person_id {
            return Err(invalid_proof(
                "person host lifecycle-only currentness bundle does not name the requested PersonID",
            ));
        }
        Ok(VerifiedHostProof {
            host_proof: proof,
            payload: bundle,
        })
    }

    /// Payload-only wrapper around
    /// [`Self::person_host_currentness_lifecycle_only_envelope`].
    pub async fn person_host_currentness_lifecycle_only(
        &self,
        person_id: &str,
        nonce: &str,
    ) -> Result<HostCurrentnessBundle, ChainSdkError> {
        self.person_host_currentness_lifecycle_only_envelope(person_id, nonce)
            .await
            .map(|verified| verified.payload)
    }

    /// Read a fresh retirement-attestation proof for `host_id` with a fresh `nonce`.
    ///
    /// The response is verified as a fresh `HostProof` with domain
    /// `host.retirement-attestation.read/v1`; its payload is decoded as
    /// [`HostRetirementAttestation`] and both the envelope proof and the durable leaf signature
    /// are verified against the pinned chain-owner roots. The returned HostID must equal the
    /// request, and the leaf's `retired_at` must not be later than the read proof's `attested_at`.
    ///
    /// The leaf alone cannot prove that its `retirement_id` matches the current signed lifecycle
    /// status. Callers that need that cross-check must pair it with a fresh
    /// [`Self::host_lifecycle_status`] read and use
    /// [`verify_retirement_attestation_against_lifecycle`].
    pub async fn host_retirement_attestation_envelope(
        &self,
        host_id: &str,
        nonce: &str,
    ) -> Result<VerifiedHostProof<HostRetirementAttestation>, ChainSdkError> {
        validate_ed25519_did_key("host_id", host_id)?;
        validate_nonce("read nonce", nonce, 64)?;
        let url = self.url_with_nonce(&["hosts", host_id, "retirement-attestation"], nonce)?;
        let proof = self.get_proof(url, "host retirement attestation").await?;
        let attestation = HostRetirementAttestation::verify_read_proof(
            &proof,
            &self.trust_roots,
            nonce,
            now_unix(),
        )
        .map_err(|error| proof_error("host retirement attestation", error))?;
        if attestation.host_id != host_id {
            return Err(invalid_proof(
                "host retirement attestation does not name the requested HostID",
            ));
        }
        if attestation.retired_at > proof.proof.attested_at {
            return Err(invalid_proof(
                "host retirement attestation retired_at is later than the read proof",
            ));
        }
        Ok(VerifiedHostProof {
            host_proof: proof,
            payload: attestation,
        })
    }

    /// Payload-only wrapper around [`Self::host_retirement_attestation_envelope`].
    pub async fn host_retirement_attestation(
        &self,
        host_id: &str,
        nonce: &str,
    ) -> Result<HostRetirementAttestation, ChainSdkError> {
        self.host_retirement_attestation_envelope(host_id, nonce)
            .await
            .map(|verified| verified.payload)
    }

    /// Submit an existing signed `PersonDeletion` to the Profile Host deletion route.
    ///
    /// The body is POSTed without the legacy query nonce. The response is verified with domain
    /// `aimail.person-deletion-result/v1`, the existing 32-lowercase-hex deletion nonce and
    /// [`HostDeletionResultPayload`]. The returned deletion must equal the submitted deletion;
    /// retirement IDs for claims retired by this deletion are recomputed from the deletion nonce;
    /// the active HostClaim named by the receipt must be retired with reason `person_deletion`
    /// and must have its retirement attestation. did-sdk verifies the embedded HostKey deletion
    /// signature and every retirement-attestation leaf signature.
    ///
    /// The request's recovery-authority signature is verified by chain-owner against the current
    /// PersonControlState; this transport call does not carry that current state.
    pub async fn delete_person_envelope(
        &self,
        deletion: &PersonDeletion,
    ) -> Result<VerifiedHostProof<HostDeletionResultPayload>, ChainSdkError> {
        deletion
            .body
            .validate()
            .map_err(|error| person_control_request_error("PersonDeletion body", error))?;
        let expected_digest = deletion
            .deletion_digest()
            .map_err(|error| person_control_request_error("PersonDeletion digest", error))?;
        validate_nonce("PersonDeletion nonce", &deletion.body.nonce, 32)?;
        let url = self.url(&[
            "person-control-states",
            &deletion.body.person_id,
            "deletions",
        ])?;
        let proof = self.post_proof(url, deletion, "delete person").await?;
        let nonce = deletion.body.nonce.as_str();
        let payload = HostDeletionResultPayload::verify_proof(&proof, &self.trust_roots, nonce)
            .map_err(|error| proof_error("person deletion result", error))?;
        if payload.person_deletion != *deletion {
            return Err(invalid_proof(
                "person deletion result does not embed the submitted PersonDeletion",
            ));
        }
        let receipt = &payload.person_deletion_receipt;
        if receipt.person_id != deletion.body.person_id
            || receipt.previous_epoch != deletion.body.previous_epoch
            || receipt.previous_state_digest != deletion.body.previous_state_digest
            || receipt.deletion_digest != expected_digest
        {
            return Err(invalid_proof(
                "person deletion receipt does not match the submitted PersonDeletion",
            ));
        }
        if receipt.retired_at == 0 || receipt.retired_at > proof.proof.attested_at {
            return Err(invalid_proof(
                "person deletion receipt retired_at is zero or later than the result proof",
            ));
        }
        let Some(current_claim) = payload
            .retired_host_claims
            .iter()
            .find(|claim| claim.host_id == receipt.host_id)
        else {
            return Err(invalid_proof(
                "person deletion result does not retire the receipt HostClaim",
            ));
        };
        if current_claim.state != HostClaimState::Retired
            || current_claim.retirement_reason != Some(HostRetirementReason::PersonDeletion)
            || current_claim.activated_at.is_none()
            || current_claim.retired_at != Some(receipt.retired_at)
        {
            return Err(invalid_proof(
                "person deletion current HostClaim is not a retired formerly-active claim for this deletion",
            ));
        }
        for claim in &payload.retired_host_claims {
            if claim.retirement_reason != Some(HostRetirementReason::PersonDeletion) {
                continue;
            }
            let previous_state = if claim.activated_at.is_some() {
                RetirementClaimState::Active
            } else {
                RetirementClaimState::Reserved
            };
            let expected_retirement_id = verify_claim_retirement_id(
                claim,
                previous_state,
                HostRetirementReason::PersonDeletion,
                nonce,
                "person deletion retired HostClaim",
            )?;
            if claim.activated_at.is_some()
                && !payload
                    .host_retirement_attestations
                    .iter()
                    .any(|attestation| {
                        attestation_matches_claim(attestation, claim)
                            && attestation.retirement_id == expected_retirement_id
                    })
            {
                return Err(invalid_proof(
                    "person deletion result is missing the retirement attestation for a formerly-active HostClaim",
                ));
            }
        }
        let mut current_attestation = None;
        for attestation in &payload.host_retirement_attestations {
            let Some(claim) = payload
                .retired_host_claims
                .iter()
                .find(|claim| attestation_matches_claim(attestation, claim))
            else {
                return Err(invalid_proof(
                    "person deletion retirement attestation does not match a retired HostClaim",
                ));
            };
            if claim.activated_at.is_none() {
                return Err(invalid_proof(
                    "person deletion result contains a retirement attestation for a never-active HostClaim",
                ));
            }
            if attestation.retired_at > proof.proof.attested_at {
                return Err(invalid_proof(
                    "person deletion retirement attestation retired_at is later than the result proof",
                ));
            }
            if claim.host_id == receipt.host_id {
                current_attestation = Some(attestation);
            }
        }
        let Some(current_attestation) = current_attestation else {
            return Err(invalid_proof(
                "person deletion result does not include the current Host's retirement attestation",
            ));
        };
        if current_attestation.retired_at != receipt.retired_at {
            return Err(invalid_proof(
                "person deletion result retirement attestation retired_at does not match the deletion receipt",
            ));
        }
        Ok(VerifiedHostProof {
            host_proof: proof,
            payload,
        })
    }

    /// Payload-only wrapper around [`Self::delete_person_envelope`].
    pub async fn delete_person(
        &self,
        deletion: &PersonDeletion,
    ) -> Result<HostDeletionResultPayload, ChainSdkError> {
        self.delete_person_envelope(deletion)
            .await
            .map(|verified| verified.payload)
    }

    /// Anchor a Profile Host backup head on the retained `PUT /backup-heads/{backup_set_id}` route.
    ///
    /// The already-signed [`ProfileHostBackupHeadAnchor`] is validated with did-sdk before
    /// transport, including its exactly-64-lowercase-hex nonce and non-zero `issued_at`. The
    /// request path uses the body's `backup_set_id`.
    ///
    /// The returned [`AttestedPersonControlState`] is the existing PCS attestation write receipt,
    /// not a `HostProof` and not currentness. The method verifies its proof domain, pinned
    /// chain-owner signer, anchor nonce, 300-second attested-state freshness window and PersonID
    /// through the existing did-sdk attested-state verifier. It also verifies the submitted
    /// HostKey signature against the returned PCS active Host and requires the returned active
    /// collection/head to equal the submitted `backup_set_id`, `revision` and `digest`. Redirects,
    /// HTTP errors, malformed or unknown receipt fields and success responses without
    /// `Cache-Control: no-store` are rejected. The caller must re-read a fresh bundle/head after a
    /// successful write before the next Backup Service operation.
    pub async fn anchor_profile_host_backup_head(
        &self,
        anchor: &ProfileHostBackupHeadAnchor,
    ) -> Result<AttestedPersonControlState, ChainSdkError> {
        anchor
            .validate()
            .map_err(|error| request_error("ProfileHostBackupHeadAnchor", error))?;
        let url = self.url(&["backup-heads", &anchor.body.backup_set_id])?;
        let attested = self
            .put_attested_person_control_state(url, anchor, "profile host backup head anchor")
            .await?;
        let trust_root = self.trusted_attestation_root(&attested.proof.signer)?;
        let state = verify_attested_person_control_state(
            &attested,
            trust_root,
            &anchor.body.person_id,
            &anchor.body.nonce,
            now_unix(),
        )
        .map_err(|error| {
            person_control_attestation_error("profile host backup head receipt", error)
        })?;
        anchor
            .verify_for_state(&state)
            .map_err(|error| proof_error("profile host backup head receipt host binding", error))?;
        let Some(head) = state.backup_head.as_ref() else {
            return Err(invalid_proof(
                "profile host backup head receipt has no anchored backup head",
            ));
        };
        if state.active_backup_set_id.as_deref() != Some(anchor.body.backup_set_id.as_str())
            || head.revision != anchor.body.revision
            || head.digest != anchor.body.digest
        {
            return Err(invalid_proof(
                "profile host backup head receipt does not match the submitted collection, revision and digest",
            ));
        }
        Ok(attested)
    }
}

/// Cross-check a verified retirement attestation against a verified lifecycle status.
///
/// Both inputs must have been verified by [`ProfileHostClient::host_retirement_attestation`] and
/// [`ProfileHostClient::host_lifecycle_status`]. This checks Host/HKB/HIA identity, that the
/// lifecycle status is Retired with a present matching `retirement_id` and terminal HIA state,
/// and that the lifecycle state version/audit id have not fallen behind the retirement fact. It
/// cannot check the leaf's `retired_at` against the lifecycle read time because the lifecycle
/// payload does not carry proof timestamps; callers must apply the fresh-read freshness rule to
/// both proofs.
pub fn verify_retirement_attestation_against_lifecycle(
    attestation: &HostRetirementAttestation,
    lifecycle: &HostLifecycleStatus,
) -> Result<(), ChainSdkError> {
    attestation
        .validate()
        .map_err(|error| proof_error("host retirement attestation", error))?;
    lifecycle
        .validate()
        .map_err(|error| proof_error("host lifecycle status", error))?;
    if lifecycle.host_id != attestation.host_id
        || lifecycle.host_key_binding_hash != attestation.host_key_binding_hash
        || lifecycle.hia_id != attestation.hia_id
    {
        return Err(invalid_proof(
            "host retirement attestation Host/HKB/HIA fields do not match the lifecycle status",
        ));
    }
    if lifecycle.host_claim_state != HostClaimState::Retired {
        return Err(invalid_proof(
            "host retirement attestation requires a Retired HostClaim in the lifecycle status",
        ));
    }
    if lifecycle.retirement_id.as_deref() != Some(attestation.retirement_id.as_str()) {
        return Err(invalid_proof(
            "host retirement attestation retirement_id does not match the lifecycle status",
        ));
    }
    if !matches!(
        lifecycle.hia_state,
        Some(HiaState::Retired | HiaState::Revoked | HiaState::Expired)
    ) {
        return Err(invalid_proof(
            "host retirement attestation requires a terminal HIA state in the lifecycle status",
        ));
    }
    if lifecycle.state_version < attestation.state_version
        || (lifecycle.state_version == attestation.state_version
            && lifecycle.audit_id != attestation.audit_id)
    {
        return Err(invalid_proof(
            "host lifecycle state_version/audit_id are older than the retirement attestation fence",
        ));
    }
    Ok(())
}

fn validate_endpoint(endpoint: &str) -> Result<(), ChainSdkError> {
    let url = Url::parse(endpoint).map_err(|error| {
        ChainSdkError::ConfigError(format!("invalid Profile Host endpoint: {error}"))
    })?;
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ChainSdkError::ConfigError(
            "Profile Host endpoint must be an http(s) URL without credentials, query or fragment"
                .into(),
        ));
    }
    match url.scheme() {
        "https" => Ok(()),
        "http" => {
            let host = url.host_str().unwrap_or_default();
            let host = host.trim_start_matches('[').trim_end_matches(']');
            let loopback = host.eq_ignore_ascii_case("localhost")
                || host
                    .parse::<IpAddr>()
                    .is_ok_and(|address| address.is_loopback());
            if loopback {
                Ok(())
            } else {
                Err(ChainSdkError::ConfigError(
                    "Profile Host endpoint must use https (http is only allowed for loopback)"
                        .into(),
                ))
            }
        }
        other => Err(ChainSdkError::ConfigError(format!(
            "Profile Host endpoint scheme must be http or https, got {other}"
        ))),
    }
}

fn validate_timeout(timeout: Duration) -> Result<(), ChainSdkError> {
    if timeout < MIN_TIMEOUT || timeout > MAX_TIMEOUT {
        return Err(ChainSdkError::ConfigError(format!(
            "Profile Host request timeout must be between {}ms and {}s inclusive",
            MIN_TIMEOUT.as_millis(),
            MAX_TIMEOUT.as_secs()
        )));
    }
    Ok(())
}

fn pin_trust_roots<I, S>(trust_roots: I) -> Result<Vec<String>, ChainSdkError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut pinned = Vec::new();
    for trust_root in trust_roots {
        let trust_root = trust_root.into();
        decode_did_key_pubkey(&trust_root).map_err(|_| {
            ChainSdkError::ConfigError("Profile Host trust root must be an Ed25519 did:key".into())
        })?;
        if !pinned.contains(&trust_root) {
            pinned.push(trust_root);
        }
    }
    if pinned.is_empty() {
        return Err(ChainSdkError::ConfigError(
            "Profile Host client requires at least one pinned trust root".into(),
        ));
    }
    Ok(pinned)
}

fn is_literal_loopback_url(url: &Url) -> bool {
    let host = url.host_str().unwrap_or_default();
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.parse::<IpAddr>()
        .is_ok_and(|address| address.is_loopback())
}

fn build_loopback_auth_header(
    auth: Option<&ProfileHostLoopbackAuth>,
) -> Result<Option<(HeaderName, HeaderValue)>, ChainSdkError> {
    let Some(auth) = auth else {
        return Ok(None);
    };
    match auth {
        ProfileHostLoopbackAuth::BearerToken(token) => {
            let secret = token.expose_secret();
            if secret.trim().is_empty() {
                return Err(ChainSdkError::ConfigError(
                    "Profile Host loopback bearer token must not be empty".into(),
                ));
            }
            if secret
                .chars()
                .any(|character| character.is_control() || character.is_whitespace())
            {
                return Err(ChainSdkError::ConfigError(
                    "Profile Host loopback bearer token must not contain whitespace or control characters"
                        .into(),
                ));
            }
            let mut header_value = String::with_capacity("Bearer ".len() + secret.len());
            header_value.push_str("Bearer ");
            header_value.push_str(secret);
            let parsed = HeaderValue::from_str(&header_value);
            header_value.zeroize();
            let parsed = parsed.map_err(|_| {
                ChainSdkError::ConfigError(
                    "Profile Host loopback bearer token is not a valid HTTP header value".into(),
                )
            })?;
            Ok(Some((HeaderName::from_static("authorization"), parsed)))
        }
        ProfileHostLoopbackAuth::DeploymentHeader { name, value } => {
            let secret = value.expose_secret();
            if secret.trim().is_empty() {
                return Err(ChainSdkError::ConfigError(
                    "Profile Host loopback deployment header value must not be empty".into(),
                ));
            }
            let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                ChainSdkError::ConfigError(
                    "Profile Host loopback deployment header name is invalid".into(),
                )
            })?;
            let header_value = HeaderValue::from_str(secret).map_err(|_| {
                ChainSdkError::ConfigError(
                    "Profile Host loopback deployment header value is not a valid HTTP header value"
                        .into(),
                )
            })?;
            Ok(Some((header_name, header_value)))
        }
    }
}

async fn decode_proof_response(
    response: reqwest::Response,
    context: &str,
) -> Result<HostProof, ChainSdkError> {
    let status = response.status();
    let body = read_bounded_body(response, context).await?;
    if !status.is_success() {
        return Err(chain_owner_rejection(status, &body, context));
    }
    serde_json::from_slice::<HostProof>(&body).map_err(|error| {
        ChainSdkError::AttestationInvalid(format!(
            "{context}: response is not a valid HostProof: {error}"
        ))
    })
}

pub(crate) async fn read_bounded_body(
    mut response: reqwest::Response,
    context: &str,
) -> Result<Vec<u8>, ChainSdkError> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BODY_BYTES as u64)
    {
        return Err(ChainSdkError::NetworkError(format!(
            "{context}: response body exceeds {MAX_RESPONSE_BODY_BYTES} bytes"
        )));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| ChainSdkError::NetworkError(format!("{context}: read body: {error}")))?
    {
        if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BODY_BYTES {
            return Err(ChainSdkError::NetworkError(format!(
                "{context}: response body exceeds {MAX_RESPONSE_BODY_BYTES} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[derive(Deserialize)]
struct ChainOwnerErrorEnvelope {
    code: String,
    #[serde(default)]
    message: String,
}

pub(crate) fn is_chain_owner_error_envelope(body: &[u8]) -> bool {
    matches!(
        serde_json::from_slice::<ChainOwnerErrorEnvelope>(body),
        Ok(envelope) if !envelope.code.trim().is_empty()
    )
}

pub(crate) fn has_no_store_cache_control(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .get_all(reqwest::header::CACHE_CONTROL)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|directive| directive.trim().eq_ignore_ascii_case("no-store"))
}

pub(crate) fn chain_owner_rejection(
    status: reqwest::StatusCode,
    body: &[u8],
    context: &str,
) -> ChainSdkError {
    let status_code = status.as_u16();
    if status.is_redirection() {
        return ChainSdkError::ProfileHostRejected {
            status: status_code,
            code: REDIRECT_ERROR_CODE.into(),
            message: format!("{context}: HTTP redirects are not followed"),
        };
    }
    match serde_json::from_slice::<ChainOwnerErrorEnvelope>(body) {
        Ok(envelope) if !envelope.code.trim().is_empty() => {
            let message = if envelope.message.is_empty() {
                format!("{context}: HTTP {status}")
            } else {
                truncate_message(&envelope.message)
            };
            ChainSdkError::ProfileHostRejected {
                status: status_code,
                code: envelope.code,
                message,
            }
        }
        _ => ChainSdkError::ProfileHostRejected {
            status: status_code,
            code: HTTP_ERROR_CODE.into(),
            message: format!(
                "{context}: HTTP {status}: {}",
                truncate_message(&String::from_utf8_lossy(body))
            ),
        },
    }
}

fn truncate_message(value: &str) -> String {
    value.chars().take(MAX_ERROR_MESSAGE_CHARS).collect()
}

fn validate_lower_hex(field: &str, value: &str, expected_len: usize) -> Result<(), ChainSdkError> {
    if value.len() != expected_len
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ChainSdkError::InvalidArgument(format!(
            "{field} must be {expected_len} lowercase hex characters"
        )));
    }
    Ok(())
}

pub(crate) fn validate_nonce(
    field: &str,
    nonce: &str,
    expected_len: usize,
) -> Result<(), ChainSdkError> {
    validate_lower_hex(field, nonce, expected_len)
}

fn validate_person_id(field: &str, person_id: &str) -> Result<(), ChainSdkError> {
    let Some(hex_part) = person_id.strip_prefix("person:") else {
        return Err(ChainSdkError::InvalidArgument(format!(
            "{field} must be person:<32 lowercase hex>"
        )));
    };
    validate_lower_hex(field, hex_part, 32).map_err(|_| {
        ChainSdkError::InvalidArgument(format!("{field} must be person:<32 lowercase hex>"))
    })
}

fn validate_reservation_id(field: &str, reservation_id: &str) -> Result<(), ChainSdkError> {
    let Some(hex_part) = reservation_id.strip_prefix("reservation:") else {
        return Err(ChainSdkError::InvalidArgument(format!(
            "{field} must be reservation:<64 lowercase hex>"
        )));
    };
    validate_lower_hex(field, hex_part, 64).map_err(|_| {
        ChainSdkError::InvalidArgument(format!("{field} must be reservation:<64 lowercase hex>"))
    })
}

fn validate_ed25519_did_key(field: &str, value: &str) -> Result<(), ChainSdkError> {
    decode_did_key_pubkey(value).map_err(|_| {
        ChainSdkError::InvalidArgument(format!("{field} must be an Ed25519 did:key"))
    })?;
    Ok(())
}

fn verify_role_signature<T: Serialize>(
    domain: &str,
    value: &T,
    signer_did: &str,
    signature: &str,
    context: &'static str,
) -> Result<(), ChainSdkError> {
    let public = decode_did_key_pubkey(signer_did).map_err(|_| {
        ChainSdkError::InvalidArgument(format!("{context}: signer must be an Ed25519 did:key"))
    })?;
    verify_object_signature(domain, value, &public, signature, context).map_err(|error| match error
    {
        PersonControlError::InvalidSignature(_) => {
            ChainSdkError::Unauthorized(format!("{context}: {error}"))
        }
        _ => ChainSdkError::InvalidArgument(format!("{context}: {error}")),
    })
}

fn verify_reservation_role_signatures(reservation: &HostReservation) -> Result<(), ChainSdkError> {
    match reservation.body.kind {
        ReservationKind::Enrollment => reservation
            .verify_signatures(None)
            .map_err(|error| request_error("HostReservation signatures", error)),
        ReservationKind::Migration => {
            let body = &reservation.body;
            verify_role_signature(
                HOST_RESERVATION_PERSON_AUTHORITY_DOMAIN,
                body,
                &body.person_authority,
                &reservation.person_authority_signature,
                "HostReservation target person-authority signature",
            )?;
            verify_role_signature(
                HOST_RESERVATION_RECOVERY_AUTHORITY_DOMAIN,
                body,
                &body.recovery_authority,
                &reservation.recovery_authority_signature,
                "HostReservation target recovery-authority signature",
            )?;
            verify_role_signature(
                HOST_RESERVATION_HOST_KEY_DOMAIN,
                body,
                &body.host_id,
                &reservation.host_key_acceptance_signature,
                "HostReservation target HostKey signature",
            )
        }
    }
}

fn verify_transition_role_signatures(
    transition: &RecoveryTransitionV2,
) -> Result<(), ChainSdkError> {
    let body = &transition.body;
    verify_role_signature(
        RECOVERY_TRANSITION_V2_HOST_KEY_DOMAIN,
        body,
        &body.new_active_host.host_id,
        &transition.new_host_key_acceptance_signature,
        "RecoveryTransition v2 target HostKey signature",
    )?;
    verify_role_signature(
        RECOVERY_TRANSITION_V2_PERSON_AUTHORITY_DOMAIN,
        body,
        &body.new_active_host.person_authority,
        &transition.new_person_authority_proof_of_possession,
        "RecoveryTransition v2 target person-authority proof",
    )?;
    verify_role_signature(
        RECOVERY_TRANSITION_V2_RECOVERY_AUTHORITY_DOMAIN,
        body,
        &body.new_recovery_authority,
        &transition.new_recovery_authority_proof_of_possession,
        "RecoveryTransition v2 target recovery-authority proof",
    )
}

fn verify_claim_retirement_id(
    claim: &HostClaim,
    previous_claim_state: RetirementClaimState,
    retirement_reason: HostRetirementReason,
    trigger_nonce: &str,
    context: &str,
) -> Result<String, ChainSdkError> {
    if claim.retirement_reason != Some(retirement_reason) {
        return Err(invalid_proof(&format!(
            "{context}: retirement reason does not match"
        )));
    }
    let input = RetirementIdInput {
        host_id: claim.host_id.clone(),
        host_key_binding_hash: claim.host_key_binding_hash.clone(),
        hia_id: claim.hia_id.clone(),
        person_id: claim.person_id.clone(),
        reservation_id: claim.reservation_id.clone(),
        reservation_kind: claim.reservation_kind,
        previous_claim_state,
        retirement_reason,
        trigger_nonce: trigger_nonce.to_string(),
    };
    let expected = input
        .retirement_id()
        .map_err(|error| proof_error(context, error))?;
    if claim.retirement_id.as_deref() != Some(expected.as_str()) {
        return Err(invalid_proof(&format!(
            "{context}: retirement_id does not match the deterministic ID"
        )));
    }
    Ok(expected)
}

fn verify_cancel_receipt(
    payload: &HostReservationCancelReceiptPayload,
    submitted: &HostReservationCancel,
) -> Result<(), ChainSdkError> {
    if payload.cancel_reservation != *submitted {
        return Err(invalid_proof(
            "host reservation cancel receipt does not embed the submitted HostReservationCancel",
        ));
    }
    let retirement_reason = match submitted.reservation_kind {
        ReservationKind::Enrollment => HostRetirementReason::ProfileAbandoned,
        ReservationKind::Migration => HostRetirementReason::CancelledReservation,
    };
    verify_claim_retirement_id(
        &payload.host_claim,
        RetirementClaimState::Reserved,
        retirement_reason,
        &submitted.nonce,
        "reservation cancellation HostClaim",
    )?;
    Ok(())
}

fn attestation_matches_claim(attestation: &HostRetirementAttestation, claim: &HostClaim) -> bool {
    claim.host_id == attestation.host_id
        && claim.host_key_binding_hash == attestation.host_key_binding_hash
        && claim.hia_id == attestation.hia_id
        && claim.retirement_id.as_deref() == Some(attestation.retirement_id.as_str())
        && claim.retired_at == Some(attestation.retired_at)
}

fn request_error(context: &str, error: HostLifecycleError) -> ChainSdkError {
    match error {
        HostLifecycleError::InvalidSignature(_) => {
            ChainSdkError::Unauthorized(format!("{context}: {error}"))
        }
        _ => ChainSdkError::InvalidArgument(format!("{context}: {error}")),
    }
}

fn person_control_request_error(context: &str, error: PersonControlError) -> ChainSdkError {
    match error {
        PersonControlError::InvalidSignature(_) => {
            ChainSdkError::Unauthorized(format!("{context}: {error}"))
        }
        _ => ChainSdkError::InvalidArgument(format!("{context}: {error}")),
    }
}

fn person_control_attestation_error(context: &str, error: PersonControlError) -> ChainSdkError {
    ChainSdkError::AttestationInvalid(format!("{context}: {error}"))
}

fn validate_enrollment_activation_receipt_metadata(
    payload: &HostEnrollmentActivationReceiptPayload,
) -> Result<(), ChainSdkError> {
    if payload.state_version == 0 || payload.state_version > i64::MAX as u64 {
        return Err(invalid_proof(
            "enrollment activation receipt state_version must be in the positive signed-64-bit range 1..=2^63-1",
        ));
    }
    if payload.audit_id == 0 || payload.audit_id > i64::MAX as u64 {
        return Err(invalid_proof(
            "enrollment activation receipt audit_id must be in the positive signed-64-bit range 1..=2^63-1",
        ));
    }
    Ok(())
}

fn proof_error(context: &str, error: HostLifecycleError) -> ChainSdkError {
    ChainSdkError::AttestationInvalid(format!("{context}: {error}"))
}

fn invalid_proof(message: &str) -> ChainSdkError {
    ChainSdkError::AttestationInvalid(message.to_string())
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
    use did_sdk::host::{
        HOST_KEY_BINDING_PROFILE, HOST_ROOT_SCHEME, HostKeyBinding, host_id_from_key_seed,
    };
    use did_sdk::host_lifecycle::{
        AUTHORITY_KEY_BINDING_STATUS_PROOF_DOMAIN, AuthorityKeyBinding, AuthorityKeyBindingStatus,
        AuthorityKeyBindingStatusKind, AuthorityKeyRole, AuthorityPrincipalKind,
        HOST_ENROLLMENT_ACTIVATION_RECEIPT_PROOF_DOMAIN, HOST_LIFECYCLE_STATUS_PROFILE,
        HOST_LIFECYCLE_STATUS_PROOF_DOMAIN, HOST_MIGRATION_ACTIVATION_RECEIPT_PROOF_DOMAIN,
        HOST_RESERVATION_CANCEL_PROFILE, HOST_RESERVATION_CANCEL_RECEIPT_PROOF_DOMAIN,
        HOST_RESERVATION_PROFILE, HOST_RESERVATION_RECEIPT_PROOF_DOMAIN,
        HOST_RETIREMENT_ATTESTATION_PROFILE, HOST_RETIREMENT_ATTESTATION_READ_PROOF_DOMAIN,
        HiaState, HostBootstrapAcceptance, HostBootstrapBinding, HostClaim, HostClaimState,
        HostCurrentnessBundle, HostDeletionResultPayload, HostEnrollmentActivationReceiptPayload,
        HostIdentityAnchorV3, HostInitialRegistration, HostLifecycleStatus,
        HostMigrationActivationReceiptPayload, HostProof, HostReservation, HostReservationBody,
        HostReservationCancel, HostReservationCancelReceiptPayload, HostReservationReceiptPayload,
        HostRetirementAttestation, HostRetirementReason, PERSON_DELETION_RESULT_PROOF_DOMAIN,
        PERSON_HOST_CURRENTNESS_PROFILE, PERSON_HOST_CURRENTNESS_PROOF_DOMAIN,
        PROVIDER_HOST_ACTIVATION_PROFILE, PROVIDER_RESERVATION_AUTHORIZATION_PROFILE,
        PersonTombstone, PersonTombstoneCause, ProfileHostBackupHeadAnchor,
        ProfileHostBackupHeadAnchorBody, ProviderHostActivation, ProviderReservationAuthorization,
        RecoveryTransitionV2, RecoveryTransitionV2Body, ReservationKind, RetirementClaimState,
        RetirementIdInput,
    };
    use did_sdk::keyvault_core::crypto::ed25519::sign_with_seed;
    use did_sdk::person_control::{
        AttestedPersonControlState, BackupHead, InitialRegistrationBody,
        PERSON_CONTROL_STATE_ATTESTATION_DOMAIN, PersonActiveHost, PersonControlState,
        PersonDeletion, PersonDeletionBody, PersonDeletionReceipt,
    };
    use serde_json::{Value, json};
    use wiremock::matchers::{header, method, path, query_param, query_param_is_missing};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const CHAIN: u8 = 1;
    const HOST: u8 = 2;
    const A0: u8 = 3;
    const R0: u8 = 4;
    const PROVIDER: u8 = 5;
    const A1: u8 = 6;
    const R1: u8 = 7;
    const SOURCE_HOST: u8 = 8;
    const SOURCE_A0: u8 = 9;
    const SOURCE_R0: u8 = 10;
    const OTHER: u8 = 11;
    const PROVIDER_ID: &str = "test-provider";
    const PROVIDER_SERVICE_ID: &str = "did:web:provider.example";
    const PROVIDER_METHOD: &str = "did:web:provider.example#person-issuer";
    const PERSON_ID: &str = "person:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const OTHER_PERSON_ID: &str = "person:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const NICKNAME: &str = "alice";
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

    fn s(tag: u8) -> [u8; 32] {
        [tag; 32]
    }

    fn d(tag: u8) -> String {
        host_id_from_key_seed(&s(tag))
    }

    fn nonce(tag: u8) -> String {
        format!("{tag:02x}").repeat(32)
    }

    fn digest(tag: u8) -> String {
        format!("blake2b:{}", format!("{tag:02x}").repeat(32))
    }

    fn test_tls_root_der() -> Vec<u8> {
        use base64::Engine as _;
        let encoded: String = TEST_TLS_ROOT_PEM
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap()
    }

    fn client_for(server: &MockServer) -> ProfileHostClient {
        ProfileHostClient::new(server.uri(), d(CHAIN)).unwrap()
    }

    fn host_binding(
        host_seed: &[u8; 32],
        issued_at: u64,
        valid_from: Option<u64>,
        valid_until: Option<u64>,
    ) -> HostKeyBinding {
        let mut binding = HostKeyBinding {
            profile: HOST_KEY_BINDING_PROFILE.to_string(),
            host_id: host_id_from_key_seed(host_seed),
            issued_at,
            valid_from,
            valid_until,
            host_root_scheme: HOST_ROOT_SCHEME,
            host_fingerprint_provider: "test.provider".to_string(),
            signature: Vec::new(),
        };
        binding.signature = sign_with_seed(host_seed, &binding.signing_input());
        binding
    }

    struct EnrollmentFixture {
        body: HostReservationBody,
        reservation: HostReservation,
        binding: HostBootstrapBinding,
        acceptance: HostBootstrapAcceptance,
        hia: HostIdentityAnchorV3,
        initial_registration: HostInitialRegistration,
    }

    fn enrollment_fixture() -> EnrollmentFixture {
        let host_binding = host_binding(&s(HOST), 100, Some(100), None);
        let authorization = ProviderReservationAuthorization {
            profile: PROVIDER_RESERVATION_AUTHORIZATION_PROFILE.to_string(),
            provider_id: PROVIDER_ID.to_string(),
            provider_service_id: PROVIDER_SERVICE_ID.to_string(),
            verification_method: PROVIDER_METHOD.to_string(),
            reservation_nonce: nonce(0x11),
            person_id: PERSON_ID.to_string(),
            person_authority: d(A0),
            recovery_authority: d(R0),
            host_id: d(HOST),
            host_key_binding_hash: host_binding.binding_hash(),
            issued_at: 1000,
            expires_at: 1600,
            provider_signature: String::new(),
        }
        .sign(&s(PROVIDER))
        .unwrap();
        let body = HostReservationBody {
            profile: HOST_RESERVATION_PROFILE.to_string(),
            kind: ReservationKind::Enrollment,
            host_id: d(HOST),
            host_key_binding_hash: host_binding.binding_hash(),
            person_id: PERSON_ID.to_string(),
            person_authority: d(A0),
            recovery_authority: d(R0),
            reservation_nonce: nonce(0x11),
            provider_id: Some(PROVIDER_ID.to_string()),
            provider_authorization: Some(authorization.clone()),
            provider_authorization_digest: Some(
                authorization.provider_authorization_digest().unwrap(),
            ),
            previous_epoch: None,
            previous_state_digest: None,
        };
        let reservation = HostReservation::sign_enrollment(
            body.clone(),
            host_binding.clone(),
            &s(A0),
            &s(R0),
            &s(HOST),
        )
        .unwrap();
        let binding = reservation.build_bootstrap_binding(200, &s(CHAIN)).unwrap();
        let acceptance = HostBootstrapAcceptance::for_binding(
            &binding,
            PERSON_ID.to_string(),
            d(A0),
            d(R0),
            210,
            &s(HOST),
        )
        .unwrap();
        let hia = HostIdentityAnchorV3::for_acceptance(&acceptance, &binding, &s(HOST)).unwrap();
        let initial_body = InitialRegistrationBody {
            provider_id: PROVIDER_ID.to_string(),
            person_id: PERSON_ID.to_string(),
            canonical_nickname: NICKNAME.to_string(),
            active_host: PersonActiveHost {
                host_id: d(HOST),
                host_key_binding_hash: host_binding.binding_hash(),
                hia_id: binding.reserved_hia_id.clone(),
                person_authority: d(A0),
            },
            recovery_authority: d(R0),
        };
        let host_acceptance = initial_body.sign_host_acceptance(&s(HOST)).unwrap();
        let initial_registration = HostInitialRegistration {
            body: initial_body,
            host_key_acceptance_signature: host_acceptance,
        };
        EnrollmentFixture {
            body,
            reservation,
            binding,
            acceptance,
            hia,
            initial_registration,
        }
    }

    fn reserved_claim(f: &EnrollmentFixture) -> HostClaim {
        HostClaim {
            profile: HOST_LIFECYCLE_STATUS_PROFILE.to_string(),
            host_id: f.body.host_id.clone(),
            host_key_binding_hash: f.body.host_key_binding_hash.clone(),
            person_id: f.body.person_id.clone(),
            reservation_kind: ReservationKind::Enrollment,
            provider_id: f.body.provider_id.clone(),
            provider_authorization_digest: f.body.provider_authorization_digest.clone(),
            person_authority: f.body.person_authority.clone(),
            recovery_authority: f.body.recovery_authority.clone(),
            hia_id: f.binding.reserved_hia_id.clone(),
            reservation_id: f.binding.reservation_id.clone(),
            state: HostClaimState::Reserved,
            reserved_at: f.binding.issued_at,
            activated_at: None,
            retired_at: None,
            retirement_reason: None,
            retirement_id: None,
        }
    }

    fn active_claim(f: &EnrollmentFixture) -> HostClaim {
        let mut claim = reserved_claim(f);
        claim.state = HostClaimState::Active;
        claim.activated_at = Some(300);
        claim
    }

    fn activation_fixture(f: &EnrollmentFixture) -> ProviderHostActivation {
        ProviderHostActivation {
            profile: PROVIDER_HOST_ACTIVATION_PROFILE.to_string(),
            provider_id: PROVIDER_ID.to_string(),
            provider_service_id: PROVIDER_SERVICE_ID.to_string(),
            verification_method: PROVIDER_METHOD.to_string(),
            reservation_id: f.binding.reservation_id.clone(),
            reserved_hia_id: f.binding.reserved_hia_id.clone(),
            host_id: f.body.host_id.clone(),
            host_key_binding_hash: f.body.host_key_binding_hash.clone(),
            host_identity_anchor: f.hia.clone(),
            host_bootstrap_acceptance: f.acceptance.clone(),
            initial_registration: f.initial_registration.clone(),
            provider_signature: String::new(),
        }
        .sign(&s(PROVIDER))
        .unwrap()
    }

    fn enrollment_receipt_payload(
        f: &EnrollmentFixture,
        activation: &ProviderHostActivation,
    ) -> HostEnrollmentActivationReceiptPayload {
        HostEnrollmentActivationReceiptPayload {
            person_control_state: PersonControlState::initial(
                &activation.initial_registration.body,
            )
            .unwrap(),
            host_claim: active_claim(f),
            host_identity_anchor: f.hia.clone(),
            state_version: 300,
            audit_id: 400,
        }
    }

    struct MigrationFixture {
        target_pcs: PersonControlState,
        reservation: HostReservation,
        binding: HostBootstrapBinding,
        hia: HostIdentityAnchorV3,
        transition: RecoveryTransitionV2,
        previous_host_claim: HostClaim,
        target_host_claim: HostClaim,
        retirement_attestation: HostRetirementAttestation,
    }

    fn migration_fixture() -> MigrationFixture {
        let source_binding = host_binding(&s(SOURCE_HOST), 100, Some(100), None);
        let source_initial = InitialRegistrationBody {
            provider_id: PROVIDER_ID.to_string(),
            person_id: PERSON_ID.to_string(),
            canonical_nickname: NICKNAME.to_string(),
            active_host: PersonActiveHost {
                host_id: d(SOURCE_HOST),
                host_key_binding_hash: source_binding.binding_hash(),
                hia_id: format!("0x{}", "ab".repeat(32)),
                person_authority: d(SOURCE_A0),
            },
            recovery_authority: d(SOURCE_R0),
        };
        let source_pcs = PersonControlState::initial(&source_initial).unwrap();
        let target_host_binding = host_binding(&s(HOST), 300, Some(300), None);
        let body = HostReservationBody {
            profile: HOST_RESERVATION_PROFILE.to_string(),
            kind: ReservationKind::Migration,
            host_id: d(HOST),
            host_key_binding_hash: target_host_binding.binding_hash(),
            person_id: PERSON_ID.to_string(),
            person_authority: d(A1),
            recovery_authority: d(R1),
            reservation_nonce: nonce(0x22),
            provider_id: None,
            provider_authorization: None,
            provider_authorization_digest: None,
            previous_epoch: Some(source_pcs.epoch),
            previous_state_digest: Some(source_pcs.state_digest.clone()),
        };
        let reservation = HostReservation::sign_migration(
            body,
            target_host_binding.clone(),
            &s(A1),
            &s(R1),
            &s(SOURCE_R0),
            &s(HOST),
        )
        .unwrap();
        let binding = reservation.build_bootstrap_binding(500, &s(CHAIN)).unwrap();
        let acceptance = HostBootstrapAcceptance::for_binding(
            &binding,
            PERSON_ID.to_string(),
            d(A1),
            d(R1),
            510,
            &s(HOST),
        )
        .unwrap();
        let hia = HostIdentityAnchorV3::for_acceptance(&acceptance, &binding, &s(HOST)).unwrap();
        let transition_body = RecoveryTransitionV2Body {
            person_id: PERSON_ID.to_string(),
            previous_epoch: source_pcs.epoch,
            previous_state_digest: source_pcs.state_digest.clone(),
            new_active_host: PersonActiveHost {
                host_id: d(HOST),
                host_key_binding_hash: target_host_binding.binding_hash(),
                hia_id: binding.reserved_hia_id.clone(),
                person_authority: d(A1),
            },
            new_recovery_authority: d(R1),
            reservation_id: binding.reservation_id.clone(),
            host_identity_anchor_hash: hia.host_identity_anchor_hash().unwrap(),
            host_bootstrap_acceptance_hash: acceptance.host_bootstrap_acceptance_hash().unwrap(),
            nonce: nonce(0x33),
            issued_at: 520,
        };
        let transition = RecoveryTransitionV2::sign(
            transition_body,
            hia.clone(),
            acceptance.clone(),
            &s(SOURCE_R0),
            &s(HOST),
            &s(A1),
            &s(R1),
        )
        .unwrap();
        let mut target_pcs = source_pcs.clone();
        target_pcs.epoch = source_pcs.epoch + 1;
        target_pcs.previous_state_digest = Some(source_pcs.state_digest.clone());
        target_pcs.active_host = PersonActiveHost {
            host_id: d(HOST),
            host_key_binding_hash: target_host_binding.binding_hash(),
            hia_id: binding.reserved_hia_id.clone(),
            person_authority: d(A1),
        };
        target_pcs.recovery_authority = d(R1);
        target_pcs.state_digest = String::new();
        target_pcs.state_digest = target_pcs.compute_state_digest().unwrap();
        let source_reservation_id = format!("reservation:{}", "cd".repeat(32));
        let previous_retirement_id = RetirementIdInput {
            host_id: d(SOURCE_HOST),
            host_key_binding_hash: source_binding.binding_hash(),
            hia_id: source_pcs.active_host.hia_id.clone(),
            person_id: PERSON_ID.to_string(),
            reservation_id: source_reservation_id.clone(),
            reservation_kind: ReservationKind::Enrollment,
            previous_claim_state: RetirementClaimState::Active,
            retirement_reason: HostRetirementReason::Migration,
            trigger_nonce: nonce(0x33),
        }
        .retirement_id()
        .unwrap();
        let previous_host_claim = HostClaim {
            profile: HOST_LIFECYCLE_STATUS_PROFILE.to_string(),
            host_id: d(SOURCE_HOST),
            host_key_binding_hash: source_binding.binding_hash(),
            person_id: PERSON_ID.to_string(),
            reservation_kind: ReservationKind::Enrollment,
            provider_id: Some(PROVIDER_ID.to_string()),
            provider_authorization_digest: Some(digest(0x99)),
            person_authority: d(SOURCE_A0),
            recovery_authority: d(SOURCE_R0),
            hia_id: source_pcs.active_host.hia_id.clone(),
            reservation_id: source_reservation_id,
            state: HostClaimState::Retired,
            reserved_at: 100,
            activated_at: Some(150),
            retired_at: Some(530),
            retirement_reason: Some(HostRetirementReason::Migration),
            retirement_id: Some(previous_retirement_id.clone()),
        };
        let target_host_claim = HostClaim {
            profile: HOST_LIFECYCLE_STATUS_PROFILE.to_string(),
            host_id: d(HOST),
            host_key_binding_hash: target_host_binding.binding_hash(),
            person_id: PERSON_ID.to_string(),
            reservation_kind: ReservationKind::Migration,
            provider_id: None,
            provider_authorization_digest: None,
            person_authority: d(A1),
            recovery_authority: d(R1),
            hia_id: binding.reserved_hia_id.clone(),
            reservation_id: binding.reservation_id.clone(),
            state: HostClaimState::Active,
            reserved_at: binding.issued_at,
            activated_at: Some(540),
            retired_at: None,
            retirement_reason: None,
            retirement_id: None,
        };
        let retirement_attestation = HostRetirementAttestation {
            profile: HOST_RETIREMENT_ATTESTATION_PROFILE.to_string(),
            host_id: d(SOURCE_HOST),
            host_key_binding_hash: source_binding.binding_hash(),
            hia_id: source_pcs.active_host.hia_id.clone(),
            retired_at: 530,
            retirement_id: previous_retirement_id,
            state_version: 9,
            audit_id: 10,
            signer: String::new(),
            signature: String::new(),
        }
        .sign(&s(CHAIN))
        .unwrap();
        MigrationFixture {
            target_pcs,
            reservation,
            binding,
            hia,
            transition,
            previous_host_claim,
            target_host_claim,
            retirement_attestation,
        }
    }

    fn migration_receipt_payload(m: &MigrationFixture) -> HostMigrationActivationReceiptPayload {
        HostMigrationActivationReceiptPayload {
            person_control_state: m.target_pcs.clone(),
            host_claim: m.target_host_claim.clone(),
            host_identity_anchor: m.hia.clone(),
            previous_host_claim: m.previous_host_claim.clone(),
            host_retirement_attestation: m.retirement_attestation.clone(),
        }
    }

    fn reserved_migration_claim(m: &MigrationFixture) -> HostClaim {
        let mut claim = m.target_host_claim.clone();
        claim.state = HostClaimState::Reserved;
        claim.activated_at = None;
        claim
    }

    fn enrollment_cancel_fixture(
        f: &EnrollmentFixture,
        cancel_nonce: &str,
        issued_at: u64,
        retired_at: u64,
    ) -> (HostReservationCancel, HostReservationCancelReceiptPayload) {
        let cancel = HostReservationCancel {
            profile: HOST_RESERVATION_CANCEL_PROFILE.to_string(),
            reservation_id: f.binding.reservation_id.clone(),
            reserved_hia_id: f.binding.reserved_hia_id.clone(),
            reservation_kind: ReservationKind::Enrollment,
            host_id: f.body.host_id.clone(),
            host_key_binding_hash: f.body.host_key_binding_hash.clone(),
            person_id: f.body.person_id.clone(),
            previous_epoch: None,
            previous_state_digest: None,
            nonce: cancel_nonce.to_string(),
            issued_at,
            signature: String::new(),
        }
        .sign(&s(R0))
        .unwrap();
        let mut host_claim = reserved_claim(f);
        host_claim.state = HostClaimState::Retired;
        host_claim.retired_at = Some(retired_at);
        host_claim.retirement_reason = Some(HostRetirementReason::ProfileAbandoned);
        host_claim.retirement_id = Some(
            RetirementIdInput {
                host_id: host_claim.host_id.clone(),
                host_key_binding_hash: host_claim.host_key_binding_hash.clone(),
                hia_id: host_claim.hia_id.clone(),
                person_id: host_claim.person_id.clone(),
                reservation_id: host_claim.reservation_id.clone(),
                reservation_kind: host_claim.reservation_kind,
                previous_claim_state: RetirementClaimState::Reserved,
                retirement_reason: HostRetirementReason::ProfileAbandoned,
                trigger_nonce: cancel.nonce.clone(),
            }
            .retirement_id()
            .unwrap(),
        );
        let tombstone = PersonTombstone {
            person_id: f.body.person_id.clone(),
            cause: PersonTombstoneCause::EnrollmentCancelled,
            tombstoned_at: retired_at,
            trigger_nonce: cancel.nonce.clone(),
            trigger_digest: cancel.cancel_reservation_digest().unwrap(),
            retired_host_ids: vec![cancel.host_id.clone()],
            previous_epoch: None,
            previous_state_digest: None,
            person_deletion_receipt: None,
            person_deletion_digest: None,
        };
        let payload = HostReservationCancelReceiptPayload {
            cancel_reservation: cancel.clone(),
            host_claim,
            person_tombstone: Some(tombstone),
        };
        (cancel, payload)
    }

    fn migration_cancel_fixture(
        m: &MigrationFixture,
        cancel_nonce: &str,
        issued_at: u64,
        retired_at: u64,
    ) -> (HostReservationCancel, HostReservationCancelReceiptPayload) {
        let cancel = HostReservationCancel {
            profile: HOST_RESERVATION_CANCEL_PROFILE.to_string(),
            reservation_id: m.binding.reservation_id.clone(),
            reserved_hia_id: m.binding.reserved_hia_id.clone(),
            reservation_kind: ReservationKind::Migration,
            host_id: m.target_host_claim.host_id.clone(),
            host_key_binding_hash: m.target_host_claim.host_key_binding_hash.clone(),
            person_id: m.target_host_claim.person_id.clone(),
            previous_epoch: Some(m.transition.body.previous_epoch),
            previous_state_digest: Some(m.transition.body.previous_state_digest.clone()),
            nonce: cancel_nonce.to_string(),
            issued_at,
            signature: String::new(),
        }
        .sign(&s(SOURCE_R0))
        .unwrap();
        let mut host_claim = reserved_migration_claim(m);
        host_claim.state = HostClaimState::Retired;
        host_claim.retired_at = Some(retired_at);
        host_claim.retirement_reason = Some(HostRetirementReason::CancelledReservation);
        host_claim.retirement_id = Some(
            RetirementIdInput {
                host_id: host_claim.host_id.clone(),
                host_key_binding_hash: host_claim.host_key_binding_hash.clone(),
                hia_id: host_claim.hia_id.clone(),
                person_id: host_claim.person_id.clone(),
                reservation_id: host_claim.reservation_id.clone(),
                reservation_kind: host_claim.reservation_kind,
                previous_claim_state: RetirementClaimState::Reserved,
                retirement_reason: HostRetirementReason::CancelledReservation,
                trigger_nonce: cancel.nonce.clone(),
            }
            .retirement_id()
            .unwrap(),
        );
        let payload = HostReservationCancelReceiptPayload {
            cancel_reservation: cancel.clone(),
            host_claim,
            person_tombstone: None,
        };
        (cancel, payload)
    }

    fn active_lifecycle(
        f: &EnrollmentFixture,
        state_version: u64,
        audit_id: u64,
    ) -> HostLifecycleStatus {
        HostLifecycleStatus {
            profile: HOST_LIFECYCLE_STATUS_PROFILE.to_string(),
            host_id: f.body.host_id.clone(),
            host_key_binding_hash: f.body.host_key_binding_hash.clone(),
            hia_id: f.binding.reserved_hia_id.clone(),
            host_claim_state: HostClaimState::Active,
            hia_state: Some(HiaState::Active),
            retirement_id: None,
            state_version,
            audit_id,
        }
    }

    fn bundle_fixture(
        f: &EnrollmentFixture,
        state_version: u64,
        audit_id: u64,
    ) -> HostCurrentnessBundle {
        HostCurrentnessBundle {
            profile: PERSON_HOST_CURRENTNESS_PROFILE.to_string(),
            person_id: PERSON_ID.to_string(),
            state_version,
            audit_id,
            person_control_state: PersonControlState::initial(&f.initial_registration.body)
                .unwrap(),
            host_claim: active_claim(f),
            host_identity_anchor: f.hia.clone(),
            host_bootstrap_acceptance: f.acceptance.clone(),
            host_lifecycle: active_lifecycle(f, state_version, audit_id),
        }
    }

    struct DeletionFixture {
        deletion: PersonDeletion,
        payload: HostDeletionResultPayload,
    }

    fn deletion_fixture(f: &EnrollmentFixture, retired_at: u64, issued_at: u64) -> DeletionFixture {
        let pcs = PersonControlState::initial(&f.initial_registration.body).unwrap();
        let deletion = PersonDeletion::sign(
            PersonDeletionBody {
                person_id: pcs.person_id.clone(),
                previous_epoch: pcs.epoch,
                previous_state_digest: pcs.state_digest.clone(),
                nonce: "ab".repeat(16),
                issued_at,
            },
            &s(HOST),
            &s(R0),
        )
        .unwrap();
        let receipt = PersonDeletionReceipt {
            person_id: deletion.body.person_id.clone(),
            previous_epoch: deletion.body.previous_epoch,
            previous_state_digest: deletion.body.previous_state_digest.clone(),
            host_id: d(HOST),
            retired_at,
            deletion_digest: deletion.deletion_digest().unwrap(),
        };
        let mut host_claim = active_claim(f);
        host_claim.state = HostClaimState::Retired;
        host_claim.retired_at = Some(retired_at);
        host_claim.retirement_reason = Some(HostRetirementReason::PersonDeletion);
        let retirement_id = RetirementIdInput {
            host_id: host_claim.host_id.clone(),
            host_key_binding_hash: host_claim.host_key_binding_hash.clone(),
            hia_id: host_claim.hia_id.clone(),
            person_id: host_claim.person_id.clone(),
            reservation_id: host_claim.reservation_id.clone(),
            reservation_kind: host_claim.reservation_kind,
            previous_claim_state: RetirementClaimState::Active,
            retirement_reason: HostRetirementReason::PersonDeletion,
            trigger_nonce: deletion.body.nonce.clone(),
        }
        .retirement_id()
        .unwrap();
        host_claim.retirement_id = Some(retirement_id.clone());
        let attestation = HostRetirementAttestation {
            profile: HOST_RETIREMENT_ATTESTATION_PROFILE.to_string(),
            host_id: host_claim.host_id.clone(),
            host_key_binding_hash: host_claim.host_key_binding_hash.clone(),
            hia_id: host_claim.hia_id.clone(),
            retired_at,
            retirement_id,
            state_version: 9,
            audit_id: 10,
            signer: String::new(),
            signature: String::new(),
        }
        .sign(&s(CHAIN))
        .unwrap();
        DeletionFixture {
            deletion: deletion.clone(),
            payload: HostDeletionResultPayload {
                person_deletion: deletion,
                person_deletion_receipt: receipt,
                retired_host_claims: vec![host_claim],
                host_retirement_attestations: vec![attestation],
            },
        }
    }

    fn retirement_read_fixture(
        f: &EnrollmentFixture,
        retired_at: u64,
        state_version: u64,
        audit_id: u64,
    ) -> HostRetirementAttestation {
        let retirement_id = RetirementIdInput {
            host_id: f.body.host_id.clone(),
            host_key_binding_hash: f.body.host_key_binding_hash.clone(),
            hia_id: f.binding.reserved_hia_id.clone(),
            person_id: f.body.person_id.clone(),
            reservation_id: f.binding.reservation_id.clone(),
            reservation_kind: ReservationKind::Enrollment,
            previous_claim_state: RetirementClaimState::Active,
            retirement_reason: HostRetirementReason::Migration,
            trigger_nonce: nonce(0x55),
        }
        .retirement_id()
        .unwrap();
        HostRetirementAttestation {
            profile: HOST_RETIREMENT_ATTESTATION_PROFILE.to_string(),
            host_id: f.body.host_id.clone(),
            host_key_binding_hash: f.body.host_key_binding_hash.clone(),
            hia_id: f.binding.reserved_hia_id.clone(),
            retired_at,
            retirement_id,
            state_version,
            audit_id,
            signer: String::new(),
            signature: String::new(),
        }
        .sign(&s(CHAIN))
        .unwrap()
    }

    fn retired_lifecycle(
        attestation: &HostRetirementAttestation,
        state_version: u64,
        audit_id: u64,
    ) -> HostLifecycleStatus {
        HostLifecycleStatus {
            profile: HOST_LIFECYCLE_STATUS_PROFILE.to_string(),
            host_id: attestation.host_id.clone(),
            host_key_binding_hash: attestation.host_key_binding_hash.clone(),
            hia_id: attestation.hia_id.clone(),
            host_claim_state: HostClaimState::Retired,
            hia_state: Some(HiaState::Retired),
            retirement_id: Some(attestation.retirement_id.clone()),
            state_version,
            audit_id,
        }
    }

    fn bound_provider_authority_status() -> AuthorityKeyBindingStatus {
        AuthorityKeyBindingStatus {
            key_did: d(PROVIDER),
            status: AuthorityKeyBindingStatusKind::Bound,
            binding: Some(AuthorityKeyBinding {
                key_did: d(PROVIDER),
                role: AuthorityKeyRole::ProviderIssuer,
                principal_kind: AuthorityPrincipalKind::Provider,
                principal_id: PROVIDER_ID.to_string(),
                verification_method: Some(PROVIDER_METHOD.to_string()),
                bound_at: 50,
                retired_at: None,
            }),
            state_version: 7,
            audit_id: 8,
        }
    }

    fn unbound_authority_status(key_did: &str) -> AuthorityKeyBindingStatus {
        AuthorityKeyBindingStatus {
            key_did: key_did.to_string(),
            status: AuthorityKeyBindingStatusKind::Unbound,
            binding: None,
            state_version: 8,
            audit_id: 9,
        }
    }

    fn chain_proof<T: Serialize>(
        payload: &T,
        domain: &str,
        nonce: &str,
        attested_at: u64,
    ) -> HostProof {
        chain_proof_with_seed(payload, domain, nonce, attested_at, &s(CHAIN))
    }

    fn chain_proof_with_seed<T: Serialize>(
        payload: &T,
        domain: &str,
        nonce: &str,
        attested_at: u64,
        seed: &[u8; 32],
    ) -> HostProof {
        HostProof::sign(
            serde_json::to_value(payload).unwrap(),
            domain,
            nonce,
            attested_at,
            seed,
        )
        .unwrap()
    }

    fn proof_json<T: Serialize>(payload: &T, domain: &str, nonce: &str, attested_at: u64) -> Value {
        serde_json::to_value(chain_proof(payload, domain, nonce, attested_at)).unwrap()
    }

    async fn mount_get(server: &MockServer, path_value: String, nonce: &str, body: Value) {
        Mock::given(method("GET"))
            .and(path(path_value))
            .and(query_param("nonce", nonce))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(server)
            .await;
    }

    async fn mount_post(server: &MockServer, path_value: String, body: Value) {
        Mock::given(method("POST"))
            .and(path(path_value))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(server)
            .await;
    }

    async fn mount_post_without_query_nonce(server: &MockServer, path_value: String, body: Value) {
        Mock::given(method("POST"))
            .and(path(path_value))
            .and(query_param_is_missing("nonce"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(server)
            .await;
    }

    fn assert_verified_envelope<T: PartialEq + std::fmt::Debug>(
        verified: VerifiedHostProof<T>,
        expected_payload: &T,
        expected_proof: &HostProof,
    ) {
        assert_eq!(&verified.payload, expected_payload);
        assert_eq!(&verified.host_proof, expected_proof);
        let (proof, payload) = verified.into_parts();
        assert_eq!(&proof, expected_proof);
        assert_eq!(&payload, expected_payload);
    }

    fn backup_set_id(character: char) -> String {
        character.to_string().repeat(43)
    }

    fn backup_anchor(
        f: &EnrollmentFixture,
        backup_set_id: &str,
        revision: u64,
        digest_value: &str,
        nonce_value: &str,
        issued_at: u64,
    ) -> ProfileHostBackupHeadAnchor {
        ProfileHostBackupHeadAnchor::sign(
            ProfileHostBackupHeadAnchorBody {
                person_id: f.body.person_id.clone(),
                backup_set_id: backup_set_id.to_string(),
                revision,
                digest: digest_value.to_string(),
                nonce: nonce_value.to_string(),
                issued_at,
            },
            &s(HOST),
        )
        .unwrap()
    }

    fn backup_pcs(
        f: &EnrollmentFixture,
        backup_set_id: &str,
        revision: u64,
        digest_value: &str,
        anchored_at: u64,
    ) -> PersonControlState {
        let mut state = PersonControlState::initial(&f.initial_registration.body).unwrap();
        state.active_backup_set_id = Some(backup_set_id.to_string());
        state.backup_head = Some(BackupHead {
            revision,
            digest: digest_value.to_string(),
            anchored_at,
        });
        state
    }

    fn attested_pcs(
        state: &PersonControlState,
        nonce_value: &str,
        attested_at: u64,
        signer_seed: &[u8; 32],
        domain: &str,
    ) -> AttestedPersonControlState {
        let state_json = serde_json::to_string(state).unwrap();
        let input = format!("{domain}\n{nonce_value}\n{attested_at}\n{state_json}");
        AttestedPersonControlState {
            state_json,
            proof: AnchorProof {
                version: 1,
                nonce: nonce_value.to_string(),
                attested_at,
                signer: host_id_from_key_seed(signer_seed),
                signature: hex::encode(sign_with_seed(signer_seed, input.as_bytes())),
            },
        }
    }

    async fn mount_put_attested_pcs(
        server: &MockServer,
        path_value: String,
        body: Value,
        no_store: bool,
    ) {
        let response = if no_store {
            ResponseTemplate::new(200)
                .insert_header("Cache-Control", "no-store")
                .set_body_json(body)
        } else {
            ResponseTemplate::new(200).set_body_json(body)
        };
        Mock::given(method("PUT"))
            .and(path(path_value))
            .and(query_param_is_missing("nonce"))
            .respond_with(response)
            .mount(server)
            .await;
    }

    #[test]
    fn client_construction_validates_endpoint_and_trust_roots() {
        let root = d(CHAIN);
        let other = d(OTHER);
        let client = ProfileHostClient::with_trust_roots(
            "http://127.0.0.1:18090/",
            [root.clone(), root.clone(), other.clone()],
        )
        .unwrap();
        assert_eq!(
            client.trusted_roots().to_vec(),
            vec![root.clone(), other.clone()]
        );
        assert!(ProfileHostClient::new("http://example.invalid", root.clone()).is_err());
        assert!(ProfileHostClient::new("https://example.invalid", root.clone()).is_ok());
        assert!(ProfileHostClient::new("http://localhost:18090", root.clone()).is_ok());
        assert!(ProfileHostClient::new("http://[::1]:18090", root.clone()).is_ok());
        assert!(ProfileHostClient::new("http://user:pass@localhost:1", root.clone()).is_err());
        assert!(ProfileHostClient::new("http://localhost:1?x=1", root.clone()).is_err());
        assert!(ProfileHostClient::new("http://localhost:1#fragment", root.clone()).is_err());
        assert!(ProfileHostClient::new("ftp://localhost:1", root.clone()).is_err());
        assert!(ProfileHostClient::new("http://localhost:1", "did:web:not-a-key").is_err());
        assert!(
            ProfileHostClient::with_trust_roots("http://localhost:1", std::iter::empty::<String>())
                .is_err()
        );
    }

    #[tokio::test]
    async fn authority_key_binding_status_reads_bound_and_unbound() {
        let server = MockServer::start().await;
        let now = now_unix();
        let bound = bound_provider_authority_status();
        bound.validate().unwrap();
        let unbound = unbound_authority_status(&d(OTHER));
        unbound.validate().unwrap();
        let bound_nonce = nonce(0x21);
        let unbound_nonce = nonce(0x22);
        mount_get(
            &server,
            format!("/authority-key-bindings/{}", d(PROVIDER)),
            &bound_nonce,
            proof_json(
                &bound,
                AUTHORITY_KEY_BINDING_STATUS_PROOF_DOMAIN,
                &bound_nonce,
                now,
            ),
        )
        .await;
        mount_get(
            &server,
            format!("/authority-key-bindings/{}", d(OTHER)),
            &unbound_nonce,
            proof_json(
                &unbound,
                AUTHORITY_KEY_BINDING_STATUS_PROOF_DOMAIN,
                &unbound_nonce,
                now,
            ),
        )
        .await;
        let client = client_for(&server);
        let fetched = client
            .authority_key_binding_status(&d(PROVIDER), &bound_nonce)
            .await
            .unwrap();
        assert_eq!(fetched, bound);
        let fetched = client
            .authority_key_binding_status(&d(OTHER), &unbound_nonce)
            .await
            .unwrap();
        assert_eq!(fetched, unbound);
    }

    #[tokio::test]
    async fn authority_key_binding_status_rejects_key_and_input_mismatches() {
        let server = MockServer::start().await;
        let nonce_value = nonce(0x23);
        let now = now_unix();
        let wrong_status = unbound_authority_status(&d(OTHER));
        mount_get(
            &server,
            format!("/authority-key-bindings/{}", d(PROVIDER)),
            &nonce_value,
            proof_json(
                &wrong_status,
                AUTHORITY_KEY_BINDING_STATUS_PROOF_DOMAIN,
                &nonce_value,
                now,
            ),
        )
        .await;
        let client = client_for(&server);
        let result = client
            .authority_key_binding_status(&d(PROVIDER), &nonce_value)
            .await;
        assert!(matches!(result, Err(ChainSdkError::AttestationInvalid(_))));
        assert!(matches!(
            client
                .authority_key_binding_status("did:web:not-a-key", &nonce_value)
                .await,
            Err(ChainSdkError::InvalidArgument(_))
        ));
        let short_nonce = "00".repeat(31);
        assert!(matches!(
            client
                .authority_key_binding_status(&d(OTHER), &short_nonce)
                .await,
            Err(ChainSdkError::InvalidArgument(_))
        ));
    }

    #[tokio::test]
    async fn create_host_reservation_verifies_receipt_for_both_kinds() {
        let f = enrollment_fixture();
        let enrollment_payload = HostReservationReceiptPayload {
            host_reservation: f.reservation.clone(),
            host_bootstrap_binding: f.binding.clone(),
            host_claim: reserved_claim(&f),
        };
        enrollment_payload.validate().unwrap();
        let server = MockServer::start().await;
        let now = now_unix();
        mount_post(
            &server,
            "/host-reservations".to_string(),
            proof_json(
                &enrollment_payload,
                HOST_RESERVATION_RECEIPT_PROOF_DOMAIN,
                &f.body.reservation_nonce,
                now,
            ),
        )
        .await;
        let client = client_for(&server);
        let fetched = client
            .create_host_reservation(&f.reservation)
            .await
            .unwrap();
        assert_eq!(fetched, enrollment_payload);

        let m = migration_fixture();
        let migration_payload = HostReservationReceiptPayload {
            host_reservation: m.reservation.clone(),
            host_bootstrap_binding: m.binding.clone(),
            host_claim: reserved_migration_claim(&m),
        };
        migration_payload.validate().unwrap();
        let server = MockServer::start().await;
        mount_post(
            &server,
            "/host-reservations".to_string(),
            proof_json(
                &migration_payload,
                HOST_RESERVATION_RECEIPT_PROOF_DOMAIN,
                &m.reservation.body.reservation_nonce,
                now,
            ),
        )
        .await;
        let client = client_for(&server);
        let fetched = client
            .create_host_reservation(&m.reservation)
            .await
            .unwrap();
        assert_eq!(fetched, migration_payload);
    }

    #[tokio::test]
    async fn create_host_reservation_rejects_embedded_reservation_mismatch() {
        let f = enrollment_fixture();
        let m = migration_fixture();
        let substituted = HostReservationReceiptPayload {
            host_reservation: m.reservation.clone(),
            host_bootstrap_binding: m.binding.clone(),
            host_claim: reserved_migration_claim(&m),
        };
        substituted.validate().unwrap();
        let server = MockServer::start().await;
        mount_post(
            &server,
            "/host-reservations".to_string(),
            proof_json(
                &substituted,
                HOST_RESERVATION_RECEIPT_PROOF_DOMAIN,
                &f.body.reservation_nonce,
                now_unix(),
            ),
        )
        .await;
        let client = client_for(&server);
        let result = client.create_host_reservation(&f.reservation).await;
        assert!(matches!(result, Err(ChainSdkError::AttestationInvalid(_))));
    }

    #[tokio::test]
    async fn create_host_reservation_rejects_wrong_signer_domain_and_nonce() {
        let f = enrollment_fixture();
        let payload = HostReservationReceiptPayload {
            host_reservation: f.reservation.clone(),
            host_bootstrap_binding: f.binding.clone(),
            host_claim: reserved_claim(&f),
        };
        let now = now_unix();
        let nonce_value = f.body.reservation_nonce.clone();
        let wrong_nonce = nonce(0x12);
        let cases = vec![
            (
                "wrong signer",
                chain_proof_with_seed(
                    &payload,
                    HOST_RESERVATION_RECEIPT_PROOF_DOMAIN,
                    &nonce_value,
                    now,
                    &s(OTHER),
                ),
            ),
            (
                "wrong domain",
                chain_proof(
                    &payload,
                    "aimail.host-reservation-receipt/v2",
                    &nonce_value,
                    now,
                ),
            ),
            (
                "wrong nonce",
                chain_proof(
                    &payload,
                    HOST_RESERVATION_RECEIPT_PROOF_DOMAIN,
                    &wrong_nonce,
                    now,
                ),
            ),
        ];
        for (label, proof) in cases {
            let server = MockServer::start().await;
            mount_post(
                &server,
                "/host-reservations".to_string(),
                serde_json::to_value(proof).unwrap(),
            )
            .await;
            let client = client_for(&server);
            let result = client.create_host_reservation(&f.reservation).await;
            assert!(
                matches!(result, Err(ChainSdkError::AttestationInvalid(_))),
                "{label}: {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn activate_enrollment_verifies_receipt_and_expected_pcs() {
        let f = enrollment_fixture();
        let activation = activation_fixture(&f);
        let payload = enrollment_receipt_payload(&f, &activation);
        payload.validate().unwrap();
        let now = now_unix();
        let server = MockServer::start().await;
        mount_post(
            &server,
            format!(
                "/host-reservations/{}/enrollment-activation",
                f.binding.reservation_id
            ),
            proof_json(
                &payload,
                HOST_ENROLLMENT_ACTIVATION_RECEIPT_PROOF_DOMAIN,
                &f.body.reservation_nonce,
                now,
            ),
        )
        .await;
        let client = client_for(&server);
        let fetched = client
            .activate_enrollment(
                &f.binding.reservation_id,
                &f.body.reservation_nonce,
                &activation,
            )
            .await
            .unwrap();
        assert_eq!(fetched, payload);
        let fetched = client
            .activate_enrollment_for_reservation(&f.reservation, &activation)
            .await
            .unwrap();
        assert_eq!(fetched, payload);
    }

    #[tokio::test]
    async fn activate_enrollment_rejects_pcs_mismatch_and_path_or_nonce_errors() {
        let f = enrollment_fixture();
        let m = migration_fixture();
        let activation = activation_fixture(&f);
        let mut payload = enrollment_receipt_payload(&f, &activation);
        payload.person_control_state.canonical_nickname = "mallory".to_string();
        payload.person_control_state.state_digest =
            payload.person_control_state.compute_state_digest().unwrap();
        payload.validate().unwrap();
        let server = MockServer::start().await;
        mount_post(
            &server,
            format!(
                "/host-reservations/{}/enrollment-activation",
                f.binding.reservation_id
            ),
            proof_json(
                &payload,
                HOST_ENROLLMENT_ACTIVATION_RECEIPT_PROOF_DOMAIN,
                &f.body.reservation_nonce,
                now_unix(),
            ),
        )
        .await;
        let client = client_for(&server);
        assert!(matches!(
            client
                .activate_enrollment(
                    &f.binding.reservation_id,
                    &f.body.reservation_nonce,
                    &activation
                )
                .await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));

        let wrong_id = format!("reservation:{}", "00".repeat(32));
        assert!(matches!(
            client
                .activate_enrollment(&wrong_id, &f.body.reservation_nonce, &activation)
                .await,
            Err(ChainSdkError::InvalidArgument(_))
        ));
        let short_nonce = "00".repeat(31);
        assert!(matches!(
            client
                .activate_enrollment(&f.binding.reservation_id, &short_nonce, &activation)
                .await,
            Err(ChainSdkError::InvalidArgument(_))
        ));
        assert!(matches!(
            client
                .activate_enrollment_for_reservation(&m.reservation, &activation)
                .await,
            Err(ChainSdkError::InvalidArgument(_))
        ));

        let server = MockServer::start().await;
        mount_post(
            &server,
            format!(
                "/host-reservations/{}/enrollment-activation",
                f.binding.reservation_id
            ),
            proof_json(
                &payload,
                HOST_ENROLLMENT_ACTIVATION_RECEIPT_PROOF_DOMAIN,
                &nonce(0x77),
                now_unix(),
            ),
        )
        .await;
        let client = client_for(&server);
        assert!(matches!(
            client
                .activate_enrollment(
                    &f.binding.reservation_id,
                    &f.body.reservation_nonce,
                    &activation
                )
                .await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));
    }

    #[tokio::test]
    async fn activate_migration_verifies_receipt() {
        let m = migration_fixture();
        let payload = migration_receipt_payload(&m);
        payload.validate().unwrap();
        let server = MockServer::start().await;
        mount_post(
            &server,
            format!(
                "/host-reservations/{}/migration-activation",
                m.binding.reservation_id
            ),
            proof_json(
                &payload,
                HOST_MIGRATION_ACTIVATION_RECEIPT_PROOF_DOMAIN,
                &m.transition.body.nonce,
                now_unix(),
            ),
        )
        .await;
        let client = client_for(&server);
        let fetched = client
            .activate_migration(&m.binding.reservation_id, &m.transition)
            .await
            .unwrap();
        assert_eq!(fetched, payload);
    }

    #[tokio::test]
    async fn activate_migration_rejects_state_and_retirement_mismatches() {
        let m = migration_fixture();
        let mut wrong_epoch = migration_receipt_payload(&m);
        wrong_epoch.person_control_state.epoch = 3;
        wrong_epoch.person_control_state.state_digest = wrong_epoch
            .person_control_state
            .compute_state_digest()
            .unwrap();
        wrong_epoch.validate().unwrap();
        let mut wrong_retirement = migration_receipt_payload(&m);
        let replacement_id = digest(0x77);
        wrong_retirement.previous_host_claim.retirement_id = Some(replacement_id.clone());
        wrong_retirement.host_retirement_attestation.retirement_id = replacement_id;
        wrong_retirement.host_retirement_attestation = wrong_retirement
            .host_retirement_attestation
            .clone()
            .sign(&s(CHAIN))
            .unwrap();
        wrong_retirement.validate().unwrap();
        let cases = vec![
            ("wrong epoch", wrong_epoch),
            ("wrong retirement id", wrong_retirement),
        ];
        for (label, payload) in cases {
            let server = MockServer::start().await;
            mount_post(
                &server,
                format!(
                    "/host-reservations/{}/migration-activation",
                    m.binding.reservation_id
                ),
                proof_json(
                    &payload,
                    HOST_MIGRATION_ACTIVATION_RECEIPT_PROOF_DOMAIN,
                    &m.transition.body.nonce,
                    now_unix(),
                ),
            )
            .await;
            let client = client_for(&server);
            let result = client
                .activate_migration(&m.binding.reservation_id, &m.transition)
                .await;
            assert!(
                matches!(result, Err(ChainSdkError::AttestationInvalid(_))),
                "{label}: {result:?}"
            );
        }

        let server = MockServer::start().await;
        let client = client_for(&server);
        let wrong_id = format!("reservation:{}", "00".repeat(32));
        assert!(matches!(
            client.activate_migration(&wrong_id, &m.transition).await,
            Err(ChainSdkError::InvalidArgument(_))
        ));
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn host_lifecycle_status_verifies_and_rejects_host_mismatch() {
        let f = enrollment_fixture();
        let lifecycle = active_lifecycle(&f, 7, 8);
        let nonce_value = nonce(0x41);
        let server = MockServer::start().await;
        mount_get(
            &server,
            format!("/hosts/{}/lifecycle-status", d(HOST)),
            &nonce_value,
            proof_json(
                &lifecycle,
                HOST_LIFECYCLE_STATUS_PROOF_DOMAIN,
                &nonce_value,
                now_unix(),
            ),
        )
        .await;
        let client = client_for(&server);
        let fetched = client
            .host_lifecycle_status(&d(HOST), &nonce_value)
            .await
            .unwrap();
        assert_eq!(fetched, lifecycle);

        let other_nonce = nonce(0x42);
        let server = MockServer::start().await;
        mount_get(
            &server,
            format!("/hosts/{}/lifecycle-status", d(OTHER)),
            &other_nonce,
            proof_json(
                &lifecycle,
                HOST_LIFECYCLE_STATUS_PROOF_DOMAIN,
                &other_nonce,
                now_unix(),
            ),
        )
        .await;
        let client = client_for(&server);
        let result = client.host_lifecycle_status(&d(OTHER), &other_nonce).await;
        assert!(matches!(result, Err(ChainSdkError::AttestationInvalid(_))));
    }

    #[tokio::test]
    async fn host_lifecycle_status_rejects_wrong_signer_domain_nonce_and_clock() {
        let f = enrollment_fixture();
        let lifecycle = active_lifecycle(&f, 7, 8);
        let nonce_value = nonce(0x43);
        let now = now_unix();
        let cases = vec![
            (
                "wrong signer",
                chain_proof_with_seed(
                    &lifecycle,
                    HOST_LIFECYCLE_STATUS_PROOF_DOMAIN,
                    &nonce_value,
                    now,
                    &s(OTHER),
                ),
                d(CHAIN),
            ),
            (
                "unpinned signer",
                chain_proof(
                    &lifecycle,
                    HOST_LIFECYCLE_STATUS_PROOF_DOMAIN,
                    &nonce_value,
                    now,
                ),
                d(OTHER),
            ),
            (
                "wrong domain",
                chain_proof(&lifecycle, "host.lifecycle-status/v2", &nonce_value, now),
                d(CHAIN),
            ),
            (
                "wrong nonce",
                chain_proof(
                    &lifecycle,
                    HOST_LIFECYCLE_STATUS_PROOF_DOMAIN,
                    &nonce(0x44),
                    now,
                ),
                d(CHAIN),
            ),
            (
                "stale proof",
                chain_proof(
                    &lifecycle,
                    HOST_LIFECYCLE_STATUS_PROOF_DOMAIN,
                    &nonce_value,
                    now.saturating_sub(1000),
                ),
                d(CHAIN),
            ),
            (
                "future proof",
                chain_proof(
                    &lifecycle,
                    HOST_LIFECYCLE_STATUS_PROOF_DOMAIN,
                    &nonce_value,
                    now + 1000,
                ),
                d(CHAIN),
            ),
        ];
        for (label, proof, trusted_root) in cases {
            let server = MockServer::start().await;
            mount_get(
                &server,
                format!("/hosts/{}/lifecycle-status", d(HOST)),
                &nonce_value,
                serde_json::to_value(proof).unwrap(),
            )
            .await;
            let client = ProfileHostClient::new(server.uri(), trusted_root).unwrap();
            let result = client.host_lifecycle_status(&d(HOST), &nonce_value).await;
            assert!(
                matches!(result, Err(ChainSdkError::AttestationInvalid(_))),
                "{label}: {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn host_lifecycle_status_rejects_malformed_json_and_unknown_fields() {
        let f = enrollment_fixture();
        let lifecycle = active_lifecycle(&f, 7, 8);
        let nonce_value = nonce(0x45);
        let now = now_unix();
        let path_value = format!("/hosts/{}/lifecycle-status", d(HOST));

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(path_value.clone()))
            .and(query_param("nonce", nonce_value.clone()))
            .respond_with(ResponseTemplate::new(200).set_body_string("not-json"))
            .mount(&server)
            .await;
        let client = client_for(&server);
        assert!(matches!(
            client.host_lifecycle_status(&d(HOST), &nonce_value).await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));

        let mut unknown_proof_field = serde_json::to_value(chain_proof(
            &lifecycle,
            HOST_LIFECYCLE_STATUS_PROOF_DOMAIN,
            &nonce_value,
            now,
        ))
        .unwrap();
        unknown_proof_field["proof"]["extra"] = json!(true);
        let server = MockServer::start().await;
        mount_get(
            &server,
            path_value.clone(),
            &nonce_value,
            unknown_proof_field,
        )
        .await;
        let client = client_for(&server);
        assert!(matches!(
            client.host_lifecycle_status(&d(HOST), &nonce_value).await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));

        let mut payload_value = serde_json::to_value(&lifecycle).unwrap();
        payload_value["extra"] = json!(true);
        let proof = HostProof::sign(
            payload_value,
            HOST_LIFECYCLE_STATUS_PROOF_DOMAIN,
            &nonce_value,
            now,
            &s(CHAIN),
        )
        .unwrap();
        let server = MockServer::start().await;
        mount_get(
            &server,
            path_value,
            &nonce_value,
            serde_json::to_value(proof).unwrap(),
        )
        .await;
        let client = client_for(&server);
        assert!(matches!(
            client.host_lifecycle_status(&d(HOST), &nonce_value).await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));
    }

    #[tokio::test]
    async fn host_lifecycle_status_rejects_redirects_and_maps_http_errors() {
        let nonce_value = nonce(0x46);
        let path_value = format!("/hosts/{}/lifecycle-status", d(HOST));
        let target = MockServer::start().await;
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(path_value.clone()))
            .and(query_param("nonce", nonce_value.clone()))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", format!("{}/redirected", target.uri())),
            )
            .mount(&server)
            .await;
        let client = client_for(&server);
        let result = client.host_lifecycle_status(&d(HOST), &nonce_value).await;
        match result {
            Err(ChainSdkError::ProfileHostRejected { status, code, .. }) => {
                assert_eq!(status, 302);
                assert_eq!(code, "UNEXPECTED_REDIRECT");
            }
            other => panic!("unexpected result: {other:?}"),
        }
        assert!(target.received_requests().await.unwrap().is_empty());

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(path_value))
            .and(query_param("nonce", nonce_value.clone()))
            .respond_with(ResponseTemplate::new(409).set_body_json(json!({
                "code": "CURRENTNESS_INVARIANT_VIOLATION",
                "message": "underlying Host state is inconsistent"
            })))
            .mount(&server)
            .await;
        let client = client_for(&server);
        let result = client.host_lifecycle_status(&d(HOST), &nonce_value).await;
        match result {
            Err(ChainSdkError::ProfileHostRejected {
                status,
                code,
                message,
            }) => {
                assert_eq!(status, 409);
                assert_eq!(code, "CURRENTNESS_INVARIANT_VIOLATION");
                assert!(message.contains("underlying Host state"));
            }
            other => panic!("unexpected result: {other:?}"),
        }
    }

    #[tokio::test]
    async fn host_lifecycle_status_rejects_oversized_body() {
        let nonce_value = nonce(0x47);
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/hosts/{}/lifecycle-status", d(HOST))))
            .and(query_param("nonce", nonce_value.clone()))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![
                b'x';
                MAX_RESPONSE_BODY_BYTES
                    + 1
            ]))
            .mount(&server)
            .await;
        let client = client_for(&server);
        assert!(matches!(
            client.host_lifecycle_status(&d(HOST), &nonce_value).await,
            Err(ChainSdkError::NetworkError(_))
        ));
    }

    #[tokio::test]
    async fn person_host_currentness_verifies_and_rejects_person_mismatch_and_nonactive_hia() {
        let f = enrollment_fixture();
        let bundle = bundle_fixture(&f, 7, 8);
        bundle.validate().unwrap();
        let nonce_value = nonce(0x51);
        let server = MockServer::start().await;
        mount_get(
            &server,
            format!("/person-control-states/{PERSON_ID}/host-currentness"),
            &nonce_value,
            proof_json(
                &bundle,
                PERSON_HOST_CURRENTNESS_PROOF_DOMAIN,
                &nonce_value,
                now_unix(),
            ),
        )
        .await;
        let client = client_for(&server);
        let fetched = client
            .person_host_currentness(PERSON_ID, &nonce_value)
            .await
            .unwrap();
        assert_eq!(fetched, bundle);

        let other_nonce = nonce(0x52);
        let server = MockServer::start().await;
        mount_get(
            &server,
            format!("/person-control-states/{OTHER_PERSON_ID}/host-currentness"),
            &other_nonce,
            proof_json(
                &bundle,
                PERSON_HOST_CURRENTNESS_PROOF_DOMAIN,
                &other_nonce,
                now_unix(),
            ),
        )
        .await;
        let client = client_for(&server);
        assert!(matches!(
            client
                .person_host_currentness(OTHER_PERSON_ID, &other_nonce)
                .await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));

        let mut revoked_bundle = bundle.clone();
        revoked_bundle.host_lifecycle.hia_state = Some(HiaState::Revoked);
        let revoked_nonce = nonce(0x53);
        let server = MockServer::start().await;
        mount_get(
            &server,
            format!("/person-control-states/{PERSON_ID}/host-currentness"),
            &revoked_nonce,
            proof_json(
                &revoked_bundle,
                PERSON_HOST_CURRENTNESS_PROOF_DOMAIN,
                &revoked_nonce,
                now_unix(),
            ),
        )
        .await;
        let client = client_for(&server);
        assert!(matches!(
            client
                .person_host_currentness(PERSON_ID, &revoked_nonce)
                .await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));
    }

    #[tokio::test]
    async fn host_retirement_attestation_verifies_and_rejects_bad_evidence() {
        let f = enrollment_fixture();
        let now = now_unix();
        let attestation = retirement_read_fixture(&f, now.saturating_sub(30), 9, 10);
        let nonce_value = nonce(0x61);
        let server = MockServer::start().await;
        mount_get(
            &server,
            format!("/hosts/{}/retirement-attestation", d(HOST)),
            &nonce_value,
            proof_json(
                &attestation,
                HOST_RETIREMENT_ATTESTATION_READ_PROOF_DOMAIN,
                &nonce_value,
                now,
            ),
        )
        .await;
        let client = client_for(&server);
        let fetched = client
            .host_retirement_attestation(&d(HOST), &nonce_value)
            .await
            .unwrap();
        assert_eq!(fetched, attestation);

        let future_attestation = retirement_read_fixture(&f, now + 60, 9, 10);
        let future_nonce = nonce(0x62);
        let server = MockServer::start().await;
        mount_get(
            &server,
            format!("/hosts/{}/retirement-attestation", d(HOST)),
            &future_nonce,
            proof_json(
                &future_attestation,
                HOST_RETIREMENT_ATTESTATION_READ_PROOF_DOMAIN,
                &future_nonce,
                now,
            ),
        )
        .await;
        let client = client_for(&server);
        assert!(matches!(
            client
                .host_retirement_attestation(&d(HOST), &future_nonce)
                .await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));

        let other_nonce = nonce(0x63);
        let server = MockServer::start().await;
        mount_get(
            &server,
            format!("/hosts/{}/retirement-attestation", d(OTHER)),
            &other_nonce,
            proof_json(
                &attestation,
                HOST_RETIREMENT_ATTESTATION_READ_PROOF_DOMAIN,
                &other_nonce,
                now,
            ),
        )
        .await;
        let client = client_for(&server);
        assert!(matches!(
            client
                .host_retirement_attestation(&d(OTHER), &other_nonce)
                .await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));

        let untrusted_leaf = retirement_read_fixture(&f, now.saturating_sub(30), 9, 10)
            .sign(&s(OTHER))
            .unwrap();
        let untrusted_nonce = nonce(0x64);
        let server = MockServer::start().await;
        mount_get(
            &server,
            format!("/hosts/{}/retirement-attestation", d(HOST)),
            &untrusted_nonce,
            proof_json(
                &untrusted_leaf,
                HOST_RETIREMENT_ATTESTATION_READ_PROOF_DOMAIN,
                &untrusted_nonce,
                now,
            ),
        )
        .await;
        let client = client_for(&server);
        assert!(matches!(
            client
                .host_retirement_attestation(&d(HOST), &untrusted_nonce)
                .await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));
    }

    #[test]
    fn retirement_attestation_lifecycle_cross_check_rejects_inconsistent_status() {
        let f = enrollment_fixture();
        let attestation = retirement_read_fixture(&f, 1000, 9, 10);
        let lifecycle = retired_lifecycle(&attestation, 9, 10);
        lifecycle.validate().unwrap();
        verify_retirement_attestation_against_lifecycle(&attestation, &lifecycle).unwrap();
        let newer = retired_lifecycle(&attestation, 12, 20);
        verify_retirement_attestation_against_lifecycle(&attestation, &newer).unwrap();
        let mut revoked_hia = retired_lifecycle(&attestation, 12, 20);
        revoked_hia.hia_state = Some(HiaState::Revoked);
        revoked_hia.validate().unwrap();
        verify_retirement_attestation_against_lifecycle(&attestation, &revoked_hia).unwrap();
        let older = retired_lifecycle(&attestation, 8, 10);
        assert!(verify_retirement_attestation_against_lifecycle(&attestation, &older).is_err());
        let audit_mismatch = retired_lifecycle(&attestation, 9, 11);
        assert!(
            verify_retirement_attestation_against_lifecycle(&attestation, &audit_mismatch).is_err()
        );
        let mut wrong_retirement = retired_lifecycle(&attestation, 9, 10);
        wrong_retirement.retirement_id = Some(digest(0x77));
        assert!(
            verify_retirement_attestation_against_lifecycle(&attestation, &wrong_retirement)
                .is_err()
        );
        let mut wrong_host = retired_lifecycle(&attestation, 9, 10);
        wrong_host.host_id = d(OTHER);
        assert!(
            verify_retirement_attestation_against_lifecycle(&attestation, &wrong_host).is_err()
        );
        let active = active_lifecycle(&f, 9, 10);
        assert!(verify_retirement_attestation_against_lifecycle(&attestation, &active).is_err());
    }

    #[tokio::test]
    async fn delete_person_verifies_profile_host_result_and_rejects_other_deletion() {
        let f = enrollment_fixture();
        let now = now_unix();
        let fixture = deletion_fixture(&f, now.saturating_sub(5), now);
        fixture.payload.validate().unwrap();
        let server = MockServer::start().await;
        mount_post_without_query_nonce(
            &server,
            format!("/person-control-states/{PERSON_ID}/deletions"),
            proof_json(
                &fixture.payload,
                PERSON_DELETION_RESULT_PROOF_DOMAIN,
                &fixture.deletion.body.nonce,
                now,
            ),
        )
        .await;
        let client = client_for(&server);
        let fetched = client.delete_person(&fixture.deletion).await.unwrap();
        assert_eq!(fetched, fixture.payload);

        let mut other_body = fixture.deletion.body.clone();
        other_body.nonce = "cd".repeat(16);
        other_body.issued_at += 1;
        let other_deletion = PersonDeletion::sign(other_body, &s(HOST), &s(R0)).unwrap();
        let server = MockServer::start().await;
        mount_post_without_query_nonce(
            &server,
            format!("/person-control-states/{PERSON_ID}/deletions"),
            proof_json(
                &fixture.payload,
                PERSON_DELETION_RESULT_PROOF_DOMAIN,
                &other_deletion.body.nonce,
                now,
            ),
        )
        .await;
        let client = client_for(&server);
        let result = client.delete_person(&other_deletion).await;
        assert!(matches!(result, Err(ChainSdkError::AttestationInvalid(_))));
    }

    #[tokio::test]
    async fn delete_person_rejects_missing_attestation_and_nondeterministic_retirement_id() {
        let f = enrollment_fixture();
        let now = now_unix();
        let fixture = deletion_fixture(&f, now.saturating_sub(5), now);

        let mut missing_attestation = fixture.payload.clone();
        missing_attestation.host_retirement_attestations.clear();
        assert!(missing_attestation.validate().is_err());
        let server = MockServer::start().await;
        mount_post_without_query_nonce(
            &server,
            format!("/person-control-states/{PERSON_ID}/deletions"),
            proof_json(
                &missing_attestation,
                PERSON_DELETION_RESULT_PROOF_DOMAIN,
                &fixture.deletion.body.nonce,
                now,
            ),
        )
        .await;
        let client = client_for(&server);
        let result = client.delete_person(&fixture.deletion).await;
        assert!(matches!(result, Err(ChainSdkError::AttestationInvalid(_))));

        let mut nondeterministic = fixture.payload.clone();
        let replacement_id = digest(0x77);
        let host_id = nondeterministic.person_deletion_receipt.host_id.clone();
        let current_claim = nondeterministic
            .retired_host_claims
            .iter_mut()
            .find(|claim| claim.host_id == host_id)
            .unwrap();
        current_claim.retirement_id = Some(replacement_id.clone());
        nondeterministic
            .host_retirement_attestations
            .iter_mut()
            .find(|attestation| attestation.host_id == host_id)
            .unwrap()
            .retirement_id = replacement_id;
        nondeterministic.host_retirement_attestations = nondeterministic
            .host_retirement_attestations
            .into_iter()
            .map(|attestation| attestation.sign(&s(CHAIN)).unwrap())
            .collect();
        nondeterministic.validate().unwrap();
        let server = MockServer::start().await;
        mount_post_without_query_nonce(
            &server,
            format!("/person-control-states/{PERSON_ID}/deletions"),
            proof_json(
                &nondeterministic,
                PERSON_DELETION_RESULT_PROOF_DOMAIN,
                &fixture.deletion.body.nonce,
                now,
            ),
        )
        .await;
        let client = client_for(&server);
        let result = client.delete_person(&fixture.deletion).await;
        assert!(matches!(result, Err(ChainSdkError::AttestationInvalid(_))));
    }

    #[tokio::test]
    async fn activation_path_and_reservation_mismatches_fail_before_network() {
        let f = enrollment_fixture();
        let m = migration_fixture();
        let activation = activation_fixture(&f);
        let server = MockServer::start().await;
        let client = client_for(&server);
        let wrong_id = format!("reservation:{}", "00".repeat(32));
        assert!(matches!(
            client
                .activate_enrollment(&wrong_id, &f.body.reservation_nonce, &activation)
                .await,
            Err(ChainSdkError::InvalidArgument(_))
        ));
        assert!(matches!(
            client.activate_migration(&wrong_id, &m.transition).await,
            Err(ChainSdkError::InvalidArgument(_))
        ));
        assert!(matches!(
            client
                .activate_enrollment_for_reservation(&m.reservation, &activation)
                .await,
            Err(ChainSdkError::InvalidArgument(_))
        ));
        let mut altered_activation = activation.clone();
        altered_activation.reservation_id = wrong_id;
        assert!(matches!(
            client
                .activate_enrollment_for_reservation(&f.reservation, &altered_activation)
                .await,
            Err(ChainSdkError::InvalidArgument(_))
        ));
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn cancel_reservation_verifies_enrollment_and_migration_receipts() {
        let f = enrollment_fixture();
        let (enrollment_cancel, enrollment_payload) =
            enrollment_cancel_fixture(&f, &nonce(0x56), 1000, 1100);
        enrollment_payload.validate().unwrap();
        let server = MockServer::start().await;
        mount_post(
            &server,
            format!(
                "/host-reservations/{}/cancel",
                enrollment_cancel.reservation_id
            ),
            proof_json(
                &enrollment_payload,
                HOST_RESERVATION_CANCEL_RECEIPT_PROOF_DOMAIN,
                &enrollment_cancel.nonce,
                now_unix(),
            ),
        )
        .await;
        let client = client_for(&server);
        let fetched = client.cancel_reservation(&enrollment_cancel).await.unwrap();
        assert_eq!(fetched, enrollment_payload);
        let fetched = client
            .cancel_reservation_with_current_recovery_authority(&enrollment_cancel, &d(R0))
            .await
            .unwrap();
        assert_eq!(fetched, enrollment_payload);

        let m = migration_fixture();
        let (migration_cancel, migration_payload) =
            migration_cancel_fixture(&m, &nonce(0x57), 1000, 1300);
        migration_payload.validate().unwrap();
        let server = MockServer::start().await;
        mount_post(
            &server,
            format!(
                "/host-reservations/{}/cancel",
                migration_cancel.reservation_id
            ),
            proof_json(
                &migration_payload,
                HOST_RESERVATION_CANCEL_RECEIPT_PROOF_DOMAIN,
                &migration_cancel.nonce,
                now_unix(),
            ),
        )
        .await;
        let client = client_for(&server);
        let fetched = client.cancel_reservation(&migration_cancel).await.unwrap();
        assert_eq!(fetched, migration_payload);
        let fetched = client
            .cancel_reservation_with_current_recovery_authority(&migration_cancel, &d(SOURCE_R0))
            .await
            .unwrap();
        assert_eq!(fetched, migration_payload);
        assert!(matches!(
            client
                .cancel_reservation_with_current_recovery_authority(&migration_cancel, &d(A1))
                .await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));
    }

    #[tokio::test]
    async fn cancel_reservation_rejects_mismatches_and_nondeterministic_retirement() {
        let f = enrollment_fixture();
        let (cancel, payload) = enrollment_cancel_fixture(&f, &nonce(0x58), 1000, 1100);
        payload.validate().unwrap();

        let (_, alternate) = enrollment_cancel_fixture(&f, &cancel.nonce, 1001, 1101);
        alternate.validate().unwrap();
        let server = MockServer::start().await;
        mount_post(
            &server,
            format!("/host-reservations/{}/cancel", cancel.reservation_id),
            proof_json(
                &alternate,
                HOST_RESERVATION_CANCEL_RECEIPT_PROOF_DOMAIN,
                &cancel.nonce,
                now_unix(),
            ),
        )
        .await;
        let client = client_for(&server);
        assert!(matches!(
            client.cancel_reservation(&cancel).await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));

        let mut wrong_retirement = payload.clone();
        wrong_retirement.host_claim.retirement_id = Some(digest(0x77));
        wrong_retirement.validate().unwrap();
        let server = MockServer::start().await;
        mount_post(
            &server,
            format!("/host-reservations/{}/cancel", cancel.reservation_id),
            proof_json(
                &wrong_retirement,
                HOST_RESERVATION_CANCEL_RECEIPT_PROOF_DOMAIN,
                &cancel.nonce,
                now_unix(),
            ),
        )
        .await;
        let client = client_for(&server);
        assert!(matches!(
            client.cancel_reservation(&cancel).await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));

        let bad_cancel = HostReservationCancel {
            signature: String::new(),
            ..cancel.clone()
        }
        .sign(&s(OTHER))
        .unwrap();
        let mut bad_r0 = payload.clone();
        bad_r0.cancel_reservation = bad_cancel.clone();
        bad_r0.person_tombstone.as_mut().unwrap().trigger_digest =
            bad_cancel.cancel_reservation_digest().unwrap();
        bad_r0.validate().unwrap();
        let server = MockServer::start().await;
        mount_post(
            &server,
            format!("/host-reservations/{}/cancel", cancel.reservation_id),
            proof_json(
                &bad_r0,
                HOST_RESERVATION_CANCEL_RECEIPT_PROOF_DOMAIN,
                &cancel.nonce,
                now_unix(),
            ),
        )
        .await;
        let client = client_for(&server);
        assert!(matches!(
            client.cancel_reservation(&bad_cancel).await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));

        let server = MockServer::start().await;
        mount_post(
            &server,
            format!("/host-reservations/{}/cancel", cancel.reservation_id),
            proof_json(
                &payload,
                HOST_RESERVATION_CANCEL_RECEIPT_PROOF_DOMAIN,
                &nonce(0x99),
                now_unix(),
            ),
        )
        .await;
        let client = client_for(&server);
        assert!(matches!(
            client.cancel_reservation(&cancel).await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));
    }

    #[tokio::test]
    async fn lifecycle_only_currentness_accepts_terminal_hia_and_rejects_retired_hia() {
        let f = enrollment_fixture();
        let bundle = bundle_fixture(&f, 7, 8);
        for (tag, state) in [
            (0x70, HiaState::Active),
            (0x71, HiaState::Revoked),
            (0x72, HiaState::Expired),
        ] {
            let mut candidate = bundle.clone();
            candidate.host_lifecycle.hia_state = Some(state);
            candidate.validate_lifecycle().unwrap();
            let nonce_value = nonce(tag);
            let server = MockServer::start().await;
            mount_get(
                &server,
                format!("/person-control-states/{PERSON_ID}/host-currentness"),
                &nonce_value,
                proof_json(
                    &candidate,
                    PERSON_HOST_CURRENTNESS_PROOF_DOMAIN,
                    &nonce_value,
                    now_unix(),
                ),
            )
            .await;
            let client = client_for(&server);
            let fetched = client
                .person_host_currentness_lifecycle_only(PERSON_ID, &nonce_value)
                .await
                .unwrap();
            assert_eq!(fetched, candidate);
        }

        for (tag, state) in [(0x73, Some(HiaState::Retired)), (0x74, None)] {
            let mut candidate = bundle.clone();
            candidate.host_lifecycle.hia_state = state;
            let nonce_value = nonce(tag);
            let server = MockServer::start().await;
            mount_get(
                &server,
                format!("/person-control-states/{PERSON_ID}/host-currentness"),
                &nonce_value,
                proof_json(
                    &candidate,
                    PERSON_HOST_CURRENTNESS_PROOF_DOMAIN,
                    &nonce_value,
                    now_unix(),
                ),
            )
            .await;
            let client = client_for(&server);
            assert!(matches!(
                client
                    .person_host_currentness_lifecycle_only(PERSON_ID, &nonce_value)
                    .await,
                Err(ChainSdkError::AttestationInvalid(_))
            ));
        }

        let nonce_value = nonce(0x75);
        let server = MockServer::start().await;
        mount_get(
            &server,
            format!("/person-control-states/{OTHER_PERSON_ID}/host-currentness"),
            &nonce_value,
            proof_json(
                &bundle,
                PERSON_HOST_CURRENTNESS_PROOF_DOMAIN,
                &nonce_value,
                now_unix(),
            ),
        )
        .await;
        let client = client_for(&server);
        assert!(matches!(
            client
                .person_host_currentness_lifecycle_only(OTHER_PERSON_ID, &nonce_value)
                .await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));
    }

    #[tokio::test]
    async fn receipt_envelope_variants_return_exact_host_proofs() {
        let f = enrollment_fixture();
        let now = now_unix();

        let reservation_payload = HostReservationReceiptPayload {
            host_reservation: f.reservation.clone(),
            host_bootstrap_binding: f.binding.clone(),
            host_claim: reserved_claim(&f),
        };
        let reservation_proof = chain_proof(
            &reservation_payload,
            HOST_RESERVATION_RECEIPT_PROOF_DOMAIN,
            &f.body.reservation_nonce,
            now,
        );
        let server = MockServer::start().await;
        mount_post(
            &server,
            "/host-reservations".to_string(),
            serde_json::to_value(&reservation_proof).unwrap(),
        )
        .await;
        let client = client_for(&server);
        let verified = client
            .create_host_reservation_envelope(&f.reservation)
            .await
            .unwrap();
        assert_verified_envelope(verified, &reservation_payload, &reservation_proof);

        let activation = activation_fixture(&f);
        let activation_payload = enrollment_receipt_payload(&f, &activation);
        let activation_proof = chain_proof(
            &activation_payload,
            HOST_ENROLLMENT_ACTIVATION_RECEIPT_PROOF_DOMAIN,
            &f.body.reservation_nonce,
            now,
        );
        let server = MockServer::start().await;
        mount_post(
            &server,
            format!(
                "/host-reservations/{}/enrollment-activation",
                f.binding.reservation_id
            ),
            serde_json::to_value(&activation_proof).unwrap(),
        )
        .await;
        let client = client_for(&server);
        let verified = client
            .activate_enrollment_envelope(
                &f.binding.reservation_id,
                &f.body.reservation_nonce,
                &activation,
            )
            .await
            .unwrap();
        assert_verified_envelope(verified, &activation_payload, &activation_proof);
        let verified = client
            .activate_enrollment_for_reservation_envelope(&f.reservation, &activation)
            .await
            .unwrap();
        assert_verified_envelope(verified, &activation_payload, &activation_proof);

        let m = migration_fixture();
        let migration_payload = migration_receipt_payload(&m);
        let migration_proof = chain_proof(
            &migration_payload,
            HOST_MIGRATION_ACTIVATION_RECEIPT_PROOF_DOMAIN,
            &m.transition.body.nonce,
            now,
        );
        let server = MockServer::start().await;
        mount_post(
            &server,
            format!(
                "/host-reservations/{}/migration-activation",
                m.binding.reservation_id
            ),
            serde_json::to_value(&migration_proof).unwrap(),
        )
        .await;
        let client = client_for(&server);
        let verified = client
            .activate_migration_envelope(&m.binding.reservation_id, &m.transition)
            .await
            .unwrap();
        assert_verified_envelope(verified, &migration_payload, &migration_proof);

        let (enrollment_cancel, enrollment_cancel_payload) =
            enrollment_cancel_fixture(&f, &nonce(0x56), 1000, 1100);
        let enrollment_cancel_proof = chain_proof(
            &enrollment_cancel_payload,
            HOST_RESERVATION_CANCEL_RECEIPT_PROOF_DOMAIN,
            &enrollment_cancel.nonce,
            now,
        );
        let server = MockServer::start().await;
        mount_post(
            &server,
            format!(
                "/host-reservations/{}/cancel",
                enrollment_cancel.reservation_id
            ),
            serde_json::to_value(&enrollment_cancel_proof).unwrap(),
        )
        .await;
        let client = client_for(&server);
        let verified = client
            .cancel_reservation_envelope(&enrollment_cancel)
            .await
            .unwrap();
        assert_verified_envelope(
            verified,
            &enrollment_cancel_payload,
            &enrollment_cancel_proof,
        );

        let (migration_cancel, migration_cancel_payload) =
            migration_cancel_fixture(&m, &nonce(0x57), 1000, 1300);
        let migration_cancel_proof = chain_proof(
            &migration_cancel_payload,
            HOST_RESERVATION_CANCEL_RECEIPT_PROOF_DOMAIN,
            &migration_cancel.nonce,
            now,
        );
        let server = MockServer::start().await;
        mount_post(
            &server,
            format!(
                "/host-reservations/{}/cancel",
                migration_cancel.reservation_id
            ),
            serde_json::to_value(&migration_cancel_proof).unwrap(),
        )
        .await;
        let client = client_for(&server);
        let verified = client
            .cancel_reservation_with_current_recovery_authority_envelope(
                &migration_cancel,
                &d(SOURCE_R0),
            )
            .await
            .unwrap();
        assert_verified_envelope(verified, &migration_cancel_payload, &migration_cancel_proof);
    }

    #[tokio::test]
    async fn read_envelope_variants_return_exact_host_proofs() {
        let f = enrollment_fixture();
        let now = now_unix();

        let authority_status = bound_provider_authority_status();
        let authority_nonce = nonce(0x81);
        let authority_proof = chain_proof(
            &authority_status,
            AUTHORITY_KEY_BINDING_STATUS_PROOF_DOMAIN,
            &authority_nonce,
            now,
        );
        let server = MockServer::start().await;
        mount_get(
            &server,
            format!("/authority-key-bindings/{}", d(PROVIDER)),
            &authority_nonce,
            serde_json::to_value(&authority_proof).unwrap(),
        )
        .await;
        let client = client_for(&server);
        let verified = client
            .authority_key_binding_status_envelope(&d(PROVIDER), &authority_nonce)
            .await
            .unwrap();
        assert_verified_envelope(verified, &authority_status, &authority_proof);

        let lifecycle = active_lifecycle(&f, 7, 8);
        let lifecycle_nonce = nonce(0x82);
        let lifecycle_proof = chain_proof(
            &lifecycle,
            HOST_LIFECYCLE_STATUS_PROOF_DOMAIN,
            &lifecycle_nonce,
            now,
        );
        let server = MockServer::start().await;
        mount_get(
            &server,
            format!("/hosts/{}/lifecycle-status", d(HOST)),
            &lifecycle_nonce,
            serde_json::to_value(&lifecycle_proof).unwrap(),
        )
        .await;
        let client = client_for(&server);
        let verified = client
            .host_lifecycle_status_envelope(&d(HOST), &lifecycle_nonce)
            .await
            .unwrap();
        assert_verified_envelope(verified, &lifecycle, &lifecycle_proof);

        let bundle = bundle_fixture(&f, 7, 8);
        let currentness_nonce = nonce(0x83);
        let currentness_proof = chain_proof(
            &bundle,
            PERSON_HOST_CURRENTNESS_PROOF_DOMAIN,
            &currentness_nonce,
            now,
        );
        let server = MockServer::start().await;
        mount_get(
            &server,
            format!("/person-control-states/{PERSON_ID}/host-currentness"),
            &currentness_nonce,
            serde_json::to_value(&currentness_proof).unwrap(),
        )
        .await;
        let client = client_for(&server);
        let verified = client
            .person_host_currentness_envelope(PERSON_ID, &currentness_nonce)
            .await
            .unwrap();
        assert_verified_envelope(verified, &bundle, &currentness_proof);

        let mut lifecycle_only_bundle = bundle.clone();
        lifecycle_only_bundle.host_lifecycle.hia_state = Some(HiaState::Revoked);
        let lifecycle_only_nonce = nonce(0x84);
        let lifecycle_only_proof = chain_proof(
            &lifecycle_only_bundle,
            PERSON_HOST_CURRENTNESS_PROOF_DOMAIN,
            &lifecycle_only_nonce,
            now,
        );
        let server = MockServer::start().await;
        mount_get(
            &server,
            format!("/person-control-states/{PERSON_ID}/host-currentness"),
            &lifecycle_only_nonce,
            serde_json::to_value(&lifecycle_only_proof).unwrap(),
        )
        .await;
        let client = client_for(&server);
        let verified = client
            .person_host_currentness_lifecycle_only_envelope(PERSON_ID, &lifecycle_only_nonce)
            .await
            .unwrap();
        assert_verified_envelope(verified, &lifecycle_only_bundle, &lifecycle_only_proof);

        let attestation = retirement_read_fixture(&f, now.saturating_sub(30), 9, 10);
        let retirement_nonce = nonce(0x85);
        let retirement_proof = chain_proof(
            &attestation,
            HOST_RETIREMENT_ATTESTATION_READ_PROOF_DOMAIN,
            &retirement_nonce,
            now,
        );
        let server = MockServer::start().await;
        mount_get(
            &server,
            format!("/hosts/{}/retirement-attestation", d(HOST)),
            &retirement_nonce,
            serde_json::to_value(&retirement_proof).unwrap(),
        )
        .await;
        let client = client_for(&server);
        let verified = client
            .host_retirement_attestation_envelope(&d(HOST), &retirement_nonce)
            .await
            .unwrap();
        assert_verified_envelope(verified, &attestation, &retirement_proof);
    }

    #[tokio::test]
    async fn deletion_envelope_preserves_exact_host_proof() {
        let f = enrollment_fixture();
        let now = now_unix();
        let fixture = deletion_fixture(&f, now.saturating_sub(5), now);
        let proof = chain_proof(
            &fixture.payload,
            PERSON_DELETION_RESULT_PROOF_DOMAIN,
            &fixture.deletion.body.nonce,
            now,
        );
        let server = MockServer::start().await;
        mount_post_without_query_nonce(
            &server,
            format!("/person-control-states/{PERSON_ID}/deletions"),
            serde_json::to_value(&proof).unwrap(),
        )
        .await;
        let client = client_for(&server);
        let verified = client
            .delete_person_envelope(&fixture.deletion)
            .await
            .unwrap();
        assert_verified_envelope(verified, &fixture.payload, &proof);
    }

    #[test]
    fn timeout_constructor_validates_bounds() {
        let root = d(CHAIN);
        let endpoint = "http://127.0.0.1:18090";
        assert!(matches!(
            ProfileHostClient::with_trust_roots_and_timeout(
                endpoint,
                [root.clone()],
                Duration::ZERO
            ),
            Err(ChainSdkError::ConfigError(_))
        ));
        assert!(
            ProfileHostClient::with_trust_roots_and_timeout(
                endpoint,
                [root.clone()],
                Duration::from_millis(1)
            )
            .is_ok()
        );
        assert!(
            ProfileHostClient::with_trust_roots_and_timeout(
                endpoint,
                [root.clone()],
                Duration::from_secs(300)
            )
            .is_ok()
        );
        assert!(matches!(
            ProfileHostClient::with_trust_roots_and_timeout(
                endpoint,
                [root.clone()],
                Duration::from_millis(300_001)
            ),
            Err(ChainSdkError::ConfigError(_))
        ));
        assert!(matches!(
            ProfileHostClient::with_trust_roots_and_timeout(
                endpoint,
                [root.clone()],
                Duration::from_secs(301)
            ),
            Err(ChainSdkError::ConfigError(_))
        ));
        assert!(
            ProfileHostClient::with_trust_roots_and_timeout(
                endpoint,
                ["did:web:not-a-key"],
                Duration::from_secs(1)
            )
            .is_err()
        );
        assert!(ProfileHostClient::new("https://example.invalid", root).is_ok());
    }

    #[tokio::test]
    async fn configured_timeout_is_enforced() {
        let f = enrollment_fixture();
        let lifecycle = active_lifecycle(&f, 7, 8);
        let nonce_value = nonce(0x81);
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/hosts/{}/lifecycle-status", d(HOST))))
            .and(query_param("nonce", nonce_value.clone()))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Cache-Control", "no-store")
                    .set_delay(Duration::from_secs(1))
                    .set_body_json(proof_json(
                        &lifecycle,
                        HOST_LIFECYCLE_STATUS_PROOF_DOMAIN,
                        &nonce_value,
                        now_unix(),
                    )),
            )
            .mount(&server)
            .await;
        let client = ProfileHostClient::with_trust_roots_and_timeout(
            server.uri(),
            [d(CHAIN)],
            Duration::from_millis(50),
        )
        .unwrap();
        assert!(matches!(
            client.host_lifecycle_status(&d(HOST), &nonce_value).await,
            Err(ChainSdkError::NetworkError(_))
        ));
    }

    #[tokio::test]
    async fn anchor_profile_host_backup_head_verifies_and_returns_attested_receipt() {
        let f = enrollment_fixture();
        let now = now_unix();
        let collection = backup_set_id('A');
        let digest_value = digest(0x91);
        let nonce_value = nonce(0x91);
        let anchor = backup_anchor(&f, &collection, 2, &digest_value, &nonce_value, now);
        anchor.validate().unwrap();
        let state = backup_pcs(&f, &collection, 2, &digest_value, now.saturating_sub(5));
        state.validate().unwrap();
        anchor.verify_for_state(&state).unwrap();
        let attested = attested_pcs(
            &state,
            &nonce_value,
            now,
            &s(CHAIN),
            PERSON_CONTROL_STATE_ATTESTATION_DOMAIN,
        );
        verify_attested_person_control_state(&attested, &d(CHAIN), PERSON_ID, &nonce_value, now)
            .unwrap();
        let server = MockServer::start().await;
        mount_put_attested_pcs(
            &server,
            format!("/backup-heads/{collection}"),
            serde_json::to_value(&attested).unwrap(),
            true,
        )
        .await;
        let client = client_for(&server);
        let fetched = client
            .anchor_profile_host_backup_head(&anchor)
            .await
            .unwrap();
        assert_eq!(fetched, attested);
        assert_eq!(fetched.proof.nonce, nonce_value);
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        assert_eq!(request.method.as_str(), "PUT");
        assert_eq!(request.url.path(), format!("/backup-heads/{collection}"));
        assert!(request.url.query().is_none());
        let sent: ProfileHostBackupHeadAnchor = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(sent, anchor);
    }

    #[tokio::test]
    async fn anchor_profile_host_backup_head_rejects_returned_head_and_collection_mismatch() {
        let f = enrollment_fixture();
        let now = now_unix();
        let collection = backup_set_id('A');
        let other_collection = backup_set_id('B');
        let nonce_value = nonce(0x92);
        let anchor = backup_anchor(&f, &collection, 2, &digest(0x91), &nonce_value, now);
        let cases = vec![
            (
                "returned collection mismatch",
                backup_pcs(
                    &f,
                    &other_collection,
                    2,
                    &digest(0x91),
                    now.saturating_sub(5),
                ),
            ),
            (
                "returned revision mismatch",
                backup_pcs(&f, &collection, 3, &digest(0x91), now.saturating_sub(5)),
            ),
            (
                "returned digest mismatch",
                backup_pcs(&f, &collection, 2, &digest(0x92), now.saturating_sub(5)),
            ),
        ];
        for (label, state) in cases {
            let attested = attested_pcs(
                &state,
                &nonce_value,
                now,
                &s(CHAIN),
                PERSON_CONTROL_STATE_ATTESTATION_DOMAIN,
            );
            let server = MockServer::start().await;
            mount_put_attested_pcs(
                &server,
                format!("/backup-heads/{collection}"),
                serde_json::to_value(&attested).unwrap(),
                true,
            )
            .await;
            let client = client_for(&server);
            let result = client.anchor_profile_host_backup_head(&anchor).await;
            assert!(
                matches!(result, Err(ChainSdkError::AttestationInvalid(_))),
                "{label}: {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn anchor_profile_host_backup_head_rejects_bad_attested_state_proofs() {
        let f = enrollment_fixture();
        let now = now_unix();
        let collection = backup_set_id('A');
        let nonce_value = nonce(0x93);
        let anchor = backup_anchor(&f, &collection, 2, &digest(0x91), &nonce_value, now);
        let state = backup_pcs(&f, &collection, 2, &digest(0x91), now.saturating_sub(5));
        let malformed_state_json = "not-json".to_string();
        let malformed_input = format!(
            "{PERSON_CONTROL_STATE_ATTESTATION_DOMAIN}\n{nonce_value}\n{now}\n{malformed_state_json}"
        );
        let malformed = AttestedPersonControlState {
            state_json: malformed_state_json,
            proof: AnchorProof {
                version: 1,
                nonce: nonce_value.clone(),
                attested_at: now,
                signer: d(CHAIN),
                signature: hex::encode(sign_with_seed(&s(CHAIN), malformed_input.as_bytes())),
            },
        };
        let cases = vec![
            (
                "wrong signer",
                attested_pcs(
                    &state,
                    &nonce_value,
                    now,
                    &s(OTHER),
                    PERSON_CONTROL_STATE_ATTESTATION_DOMAIN,
                ),
            ),
            (
                "wrong nonce",
                attested_pcs(
                    &state,
                    &nonce(0x94),
                    now,
                    &s(CHAIN),
                    PERSON_CONTROL_STATE_ATTESTATION_DOMAIN,
                ),
            ),
            (
                "stale proof",
                attested_pcs(
                    &state,
                    &nonce_value,
                    now.saturating_sub(1000),
                    &s(CHAIN),
                    PERSON_CONTROL_STATE_ATTESTATION_DOMAIN,
                ),
            ),
            (
                "future proof",
                attested_pcs(
                    &state,
                    &nonce_value,
                    now + 1000,
                    &s(CHAIN),
                    PERSON_CONTROL_STATE_ATTESTATION_DOMAIN,
                ),
            ),
            (
                "wrong proof domain",
                attested_pcs(
                    &state,
                    &nonce_value,
                    now,
                    &s(CHAIN),
                    "aimail.person-control.state.attestation.v2",
                ),
            ),
            ("malformed state", malformed),
        ];
        for (label, attested) in cases {
            let server = MockServer::start().await;
            mount_put_attested_pcs(
                &server,
                format!("/backup-heads/{collection}"),
                serde_json::to_value(&attested).unwrap(),
                true,
            )
            .await;
            let client = client_for(&server);
            let result = client.anchor_profile_host_backup_head(&anchor).await;
            assert!(
                matches!(result, Err(ChainSdkError::AttestationInvalid(_))),
                "{label}: {result:?}"
            );
        }

        let wrong_host_anchor =
            ProfileHostBackupHeadAnchor::sign(anchor.body.clone(), &s(OTHER)).unwrap();
        let attested = attested_pcs(
            &state,
            &nonce_value,
            now,
            &s(CHAIN),
            PERSON_CONTROL_STATE_ATTESTATION_DOMAIN,
        );
        let server = MockServer::start().await;
        mount_put_attested_pcs(
            &server,
            format!("/backup-heads/{collection}"),
            serde_json::to_value(&attested).unwrap(),
            true,
        )
        .await;
        let client = client_for(&server);
        assert!(matches!(
            client
                .anchor_profile_host_backup_head(&wrong_host_anchor)
                .await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));
    }

    #[tokio::test]
    async fn anchor_profile_host_backup_head_rejects_http_errors_redirects_and_missing_no_store() {
        let f = enrollment_fixture();
        let now = now_unix();
        let collection = backup_set_id('A');
        let nonce_value = nonce(0x95);
        let anchor = backup_anchor(&f, &collection, 2, &digest(0x91), &nonce_value, now);
        let state = backup_pcs(&f, &collection, 2, &digest(0x91), now.saturating_sub(5));
        let attested = attested_pcs(
            &state,
            &nonce_value,
            now,
            &s(CHAIN),
            PERSON_CONTROL_STATE_ATTESTATION_DOMAIN,
        );
        let path_value = format!("/backup-heads/{collection}");

        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path(path_value.clone()))
            .respond_with(ResponseTemplate::new(409).set_body_json(json!({
                "code": "BACKUP_HEAD_NONCE_REUSED",
                "message": "nonce was consumed by a different signed anchor"
            })))
            .mount(&server)
            .await;
        let client = client_for(&server);
        match client.anchor_profile_host_backup_head(&anchor).await {
            Err(ChainSdkError::ProfileHostRejected {
                status,
                code,
                message,
            }) => {
                assert_eq!(status, 409);
                assert_eq!(code, "BACKUP_HEAD_NONCE_REUSED");
                assert!(message.contains("nonce was consumed"));
            }
            other => panic!("unexpected result: {other:?}"),
        }

        let target = MockServer::start().await;
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path(path_value.clone()))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", format!("{}/redirected", target.uri())),
            )
            .mount(&server)
            .await;
        let client = client_for(&server);
        match client.anchor_profile_host_backup_head(&anchor).await {
            Err(ChainSdkError::ProfileHostRejected { status, code, .. }) => {
                assert_eq!(status, 302);
                assert_eq!(code, "UNEXPECTED_REDIRECT");
            }
            other => panic!("unexpected result: {other:?}"),
        }
        assert!(target.received_requests().await.unwrap().is_empty());

        let server = MockServer::start().await;
        mount_put_attested_pcs(
            &server,
            path_value.clone(),
            serde_json::to_value(&attested).unwrap(),
            false,
        )
        .await;
        let client = client_for(&server);
        assert!(matches!(
            client.anchor_profile_host_backup_head(&anchor).await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));

        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path(path_value))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Cache-Control", "no-store")
                    .set_body_string("not-json"),
            )
            .mount(&server)
            .await;
        let client = client_for(&server);
        assert!(matches!(
            client.anchor_profile_host_backup_head(&anchor).await,
            Err(ChainSdkError::AttestationInvalid(_))
        ));
    }

    #[tokio::test]
    async fn anchor_profile_host_backup_head_validates_body_before_transport() {
        let f = enrollment_fixture();
        let now = now_unix();
        let valid_body =
            backup_anchor(&f, &backup_set_id('A'), 1, &digest(0x91), &nonce(0x96), now).body;
        let mut invalid_nonce_body = valid_body.clone();
        invalid_nonce_body.nonce = "ab".repeat(16);
        let invalid_nonce = ProfileHostBackupHeadAnchor {
            body: invalid_nonce_body,
            host_signature: "00".repeat(64),
        };
        let mut zero_issued_body = valid_body;
        zero_issued_body.issued_at = 0;
        let zero_issued = ProfileHostBackupHeadAnchor {
            body: zero_issued_body,
            host_signature: "00".repeat(64),
        };
        let server = MockServer::start().await;
        let client = client_for(&server);
        assert!(matches!(
            client.anchor_profile_host_backup_head(&invalid_nonce).await,
            Err(ChainSdkError::InvalidArgument(_))
        ));
        assert!(matches!(
            client.anchor_profile_host_backup_head(&zero_issued).await,
            Err(ChainSdkError::InvalidArgument(_))
        ));
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn enrollment_activation_receipt_requires_positive_in_range_metadata() {
        let f = enrollment_fixture();
        let activation = activation_fixture(&f);
        let base = enrollment_receipt_payload(&f, &activation);
        let nonce_value = f.body.reservation_nonce.clone();
        let above_range = i64::MAX as u64 + 1;
        let invalid_cases = vec![
            ("zero state_version", {
                let mut payload = base.clone();
                payload.state_version = 0;
                payload
            }),
            ("zero audit_id", {
                let mut payload = base.clone();
                payload.audit_id = 0;
                payload
            }),
            ("state_version above signed range", {
                let mut payload = base.clone();
                payload.state_version = above_range;
                payload
            }),
            ("audit_id above signed range", {
                let mut payload = base.clone();
                payload.audit_id = above_range;
                payload
            }),
        ];
        for (label, payload) in invalid_cases {
            let server = MockServer::start().await;
            mount_post(
                &server,
                format!(
                    "/host-reservations/{}/enrollment-activation",
                    f.binding.reservation_id
                ),
                proof_json(
                    &payload,
                    HOST_ENROLLMENT_ACTIVATION_RECEIPT_PROOF_DOMAIN,
                    &nonce_value,
                    now_unix(),
                ),
            )
            .await;
            let client = client_for(&server);
            let result = client
                .activate_enrollment_envelope(&f.binding.reservation_id, &nonce_value, &activation)
                .await;
            assert!(
                matches!(result, Err(ChainSdkError::AttestationInvalid(_))),
                "{label}: {result:?}"
            );
        }

        let mut max_payload = base;
        max_payload.state_version = i64::MAX as u64;
        max_payload.audit_id = i64::MAX as u64;
        max_payload.validate().unwrap();
        let server = MockServer::start().await;
        mount_post(
            &server,
            format!(
                "/host-reservations/{}/enrollment-activation",
                f.binding.reservation_id
            ),
            proof_json(
                &max_payload,
                HOST_ENROLLMENT_ACTIVATION_RECEIPT_PROOF_DOMAIN,
                &nonce_value,
                now_unix(),
            ),
        )
        .await;
        let client = client_for(&server);
        let verified = client
            .activate_enrollment_envelope(&f.binding.reservation_id, &nonce_value, &activation)
            .await
            .unwrap();
        assert_eq!(verified.payload.state_version, i64::MAX as u64);
        assert_eq!(verified.payload.audit_id, i64::MAX as u64);
    }

    #[tokio::test]
    async fn enrollment_activation_replay_accepts_fresh_proof_and_preserves_metadata() {
        let f = enrollment_fixture();
        let activation = activation_fixture(&f);
        let mut payload = enrollment_receipt_payload(&f, &activation);
        payload.state_version = 777_777;
        payload.audit_id = 888_888;
        payload.validate().unwrap();
        let nonce_value = f.body.reservation_nonce.clone();
        let now = now_unix();
        let first_proof = chain_proof(
            &payload,
            HOST_ENROLLMENT_ACTIVATION_RECEIPT_PROOF_DOMAIN,
            &nonce_value,
            now,
        );
        let replay_proof = chain_proof(
            &payload,
            HOST_ENROLLMENT_ACTIVATION_RECEIPT_PROOF_DOMAIN,
            &nonce_value,
            now + 1,
        );
        assert_ne!(first_proof, replay_proof);
        let server = MockServer::start().await;
        mount_post(
            &server,
            format!(
                "/host-reservations/{}/enrollment-activation",
                f.binding.reservation_id
            ),
            serde_json::to_value(&replay_proof).unwrap(),
        )
        .await;
        let client = client_for(&server);
        let verified = client
            .activate_enrollment_envelope(&f.binding.reservation_id, &nonce_value, &activation)
            .await
            .unwrap();
        assert_eq!(verified.payload, payload);
        assert_eq!(verified.payload.state_version, 777_777);
        assert_eq!(verified.payload.audit_id, 888_888);
        assert_eq!(verified.host_proof, replay_proof);
        let fetched = client
            .activate_enrollment(&f.binding.reservation_id, &nonce_value, &activation)
            .await
            .unwrap();
        assert_eq!(fetched, payload);
    }

    #[test]
    fn strict_transport_configuration_requires_pinned_or_authenticated_loopback() {
        let roots = vec![d(CHAIN)];
        let timeout = Duration::from_secs(5);
        assert!(matches!(
            ProfileHostClient::with_pinned_transport(
                "https://chain-owner.example",
                roots.clone(),
                ProfileHostTransportConfig::new(timeout)
            ),
            Err(ChainSdkError::ConfigError(_))
        ));

        let tls_config = ProfileHostTransportConfig::new(timeout)
            .with_tls_root_pem(TEST_TLS_ROOT_PEM.as_bytes());
        let tls_info = tls_config
            .validate_for_endpoint("https://chain-owner.example")
            .unwrap();
        assert_eq!(tls_info.mode, ProfileHostTransportMode::HttpsPinnedRoots);
        assert_eq!(tls_info.timeout, timeout);
        assert_eq!(tls_info.pinned_tls_roots, 1);
        assert!(tls_info.loopback_auth_header.is_none());
        let pinned = ProfileHostClient::with_pinned_transport(
            "https://chain-owner.example",
            roots.clone(),
            tls_config,
        )
        .unwrap();
        let pinned_info = pinned.validate_pinned_transport().unwrap();
        assert_eq!(&pinned_info, &tls_info);
        assert_eq!(pinned.pinned_transport_info(), Some(&tls_info));

        assert!(matches!(
            ProfileHostClient::with_pinned_transport(
                "http://127.0.0.1:18090",
                roots.clone(),
                ProfileHostTransportConfig::new(timeout)
            ),
            Err(ChainSdkError::ConfigError(_))
        ));
        let bearer_config = ProfileHostTransportConfig::new(timeout)
            .with_loopback_auth(ProfileHostLoopbackAuth::bearer("loopback-secret"));
        let loopback = ProfileHostClient::with_pinned_transport(
            "http://127.0.0.1:18090",
            roots.clone(),
            bearer_config.clone(),
        )
        .unwrap();
        let loopback_info = loopback.validate_pinned_transport().unwrap();
        assert_eq!(
            loopback_info.mode,
            ProfileHostTransportMode::LoopbackAuthenticated
        );
        assert_eq!(loopback_info.timeout, timeout);
        assert_eq!(loopback_info.pinned_tls_roots, 0);
        assert_eq!(
            loopback_info.loopback_auth_header.as_deref(),
            Some("authorization")
        );

        let deployment_config = ProfileHostTransportConfig::new(timeout).with_loopback_auth(
            ProfileHostLoopbackAuth::deployment_header("x-chain-owner-auth", "deployment-secret"),
        );
        let deployment_info = deployment_config
            .validate_for_endpoint("http://[::1]:18090")
            .unwrap();
        assert_eq!(
            deployment_info.mode,
            ProfileHostTransportMode::LoopbackAuthenticated
        );
        assert_eq!(
            deployment_info.loopback_auth_header.as_deref(),
            Some("x-chain-owner-auth")
        );

        assert!(matches!(
            ProfileHostClient::with_pinned_transport(
                "http://192.0.2.10:18090",
                roots.clone(),
                bearer_config.clone()
            ),
            Err(ChainSdkError::ConfigError(_))
        ));
        assert!(matches!(
            ProfileHostClient::with_pinned_transport(
                "http://localhost:18090",
                roots.clone(),
                bearer_config
            ),
            Err(ChainSdkError::ConfigError(_))
        ));

        let development = ProfileHostClient::new("http://127.0.0.1:18090", d(CHAIN)).unwrap();
        assert!(development.pinned_transport_info().is_none());
        assert!(matches!(
            development.validate_pinned_transport(),
            Err(ChainSdkError::ConfigError(_))
        ));
        assert!(ProfileHostClient::new("https://example.invalid", d(CHAIN)).is_ok());
    }

    #[test]
    fn strict_transport_config_rejects_invalid_certificates_timeouts_and_auth() {
        let timeout = Duration::from_secs(5);
        let bad_pem = ProfileHostTransportConfig::new(timeout)
            .with_tls_root_pem(b"not a certificate".to_vec());
        assert!(matches!(
            bad_pem.validate_for_endpoint("https://chain-owner.example"),
            Err(ChainSdkError::ConfigError(_))
        ));
        let empty_pem =
            ProfileHostTransportConfig::new(timeout).with_tls_root_pem(Vec::<u8>::new());
        assert!(matches!(
            empty_pem.validate_for_endpoint("https://chain-owner.example"),
            Err(ChainSdkError::ConfigError(_))
        ));
        let bad_der = ProfileHostTransportConfig::new(timeout).with_tls_root_der(vec![0u8; 32]);
        assert!(
            bad_der
                .validate_for_endpoint("https://chain-owner.example")
                .is_err()
        );
        let good_der =
            ProfileHostTransportConfig::new(timeout).with_tls_root_der(test_tls_root_der());
        assert_eq!(
            good_der
                .validate_for_endpoint("https://chain-owner.example")
                .unwrap()
                .pinned_tls_roots,
            1
        );

        let zero_timeout = ProfileHostTransportConfig::new(Duration::ZERO)
            .with_tls_root_pem(TEST_TLS_ROOT_PEM.as_bytes());
        assert!(matches!(
            zero_timeout.validate_for_endpoint("https://chain-owner.example"),
            Err(ChainSdkError::ConfigError(_))
        ));
        let above_timeout = ProfileHostTransportConfig::new(Duration::from_secs(301))
            .with_tls_root_pem(TEST_TLS_ROOT_PEM.as_bytes());
        assert!(matches!(
            above_timeout.validate_for_endpoint("https://chain-owner.example"),
            Err(ChainSdkError::ConfigError(_))
        ));
        let max_timeout = ProfileHostTransportConfig::new(Duration::from_secs(300))
            .with_tls_root_pem(TEST_TLS_ROOT_PEM.as_bytes());
        assert!(
            max_timeout
                .validate_for_endpoint("https://chain-owner.example")
                .is_ok()
        );

        let empty_bearer = ProfileHostTransportConfig::new(timeout)
            .with_loopback_auth(ProfileHostLoopbackAuth::bearer(""));
        assert!(
            empty_bearer
                .validate_for_endpoint("http://127.0.0.1:18090")
                .is_err()
        );
        let bad_header_name = ProfileHostTransportConfig::new(timeout).with_loopback_auth(
            ProfileHostLoopbackAuth::deployment_header("bad header", "value"),
        );
        assert!(
            bad_header_name
                .validate_for_endpoint("http://127.0.0.1:18090")
                .is_err()
        );
        let empty_header_value = ProfileHostTransportConfig::new(timeout).with_loopback_auth(
            ProfileHostLoopbackAuth::deployment_header("x-chain-owner-auth", "   "),
        );
        assert!(
            empty_header_value
                .validate_for_endpoint("http://127.0.0.1:18090")
                .is_err()
        );
        let bad_header_value = ProfileHostTransportConfig::new(timeout).with_loopback_auth(
            ProfileHostLoopbackAuth::deployment_header("x-chain-owner-auth", "bad\nvalue"),
        );
        assert!(
            bad_header_value
                .validate_for_endpoint("http://127.0.0.1:18090")
                .is_err()
        );

        let loopback_config = ProfileHostTransportConfig::new(timeout)
            .with_loopback_auth(ProfileHostLoopbackAuth::bearer("loopback-secret"));
        for endpoint in [
            "http://user:pass@127.0.0.1:18090",
            "http://127.0.0.1:18090?x=1",
            "http://127.0.0.1:18090#fragment",
        ] {
            assert!(loopback_config.validate_for_endpoint(endpoint).is_err());
        }
    }

    #[tokio::test]
    async fn strict_loopback_transport_injects_bearer_and_deployment_headers() {
        let f = enrollment_fixture();
        let lifecycle = active_lifecycle(&f, 7, 8);
        let now = now_unix();
        let path_value = format!("/hosts/{}/lifecycle-status", d(HOST));

        let bearer_nonce = nonce(0xa1);
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(path_value.clone()))
            .and(query_param("nonce", bearer_nonce.clone()))
            .and(header("authorization", "Bearer loopback-secret"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Cache-Control", "no-store")
                    .set_body_json(proof_json(
                        &lifecycle,
                        HOST_LIFECYCLE_STATUS_PROOF_DOMAIN,
                        &bearer_nonce,
                        now,
                    )),
            )
            .mount(&server)
            .await;
        let client = ProfileHostClient::with_pinned_transport(
            server.uri(),
            [d(CHAIN)],
            ProfileHostTransportConfig::new(Duration::from_secs(5))
                .with_loopback_auth(ProfileHostLoopbackAuth::bearer("loopback-secret")),
        )
        .unwrap();
        let fetched = client
            .host_lifecycle_status(&d(HOST), &bearer_nonce)
            .await
            .unwrap();
        assert_eq!(fetched, lifecycle);

        let deployment_nonce = nonce(0xa2);
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(path_value))
            .and(query_param("nonce", deployment_nonce.clone()))
            .and(header("x-chain-owner-auth", "deployment-secret"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Cache-Control", "no-store")
                    .set_body_json(proof_json(
                        &lifecycle,
                        HOST_LIFECYCLE_STATUS_PROOF_DOMAIN,
                        &deployment_nonce,
                        now,
                    )),
            )
            .mount(&server)
            .await;
        let client = ProfileHostClient::with_pinned_transport(
            server.uri(),
            [d(CHAIN)],
            ProfileHostTransportConfig::new(Duration::from_secs(5)).with_loopback_auth(
                ProfileHostLoopbackAuth::deployment_header(
                    "x-chain-owner-auth",
                    "deployment-secret",
                ),
            ),
        )
        .unwrap();
        let fetched = client
            .host_lifecycle_status(&d(HOST), &deployment_nonce)
            .await
            .unwrap();
        assert_eq!(fetched, lifecycle);
    }

    #[test]
    fn loopback_auth_debug_output_is_redacted() {
        let token = "super-secret-loopback-token";
        let bearer_debug = format!("{:?}", ProfileHostLoopbackAuth::bearer(token));
        assert!(!bearer_debug.contains(token));
        assert!(bearer_debug.contains("[REDACTED]"));
        let deployment_debug = format!(
            "{:?}",
            ProfileHostLoopbackAuth::deployment_header("x-chain-owner-auth", token)
        );
        assert!(!deployment_debug.contains(token));
        assert!(deployment_debug.contains("x-chain-owner-auth"));
        assert!(deployment_debug.contains("[REDACTED]"));
        let config_debug = format!(
            "{:?}",
            ProfileHostTransportConfig::new(Duration::from_secs(5)).with_loopback_auth(
                ProfileHostLoopbackAuth::deployment_header("x-chain-owner-auth", token)
            )
        );
        assert!(!config_debug.contains(token));
        assert!(config_debug.contains("x-chain-owner-auth"));
        assert!(config_debug.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn strict_reqwest_client_builder_validates_and_injects_headers() {
        let timeout = Duration::from_secs(5);
        assert!(matches!(
            ProfileHostTransportConfig::new(timeout)
                .build_strict_reqwest_client("https://chain-owner.example"),
            Err(ChainSdkError::ConfigError(_))
        ));
        let tls_config = ProfileHostTransportConfig::new(timeout)
            .with_tls_root_pem(TEST_TLS_ROOT_PEM.as_bytes());
        assert!(
            tls_config
                .build_strict_reqwest_client("https://chain-owner.example")
                .is_ok()
        );
        assert!(matches!(
            ProfileHostTransportConfig::new(timeout)
                .with_tls_root_pem(b"invalid pem".to_vec())
                .build_strict_reqwest_client("https://chain-owner.example"),
            Err(ChainSdkError::ConfigError(_))
        ));
        assert!(matches!(
            ProfileHostTransportConfig::new(Duration::ZERO)
                .with_tls_root_pem(TEST_TLS_ROOT_PEM.as_bytes())
                .build_strict_reqwest_client("https://chain-owner.example"),
            Err(ChainSdkError::ConfigError(_))
        ));
        assert!(matches!(
            ProfileHostTransportConfig::new(timeout)
                .build_strict_reqwest_client("http://127.0.0.1:18090"),
            Err(ChainSdkError::ConfigError(_))
        ));

        let bearer_config = ProfileHostTransportConfig::new(timeout)
            .with_loopback_auth(ProfileHostLoopbackAuth::bearer("strict-client-token"));
        assert!(matches!(
            bearer_config.build_strict_reqwest_client("http://192.0.2.10:18090"),
            Err(ChainSdkError::ConfigError(_))
        ));
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/strict-client-probe"))
            .and(header("authorization", "Bearer strict-client-token"))
            .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
            .mount(&server)
            .await;
        let client = bearer_config
            .build_strict_reqwest_client(&server.uri())
            .unwrap();
        let response = client
            .get(format!("{}/strict-client-probe", server.uri()))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);

        let deployment_config = ProfileHostTransportConfig::new(timeout).with_loopback_auth(
            ProfileHostLoopbackAuth::deployment_header("x-chain-owner-auth", "deployment-secret"),
        );
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/strict-client-probe"))
            .and(header("x-chain-owner-auth", "deployment-secret"))
            .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
            .mount(&server)
            .await;
        let client = deployment_config
            .build_strict_reqwest_client(&server.uri())
            .unwrap();
        let response = client
            .get(format!("{}/strict-client-probe", server.uri()))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);

        let target = MockServer::start().await;
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/strict-client-redirect"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", format!("{}/redirected", target.uri())),
            )
            .mount(&server)
            .await;
        let client = bearer_config
            .build_strict_reqwest_client(&server.uri())
            .unwrap();
        let response = client
            .get(format!("{}/strict-client-redirect", server.uri()))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::FOUND);
        assert!(target.received_requests().await.unwrap().is_empty());
    }
}
