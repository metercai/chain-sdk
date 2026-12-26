//! Breaking HostLicense v2: the issuer is an Advanced ServiceID did:web verification method.
//!
//! `credential.host-license/v2` removes HostLicenseIssuerBinding / did:key issuer authority.
//! Callers verify the short-lived issuer signature with a chain-owner-attested ServiceIdentity,
//! the ServiceID's live did:web document and the existing role-binding rules, then verify the
//! licensed Host execution proof over the same claims input. Root and Host currentness remain
//! caller policy, as before.

use did_sdk::host::{HostContext, HostExecutionProof, HostRef};
use serde::{Deserialize, Serialize};

use crate::service_identity::{
    ServiceIdentity, ServiceRole, validate_service_id, validate_verification_method,
    verify_service_role_signature,
};
use crate::{ChainSdkError, DidDocument};

/// Exact Provider Credential profile for HostLicense v2.
pub const HOST_LICENSE_V2_PROFILE: &str = "credential.host-license/v2";
/// Platform-authored grant profile for HostLicense v2.
pub const HOST_LICENSE_V2_GRANT_PROFILE: &str = "credential.host-license-grant/v2";
/// Business scope bound to the ServiceSigner method that may issue HostLicense v2.
pub const HOST_LICENSE_V2_SCOPE: &str = "mail";
/// Host execution-proof purpose signed by the licensed Host.
pub const HOST_LICENSE_V2_ISSUE_PURPOSE: &str = "credential.host-license.issue";

/// HostLicense v2 claims. The quota/validity fields are the same licensed terms as v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostLicenseV2Claims {
    /// Advanced ServiceID did:web.
    pub issuer_service_id: String,
    /// ServiceID verification method that produced the issuer signature.
    pub issuer_verification_method: String,
    /// Licensed Host stable HostID.
    pub host_id: String,
    /// Same licensed HostID (Host subject rule).
    pub subject_host: String,
    /// Independent machine Ed25519 public key.
    pub machine_pubkey: String,
    /// Hostname covered by the license.
    pub hostname: String,
    /// Administrative contact email.
    pub admin_email: String,
    /// Product identifier.
    pub product_id: String,
    /// Maximum domains.
    pub max_domains: u64,
    /// Maximum addresses.
    pub max_addresses: u64,
    /// Maximum daily emails.
    pub max_daily_emails: u64,
    /// Maximum attachments.
    pub max_attachments: u64,
    /// Maximum attachment size.
    pub max_attachment_size: u64,
    /// Maximum whitelist entries.
    pub max_whitelist_entries: u64,
    /// Maximum active boards.
    pub max_active_boards: u64,
    /// Optional archive retention days.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_retention_days: Option<u64>,
    /// License expiry Unix seconds (inclusive).
    pub expires_at: u64,
    /// Optional legacy DB encryption context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hmac_db_context: Option<String>,
    /// Optional legacy code encryption context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hmac_code_context: Option<String>,
    /// Licensed Host that signs the subject Host proof.
    pub issuer_host: HostRef,
}

impl HostLicenseV2Claims {
    /// Validate shape and cross-field linkage without verifying signatures.
    pub fn validate(&self) -> Result<(), ChainSdkError> {
        validate_service_id(&self.issuer_service_id)?;
        validate_verification_method(&self.issuer_service_id, &self.issuer_verification_method)?;
        if self.host_id != self.subject_host {
            return Err(ChainSdkError::InvalidArgument(
                "HostLicense v2 subject_host must equal host_id".into(),
            ));
        }
        did_sdk::host::validate_host_id_shape(&self.host_id).map_err(|error| {
            ChainSdkError::InvalidArgument(format!("HostLicense v2 host_id: {error}"))
        })?;
        if self.issuer_host.host_id != self.host_id {
            return Err(ChainSdkError::InvalidArgument(
                "HostLicense v2 issuer_host must equal the licensed HostID".into(),
            ));
        }
        if self.issuer_host.host_key_binding_hash.trim().is_empty()
            || self.machine_pubkey.trim().is_empty()
            || self.hostname.trim().is_empty()
            || self.admin_email.trim().is_empty()
            || self.product_id.trim().is_empty()
            || self.expires_at == 0
        {
            return Err(ChainSdkError::InvalidArgument(
                "HostLicense v2 claims have an empty mandatory field".into(),
            ));
        }
        Ok(())
    }

    /// Canonical Provider claims signing input for HostLicense v2.
    pub fn signing_input(&self) -> Result<Vec<u8>, ChainSdkError> {
        self.validate()?;
        did_sdk::provider::claims_signing_input(HOST_LICENSE_V2_PROFILE, self).map_err(|error| {
            ChainSdkError::InvalidArgument(format!("HostLicense v2 signing input: {error}"))
        })
    }

    /// Whether this license is active at `now` (inclusive expiry).
    #[must_use]
    pub fn is_active_at(&self, now: u64) -> bool {
        now <= self.expires_at
    }
}

/// Platform-authored HostLicense v2 grant; the licensed Host adds its Host proof later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostLicenseV2Grant {
    /// Must equal [`HOST_LICENSE_V2_GRANT_PROFILE`].
    pub profile: String,
    /// Signed claims.
    pub claims: HostLicenseV2Claims,
    /// Hex-encoded Ed25519 signature by the ServiceID verification method over claims input.
    pub issuer_signature: String,
}

impl HostLicenseV2Grant {
    fn validate_envelope(&self) -> Result<(), ChainSdkError> {
        if self.profile != HOST_LICENSE_V2_GRANT_PROFILE {
            return Err(ChainSdkError::InvalidArgument(
                "unsupported HostLicense v2 grant profile".into(),
            ));
        }
        self.claims.validate()?;
        if self.issuer_signature.len() != 128
            || !self
                .issuer_signature
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(ChainSdkError::InvalidArgument(
                "HostLicense v2 issuer_signature must be 64 hex-encoded bytes".into(),
            ));
        }
        Ok(())
    }

    /// Validate shape and the issuer signature against a chain-owner-attested ServiceIdentity
    /// and its live did:web document.
    pub fn verify_issuer_signature(
        &self,
        identity: &ServiceIdentity,
        document: &DidDocument,
        now: u64,
    ) -> Result<(), ChainSdkError> {
        self.validate_envelope()?;
        if identity.service_id != self.claims.issuer_service_id {
            return Err(ChainSdkError::ServiceIdentityBindingInvalid(
                "HostLicense v2 issuer_service_id does not match the attested ServiceID".into(),
            ));
        }
        let signature = hex::decode(&self.issuer_signature).map_err(|error| {
            ChainSdkError::InvalidArgument(format!("HostLicense v2 issuer signature hex: {error}"))
        })?;
        let input = self.claims.signing_input()?;
        verify_service_role_signature(
            identity,
            document,
            &self.claims.issuer_verification_method,
            ServiceRole::Issuer,
            Some(HOST_LICENSE_V2_SCOPE),
            now,
            &input,
            &signature,
        )?;
        Ok(())
    }
}

/// Complete a HostLicense v2 grant with the licensed Host's execution proof.
///
/// The caller supplies the chain-owner-attested ServiceIdentity and live did:web document used
/// to verify the platform ServiceSigner signature. The licensed Host must be the grant's named
/// subject; it signs the same canonical claims input.
pub fn complete_host_license_v2_grant(
    licensed_host: &HostContext,
    grant: &HostLicenseV2Grant,
    identity: &ServiceIdentity,
    document: &DidDocument,
    now: u64,
) -> Result<HostLicenseV2, ChainSdkError> {
    grant.verify_issuer_signature(identity, document, now)?;
    if grant.claims.issuer_host != licensed_host.host_ref()
        || grant.claims.host_id != licensed_host.host_id()
    {
        return Err(ChainSdkError::InvalidArgument(
            "HostLicense v2 grant is not bound to this licensed HostRef".into(),
        ));
    }
    let input = grant.claims.signing_input()?;
    let subject_host_proof = licensed_host
        .sign_execution(HOST_LICENSE_V2_ISSUE_PURPOSE, &input)
        .map_err(|error| {
            ChainSdkError::InvalidArgument(format!("HostLicense v2 Host proof: {error}"))
        })?;
    Ok(HostLicenseV2 {
        profile: HOST_LICENSE_V2_PROFILE.into(),
        claims: grant.claims.clone(),
        issuer_signature: grant.issuer_signature.clone(),
        subject_host_proof,
    })
}

/// Complete HostLicense v2 Provider credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostLicenseV2 {
    /// Must equal [`HOST_LICENSE_V2_PROFILE`].
    pub profile: String,
    /// Signed claims.
    pub claims: HostLicenseV2Claims,
    /// Hex-encoded Ed25519 signature by the ServiceID verification method over claims input.
    pub issuer_signature: String,
    /// Licensed Host execution proof over the same claims input.
    pub subject_host_proof: HostExecutionProof,
}

impl HostLicenseV2 {
    /// Verify the ServiceID issuer signature and licensed Host execution proof.
    ///
    /// The caller must provide a chain-owner-attested ServiceIdentity and the live did:web
    /// document; this check then validates method role/scope/state/validity/authority and the
    /// signature. Host-key and chain-owner currentness remain caller policy.
    pub fn verify_with_context(
        &self,
        identity: &ServiceIdentity,
        document: &DidDocument,
        expected_host: Option<&HostRef>,
        now: u64,
    ) -> Result<(), ChainSdkError> {
        if self.profile != HOST_LICENSE_V2_PROFILE {
            return Err(ChainSdkError::InvalidArgument(
                "unsupported HostLicense v2 profile".into(),
            ));
        }
        self.claims.validate()?;
        let grant = HostLicenseV2Grant {
            profile: HOST_LICENSE_V2_GRANT_PROFILE.into(),
            claims: self.claims.clone(),
            issuer_signature: self.issuer_signature.clone(),
        };
        grant.verify_issuer_signature(identity, document, now)?;
        if !self.claims.is_active_at(now) {
            return Err(ChainSdkError::InvalidArgument(
                "HostLicense v2 is expired".into(),
            ));
        }
        if let Some(expected) = expected_host {
            if *expected != self.claims.issuer_host {
                return Err(ChainSdkError::InvalidArgument(
                    "HostLicense v2 is not bound to this HostRef".into(),
                ));
            }
        }
        let input = self.claims.signing_input()?;
        did_sdk::provider::verify_issuer_host_proof(
            &self.subject_host_proof,
            &self.claims.issuer_host,
            HOST_LICENSE_V2_ISSUE_PURPOSE,
            &input,
        )
        .map_err(|error| {
            ChainSdkError::InvalidArgument(format!("HostLicense v2 Host proof: {error}"))
        })?;
        Ok(())
    }
}
