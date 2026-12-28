//! Person Provider Registry types and input validation.
//!
//! chain-owner's Person Provider Registry lists available identity Providers. It
//! is not a Person ledger: records carry Provider discovery/verification metadata
//! only. Registry availability and the default flag never encode a Service trust
//! policy; callers choose `accepted_provider_ids` and `minimum_assurance`
//! themselves (for example with did-sdk's `PersonProviderPolicy`).

use serde::{Deserialize, Serialize};

use crate::error::ChainSdkError;
use crate::service_identity::validate_service_id;

/// Maximum length in bytes of an opaque (non-`did:`) `provider_id`.
pub const MAX_OPAQUE_PERSON_PROVIDER_ID_BYTES: usize = 128;

/// Person Provider Registry lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersonProviderState {
    /// Available when the validity window also contains the current time.
    Active,
    /// Temporarily unavailable; may be activated again.
    Suspended,
    /// Permanently revoked.
    Revoked,
}

/// chain-owner Person Provider Registry record.
///
/// This is Provider discovery metadata, never Person data: it contains no
/// PersonID, address, PersonIdentityCredential or Person profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonProviderRecord {
    /// Stable Provider identifier (a canonical bare did:web ServiceID is recommended).
    pub provider_id: String,
    /// Human-readable Provider display name.
    pub display_name: String,
    /// ServiceID of the Provider service identity.
    pub service_id: String,
    /// Full DID URL verification method that identifies the Provider signing key.
    pub verification_method: String,
    /// Assurance values this Provider supports (for example `phase1-simple`).
    pub assurance: Vec<String>,
    /// Provider authentication/enrollment endpoint.
    pub auth_endpoint: String,
    /// Optional Provider-level authentication discovery metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_metadata: Option<serde_json::Value>,
    /// Current lifecycle state.
    pub state: PersonProviderState,
    /// Whether this Provider is the registry default (at most one record).
    #[serde(rename = "default")]
    pub is_default: bool,
    /// Monotonic record revision, starting at 1.
    pub revision: u64,
    /// Unix seconds from which the record metadata is valid.
    pub valid_from: u64,
    /// Unix seconds after which the record metadata is no longer valid
    /// (`None` means no expiry).
    pub valid_until: Option<u64>,
    /// Creation time (Unix seconds).
    pub created_at: u64,
    /// Last state-changing update time (Unix seconds).
    pub updated_at: u64,
}

impl PersonProviderRecord {
    /// Whether this Provider is available at `now` (Unix seconds).
    ///
    /// Availability requires `state == Active`, `valid_from <= now`, and
    /// `now <= valid_until` when a validity end exists. Availability is registry
    /// discovery information only; it is never a Service trust decision.
    #[must_use]
    pub fn is_active_at(&self, now: u64) -> bool {
        self.state == PersonProviderState::Active
            && now >= self.valid_from
            && self.valid_until.is_none_or(|until| now <= until)
    }
}

/// Validate a `provider_id` shape accepted by chain-owner.
///
/// A canonical bare did:web ServiceID is recommended. Other identifiers are
/// 1..=128 ASCII letters/digits with internal `.`, `_` or `-`. The static API
/// segments `default` and `attested` are reserved.
pub fn validate_person_provider_id(provider_id: &str) -> Result<(), ChainSdkError> {
    if provider_id == "default" || provider_id == "attested" {
        return Err(ChainSdkError::InvalidArgument(
            "provider_id is reserved".into(),
        ));
    }
    if provider_id.starts_with("did:") {
        return validate_service_id(provider_id).map_err(|error| {
            ChainSdkError::InvalidArgument(format!("invalid provider_id: {error}"))
        });
    }
    let bytes = provider_id.as_bytes();
    let valid_edges = bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric);
    let valid_chars = bytes
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if bytes.is_empty()
        || bytes.len() > MAX_OPAQUE_PERSON_PROVIDER_ID_BYTES
        || !valid_edges
        || !valid_chars
    {
        return Err(ChainSdkError::InvalidArgument(format!(
            "provider_id must be a canonical did:web ServiceID or 1..={MAX_OPAQUE_PERSON_PROVIDER_ID_BYTES} ASCII letters, digits, '.', '_' and '-' (not starting or ending with a separator)"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn provider_id_validation_matches_chain_owner_rules() {
        assert!(validate_person_provider_id("phase1-simple").is_ok());
        assert!(validate_person_provider_id("did:web:provider.example.com").is_ok());
        assert!(validate_person_provider_id("default").is_err());
        assert!(validate_person_provider_id("attested").is_err());
        assert!(validate_person_provider_id("").is_err());
        assert!(validate_person_provider_id("-leading").is_err());
        assert!(validate_person_provider_id("trailing-").is_err());
        assert!(validate_person_provider_id("has/slash").is_err());
        assert!(validate_person_provider_id(&"a".repeat(129)).is_err());
        assert!(validate_person_provider_id("did:web:localhost").is_err());
    }

    #[test]
    fn record_uses_chain_owner_wire_field_names() {
        let value = serde_json::json!({
            "provider_id": "phase1-simple",
            "display_name": "Phase 1 Simple Provider",
            "service_id": "did:web:provider.example.com",
            "verification_method": "did:web:provider.example.com#person-identity",
            "assurance": ["phase1-simple"],
            "auth_endpoint": "https://provider.example.com/enroll",
            "state": "active",
            "default": true,
            "revision": 2,
            "valid_from": 10,
            "valid_until": null,
            "created_at": 1,
            "updated_at": 2
        });
        let record: PersonProviderRecord = serde_json::from_value(value).unwrap();
        assert!(record.is_default);
        assert_eq!(record.state, PersonProviderState::Active);
        assert_eq!(record.auth_metadata, None);
        let serialized = serde_json::to_value(&record).unwrap();
        assert_eq!(serialized["default"], true);
        assert!(serialized.get("is_default").is_none());
        assert!(serialized.get("auth_metadata").is_none());
        assert_eq!(serialized["state"], "active");
    }
}
