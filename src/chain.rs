//! `Chain` backend: role gates and the `ChainSdk` contract over a pluggable [`ChainProvider`].
//!
//! # POC scope (D-06)
//!
//! - implemented: health, finalized-block events, role gates, `did:key`/`did:web` resolution,
//!   participant assertions;
//! - not implemented: storage/extrinsics return [`ChainSdkError::Unsupported`] because the
//!   repository has no identity-chain metadata.
//!
//! The default provider uses subxt; another chain SDK can be injected with
//! [`ChainModeSdk::with_provider`] / the `build_chain_mode_sdk_with_provider` builder.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;

use crate::events::SubscriptionTable;
use crate::providers::{ChainProvider, EventSink, default_provider, spawn_event_stream};
use crate::role_gate::RoleGate;
use crate::{
    AnchorRecord, AnchorType, AssertionPurpose, ChainSdk, ChainSdkError, DidDocument, DidRecord,
    Ed25519PublicKey, Ed25519Signature, EventData, HealthStatus, ParticipantRecord, SdkCore,
    SdkRole, Unsubscribe,
};

/// The `chain` mode backend: contract + role gates, transport delegated to a provider.
pub struct ChainModeSdk {
    core: SdkCore,
    provider: Arc<dyn ChainProvider>,
    subscribers: Arc<SubscriptionTable>,
    events_started: AtomicBool,
}

impl ChainModeSdk {
    pub(crate) fn new(core: SdkCore) -> Self {
        let provider = default_provider(&core.config.chain_endpoint);
        Self::with_provider(core, provider)
    }

    /// Construct with a caller-supplied chain provider (another chain SDK).
    pub(crate) fn with_provider(core: SdkCore, provider: Arc<dyn ChainProvider>) -> Self {
        Self {
            core,
            provider,
            subscribers: Arc::new(SubscriptionTable::new()),
            events_started: AtomicBool::new(false),
        }
    }

    fn storage_pending(what: &str) -> ChainSdkError {
        ChainSdkError::Unsupported(format!(
            "chain {what} 尚未实现：缺少 identity-chain 元数据（D-06）"
        ))
    }
}

impl ChainModeSdk {
    pub(crate) fn core(&self) -> &SdkCore {
        &self.core
    }
}

impl RoleGate for ChainModeSdk {
    fn role(&self) -> SdkRole {
        self.core.role
    }

    fn self_participant_id(&self) -> u32 {
        self.core.config.participant_id
    }
}

#[async_trait]
impl ChainSdk for ChainModeSdk {
    fn participant_did(&self) -> &str {
        &self.core.config.participant.controller_did
    }

    async fn health_check(&self) -> Result<HealthStatus, ChainSdkError> {
        let mut health = self.provider.health().await;
        if health.healthy && self.core.config.require_finalized_node {
            health.detail = Some("using finalized node".to_string());
        }
        Ok(health)
    }

    async fn get_anchor(&self, _anchor_id: &str) -> Result<AnchorRecord, ChainSdkError> {
        Err(Self::storage_pending("get_anchor"))
    }

    async fn list_anchors(
        &self,
        _anchor_type: Option<AnchorType>,
        _submitter_id: Option<u32>,
    ) -> Result<Vec<AnchorRecord>, ChainSdkError> {
        Err(Self::storage_pending("list_anchors"))
    }

    async fn get_participant(
        &self,
        _participant_id: u32,
    ) -> Result<ParticipantRecord, ChainSdkError> {
        Err(Self::storage_pending("get_participant"))
    }

    async fn get_participant_by_did(
        &self,
        _did: &str,
    ) -> Result<Option<ParticipantRecord>, ChainSdkError> {
        Err(Self::storage_pending("get_participant_by_did"))
    }

    async fn list_participants(&self) -> Result<Vec<ParticipantRecord>, ChainSdkError> {
        Err(Self::storage_pending("list_participants"))
    }

    async fn resolve_did(&self, _did: &str) -> Result<Option<DidRecord>, ChainSdkError> {
        Err(Self::storage_pending("resolve_did"))
    }

    fn resolve_did_key(&self, did: &str) -> Result<Ed25519PublicKey, ChainSdkError> {
        let port = self
            .core
            .did
            .as_ref()
            .ok_or_else(|| ChainSdkError::SignerUnavailable("did-sdk not assembled".into()))?;
        port.resolve_did_key(did)
    }

    async fn resolve_did_web(&self, did: &str) -> Result<DidDocument, ChainSdkError> {
        let port = self
            .core
            .did
            .as_ref()
            .ok_or_else(|| ChainSdkError::SignerUnavailable("did-sdk not assembled".into()))?;
        port.resolve_did_web(did).await
    }

    async fn create_anchor(
        &self,
        _anchor_type: AnchorType,
        _payload_hash: &str,
        _valid_until: u64,
    ) -> Result<String, ChainSdkError> {
        self.ensure_issuer()?;
        Err(Self::storage_pending("create_anchor"))
    }

    async fn revoke_anchor(&self, _anchor_id: &str) -> Result<(), ChainSdkError> {
        self.ensure_issuer()?;
        Err(Self::storage_pending("revoke_anchor"))
    }

    async fn renew_anchor(
        &self,
        _anchor_id: &str,
        _new_valid_until: u64,
    ) -> Result<(), ChainSdkError> {
        self.ensure_issuer()?;
        Err(Self::storage_pending("renew_anchor"))
    }

    async fn update_authorized_domains(
        &self,
        participant_id: u32,
        _domains: Vec<String>,
    ) -> Result<(), ChainSdkError> {
        self.ensure_self(participant_id)?;
        Err(Self::storage_pending("update_authorized_domains"))
    }

    async fn update_controller_did(
        &self,
        participant_id: u32,
        _new_controller_did: &str,
    ) -> Result<(), ChainSdkError> {
        self.ensure_self(participant_id)?;
        Err(Self::storage_pending("update_controller_did"))
    }

    async fn sign_participant_assertion(
        &self,
        payload: &[u8],
        purpose: AssertionPurpose,
    ) -> Result<Ed25519Signature, ChainSdkError> {
        self.ensure_signer()?;
        self.core.sign_participant_assertion(payload, purpose).await
    }

    fn subscribe_event(
        &self,
        event_name: &str,
        callback: Box<dyn Fn(EventData) + Send + Sync>,
    ) -> Result<Unsubscribe, ChainSdkError> {
        let handle = self.subscribers.register(event_name, callback);
        if !self.events_started.swap(true, Ordering::SeqCst) {
            spawn_event_stream(
                Arc::clone(&self.provider),
                EventSink {
                    table: Arc::clone(&self.subscribers),
                },
            );
        }
        Ok(handle)
    }
}
