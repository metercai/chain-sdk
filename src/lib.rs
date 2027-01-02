//! 链能力统一契约（`ChainSdk`）与公开数据模型。
//!
//! # 角色模型
//!
//! `chain-sdk` 只暴露两种**配置角色**（[`SdkRole`]）：
//!
//! - [`SdkRole::Verifier`]：只读（锚定、参与方、DID 查询）；
//! - [`SdkRole::Issuer`]：**线性包含** Verifier 的全部读能力，额外加载两类
//!   服务端密钥并允许写操作与断言签名（`Verifier ⊂ Issuer`）。
//!
//! # 两类服务端密钥与两个 namespace（S14）
//!
//! - `chain-account/`：sr25519，用于 extrinsic / HTTP 写请求体签名（内部
//!   `keys::sign_extrinsic`）；
//! - `participant-did/`：ed25519，用于参与方 `did:web` 断言签名
//!   （[`ChainSdk::sign_participant_assertion`]）。
//!
//! 两个签名入口在类型上不可互换，且入口处强制 namespace 前缀校验；
//! 前缀不匹配返回 [`ChainSdkError::KeyNamespaceViolation`]。
//!
//! # 职责边界
//!
//! - **VC 存储不在本 crate**：由单一 did-sdk base 持有侧管理（S17）；
//! - **治理接口不在本 crate**：`register_participant` / `deactivate_participant` /
//!   `update_operator` / `register_anchor_type` / `submit_delegated_anchor`
//!   属于 `chain-owner-sdk`（S18）；
//! - **锚定查询在本 crate，验证在 did-sdk**：`did-sdk` 不提供 `get_anchor`，但提供
//!   宿主传入 anchor 证据的验证与 trust store；chain-sdk 只适配错误并做服务侧策略。
//!
//! # 实现状态
//!
//! R1 pre-release：Mock/Centralized 后端与 did-sdk 0.5.0-rc.1 服务签发/验证集成已实现；
//! Substrate Chain 后端不在本预发布中。规范见 `docs/ChainSdk-Interface-Contract.md`。

pub mod attestation;
mod canonical;
pub mod centralized;
pub mod chain_owner_reads;
pub mod config;
pub mod did;
mod did_adapter;
pub mod error;
pub mod events;
pub mod host_license;
pub mod keys;
pub mod mock;
pub mod person_control;
pub mod person_provider;
pub mod profile_host;
pub mod request_auth;
mod request_policy;
pub mod sd;
pub mod service_identity;
pub mod types;

mod role_gate;

use std::sync::Arc;

use async_trait::async_trait;

pub use attestation::{
    ATTESTATION_MAX_CLOCK_SKEW_SECS, verify_attested_participant, verify_attested_person_provider,
    verify_attested_person_provider_at, verify_attested_person_provider_list,
    verify_attested_service, verify_attested_service_at, verify_attested_service_host_binding,
    verify_attested_service_host_binding_at, verify_attested_service_host_binding_ids_at,
};
pub use canonical::canonical_json;
pub use centralized::CentralizedChainSdk;
pub use chain_owner_reads::{
    ChainOwnerSignedReadClient, VerifiedAnchorAttestation, VerifiedPersonProviderAttestation,
    VerifiedServiceHostBindingAttestation, VerifiedServiceIdentityAttestation,
};
pub use config::{
    Capabilities, ChainSdkConfig, ChainSdkMode, ConfigOverrides, DidConfig, KeyVaultConfig,
    KeyVaultKeys, MockConfig, ParticipantConfig, SdkRole, build_centralized_chain_sdk,
    build_centralized_chain_sdk_with_vault, build_chain_sdk, build_chain_sdk_with_vault,
    build_key_vault, build_mock_chain_sdk, build_mock_chain_sdk_with_state,
    build_mock_chain_sdk_with_state_handle, build_mock_chain_sdk_with_state_handle_and_vault,
    build_mock_chain_sdk_with_vault, resolve_config,
};
pub use did::{resolve_did_key, verify_did_key_signature, verify_ed25519};
pub use did_adapter::ChainDidWebResolver;
pub use did_sdk;
pub use did_sdk::host::{
    AttestedHostIdentityStatus, HostBindingClaims, HostContext, HostExecutionProof,
    HostIdentityAnchor, HostRef, HostRuntime, PrincipalHostBinding,
};
pub use did_sdk::keyvault_core;
pub use did_sdk::{
    AnchorIntent, CredentialStatus, RequestHandler, VerifiableCredential, VerifiablePresentation,
    VerificationReason,
};
pub use error::ChainSdkError;
pub use events::{EventData, Unsubscribe};
pub use host_license::{
    HOST_LICENSE_V2_GRANT_PROFILE, HOST_LICENSE_V2_ISSUE_PURPOSE, HOST_LICENSE_V2_PROFILE,
    HOST_LICENSE_V2_SCOPE, HostLicenseV2, HostLicenseV2Claims, HostLicenseV2Grant,
    complete_host_license_v2_grant,
};
pub use mock::{FailureRule, MockChainSdk, MockState, MockStateHandle};
pub use person_provider::{
    MAX_OPAQUE_PERSON_PROVIDER_ID_BYTES, PersonProviderRecord, PersonProviderState,
    validate_person_provider_id,
};
pub use sd::{
    SdDisclosure, SdExpected, SdIssueRequest, SdIssuedCredential, SdPresentation,
    SdVerificationReport, SelectiveDisclosure,
};
pub use service_identity::{
    ClientServiceBinding, ServiceBindingState, ServiceBindingVerification, ServiceDidWebResolver,
    ServiceIdentity, ServiceIdentityRegistry, ServiceIdentityState, ServiceInstanceBinding,
    ServiceKind, ServiceRole, ServiceRoleBinding, ServiceRoleBindingState, ServiceSigner,
    validate_service_id, validate_service_name, validate_service_role_scope,
    validate_verification_method, verify_service_did_web_method, verify_service_role_binding,
    verify_service_role_signature,
};
pub use types::{
    AnchorCreateOptions, AnchorProfileClass, AnchorProof, AnchorRecord, AnchorSubject,
    AnchorSummary, AnchorType, AssertionPurpose, AttestedAnchor, AttestedParticipant,
    AttestedPersonProvider, AttestedPersonProviderList, AttestedService,
    AttestedServiceHostBinding, BusinessType, ChainRole, DidDocument, DidRecord, Ed25519PublicKey,
    Ed25519Signature, HealthStatus, HostIdentityAnchorRegistration, ParticipantRecord,
    ServiceHostBindingEvidence, Sr25519Signature, VerificationMethod,
};

/// 三个后端共享的构造状态。
///
/// - `vault`：Verifier 为 `None`；Issuer 加载 `file-keystore` / `memory-keystore`；
/// - `keys`：Issuer 才持有（已校验前缀）；
/// - `config` / `role`：构造时快照，运行期不变。
pub(crate) struct SdkCore {
    /// 密钥库（仅 Issuer）。
    pub(crate) vault: Option<Arc<dyn did_sdk::keyvault_core::KeyVault>>,
    /// DID 解析适配器（两角色都装配，S17）。
    pub(crate) did: Option<Arc<dyn crate::did_adapter::DidPort>>,
    /// 构造配置。
    pub(crate) config: ChainSdkConfig,
    /// 配置角色。
    pub(crate) role: SdkRole,
    /// 两类密钥（仅 Issuer）。
    pub(crate) keys: Option<crate::keys::LoadedKeys>,
    /// Self controller DID after a local rotation; the config snapshot is immutable.
    participant_did_override: std::sync::RwLock<Option<&'static str>>,
}

impl SdkCore {
    pub(crate) fn participant_did(&self) -> &str {
        let guard = self
            .participant_did_override
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(did) = *guard {
            did
        } else {
            &self.config.participant.controller_did
        }
    }

    pub(crate) fn set_self_controller_did(&self, did: &str) {
        // Self-rotation is rare and the public `&str` accessor requires a
        // stable address; leaking the new DID keeps the existing trait shape.
        let leaked: &'static str = Box::leak(did.to_owned().into_boxed_str());
        *self
            .participant_did_override
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(leaked);
    }

    pub(crate) fn require_did_resolution(&self) -> Result<(), ChainSdkError> {
        if self.config.capabilities.did_resolution {
            Ok(())
        } else {
            Err(ChainSdkError::Unsupported(
                "did_resolution capability is disabled".into(),
            ))
        }
    }

    /// Forward the host confirmation policy to the assembled did-sdk.
    pub(crate) fn set_request_handler(&self, handler: Arc<dyn did_sdk::RequestHandler>) {
        if let Some(did) = &self.did {
            did.set_request_handler(crate::request_policy::wrap_request_handler(handler));
        }
    }

    /// Load both configured issuer keys without signing anything.
    pub(crate) async fn preflight_keys(&self) -> Result<(), ChainSdkError> {
        if self.role != SdkRole::Issuer {
            return Ok(());
        }
        let vault = self
            .vault
            .as_ref()
            .ok_or_else(|| ChainSdkError::SignerUnavailable("issuer requires KeyVault".into()))?;
        let keys = self
            .keys
            .as_ref()
            .ok_or_else(|| ChainSdkError::SignerUnavailable("keys not loaded".into()))?;
        vault
            .load(&keys.chain_account)
            .await
            .map_err(crate::error::map_vault_err)?;
        vault
            .load(&keys.participant_did)
            .await
            .map_err(crate::error::map_vault_err)?;
        Ok(())
    }

    /// 统一断言签名入口：三个后端共用。
    pub(crate) async fn sign_participant_assertion(
        &self,
        payload: &[u8],
        purpose: AssertionPurpose,
    ) -> Result<Ed25519Signature, ChainSdkError> {
        let vault = self
            .vault
            .as_ref()
            .ok_or_else(|| ChainSdkError::SignerUnavailable("issuer requires KeyVault".into()))?;
        let keys = self
            .keys
            .as_ref()
            .ok_or_else(|| ChainSdkError::SignerUnavailable("keys not loaded".into()))?;
        crate::keys::sign_participant_assertion_inner(
            vault.as_ref(),
            &keys.participant_did,
            payload,
            purpose,
        )
        .await
    }
}

/// 链能力的统一契约：三种后端（Mock / Centralized / Chain）× 两种角色
/// （Verifier / Issuer）。
///
/// # 越权行为（三后端一致）
///
/// | 调用 | Verifier | Issuer |
/// |---|---|---|
/// | 写方法（`create_anchor` 等） | `Unauthorized` | 允许（Chain 未实现时 `Unsupported`） |
/// | `update_*` 修改他人 | `Unauthorized` | `Unauthorized`（S19） |
/// | `sign_participant_assertion` | `SignerUnavailable` | 允许 |
///
/// # 对象安全
///
/// 本 trait 通过 `Arc<dyn ChainSdk>` 使用；`subscribe_event` 是同步方法，
/// 回调表由实现内部以 `std::sync::RwLock` 维护。
#[async_trait]
pub trait ChainSdk: SelectiveDisclosure + Send + Sync {
    // ===== 身份 =====

    /// 本参与方的 `did:web`（selective disclosure 签发时的 `issuer` 字段）。
    fn participant_did(&self) -> &str;

    /// 安装 did-sdk 服务签发使用的 host 确认策略。
    ///
    /// chain-sdk 不提供 AutoConfirm 默认值；未安装时 `issue_sd_credential`
    /// 会 fail closed 为 `ConfirmationUnavailable`。
    fn set_request_handler(&self, handler: Arc<dyn did_sdk::RequestHandler>);

    /// Effective runtime capabilities after role convergence.
    fn capabilities(&self) -> crate::config::Capabilities;

    // ===== 连接管理 =====

    /// 启动前预检：Issuer 验证两类配置密钥可加载；Verifier 为 no-op。
    ///
    /// 构造工厂是同步的，无法 await KeyVault；宿主应在开始服务前调用本方法。
    async fn preflight(&self) -> Result<(), ChainSdkError>;

    /// 健康检查。返回当前后端模式、是否可用以及（可选）区块高度。
    async fn health_check(&self) -> Result<HealthStatus, ChainSdkError>;

    // ===== 锚定读（两角色均可） =====

    /// 按 `anchor_id` 查询锚定记录。
    async fn get_anchor(&self, anchor_id: &str) -> Result<AnchorRecord, ChainSdkError>;

    /// 绕过缓存读取当前锚定记录。
    ///
    /// 每个后端必须显式实现，避免缓存实现在验证路径上意外复用 TTL 数据。
    async fn get_anchor_fresh(&self, anchor_id: &str) -> Result<AnchorRecord, ChainSdkError>;

    /// Raw legacy anchor read for trusted in-process backends only.
    ///
    /// Centralized parses the chain-owner response WITHOUT AnchorProof or claim verification.
    /// Authorization callers must use `get_anchor_attested_evidence` + did-ddk `AnchorVerifier`
    /// against AnchorProofRoots (or `verify_sd_presentation_with_roots`).
    async fn get_anchor_for_verification(
        &self,
        anchor_id: &str,
    ) -> Result<AnchorRecord, ChainSdkError>;

    /// chain-owner：按 `anchor_id` 获取带 nonce 的 chain-owner attestation。
    async fn get_anchor_attested(
        &self,
        anchor_id: &str,
        nonce: &str,
    ) -> Result<AttestedAnchor, ChainSdkError>;

    /// Fetch the chain-owner anchor evidence without validating its AnchorProof.
    ///
    /// Low-level read for callers that verify AnchorProofs themselves with did-ddk's
    /// `AnchorVerifier` against Host trust roots. The returned evidence is untrusted until
    /// verified. The default fails closed so existing backends remain compatible.
    async fn get_anchor_attested_evidence(
        &self,
        _anchor_id: &str,
        _nonce: &str,
    ) -> Result<AttestedAnchor, ChainSdkError> {
        Err(ChainSdkError::Unsupported(
            "get_anchor_attested_evidence".into(),
        ))
    }

    /// Request a fresh chain-owner-signed Host currentness status for `host_id`.
    ///
    /// The returned wrapper is unverified chain-owner evidence. Client-side verification
    /// must happen locally against the Host's trusted AnchorProofRoots and the current
    /// HostKeyBinding/HostRef; a chain-sdk proxy must not decide trust.
    async fn get_host_identity_status(
        &self,
        _host_id: &str,
        _nonce: &str,
    ) -> Result<AttestedHostIdentityStatus, ChainSdkError> {
        Err(ChainSdkError::Unsupported(
            "get_host_identity_status".into(),
        ))
    }

    /// 列出锚定记录，可按锚定类型与提交者过滤。
    ///
    /// Deprecated: the chain-owner service exposes only subject-scoped listing
    /// and rejects this unscoped request. Use
    /// [`ChainSdk::list_anchors_by_subject`] with chain-owner.
    #[deprecated(
        note = "unscoped listing is not exposed by the chain-owner service; use list_anchors_by_subject"
    )]
    async fn list_anchors(
        &self,
        anchor_type: Option<AnchorType>,
        submitter_id: Option<u32>,
    ) -> Result<Vec<AnchorRecord>, ChainSdkError>;

    /// Public, subject-scoped anchor discovery.
    ///
    /// The latest chain-owner public list endpoint requires a non-empty subject
    /// and returns the [`AnchorSummary`] projection (active records only). The
    /// legacy [`ChainSdk::list_anchors`] method cannot satisfy that endpoint;
    /// this method is the subject-scoped path.
    async fn list_anchors_by_subject(
        &self,
        subject: &str,
        anchor_type: Option<AnchorType>,
    ) -> Result<Vec<AnchorSummary>, ChainSdkError>;

    /// Resolve W3C `credentialStatus.anchorId` references through chain anchors.
    ///
    /// `Ok(None)` means the credential has no `credentialStatus`. A present
    /// status with no resolvable `anchorId` is `Unknown`; transport failures
    /// propagate so callers fail closed. This is separate from the top-level
    /// IssuedVc credential-anchor check and never compares the fact anchor's
    /// payload hash to the VC hash.
    async fn check_credential_status(
        &self,
        vc: &did_sdk::VerifiableCredential,
    ) -> Result<Option<did_sdk::CredentialStatus>, ChainSdkError> {
        crate::sd::check_credential_status(self, vc).await
    }

    /// Resolve W3C `credentialStatus.anchorId` anchors with AnchorProof verification.
    ///
    /// Callers must supply the Host-signed AnchorProof roots. Centralized anchor reads are raw,
    /// so this is the only status-check path safe for authorization decisions there.
    async fn check_credential_status_with_roots(
        &self,
        vc: &did_sdk::VerifiableCredential,
        anchor_proof_roots: &did_sdk::AnchorProofRoots,
    ) -> Result<Option<did_sdk::CredentialStatus>, ChainSdkError> {
        crate::sd::check_credential_status_with_roots(self, vc, anchor_proof_roots).await
    }

    // ===== 参与方读（两角色均可） =====

    /// Discovery/admin read by `participant_id`; not for authorization decisions.
    ///
    /// Security decisions must use [`ChainSdk::get_participant_for_verification`]
    /// or [`ChainSdk::get_participant_by_did_for_verification`].
    async fn get_participant(
        &self,
        participant_id: u32,
    ) -> Result<ParticipantRecord, ChainSdkError>;

    /// Discovery/admin read by `controller_did`; not for authorization decisions.
    async fn get_participant_by_did(
        &self,
        did: &str,
    ) -> Result<Option<ParticipantRecord>, ChainSdkError>;

    /// Attested participant read by id (Centralized). Mock returns Unsupported.
    async fn get_participant_attested(
        &self,
        participant_id: u32,
        nonce: &str,
    ) -> Result<AttestedParticipant, ChainSdkError>;

    /// Attested participant read by DID (Centralized). Mock returns Unsupported.
    async fn get_participant_by_did_attested(
        &self,
        did: &str,
        nonce: &str,
    ) -> Result<Option<AttestedParticipant>, ChainSdkError>;

    /// Authenticated participant read by id used for authorization decisions.
    ///
    /// Centralized returns the parsed record from a fresh nonce-bound chain-owner read; the
    /// caller must verify the raw evidence with did-sdk and the Host trust-roots document
    /// before an authorization decision. Mock uses its trusted in-process state.
    async fn get_participant_for_verification(
        &self,
        participant_id: u32,
    ) -> Result<ParticipantRecord, ChainSdkError>;

    /// Authenticated participant read by DID used by issuer/authorization checks.
    ///
    /// Centralized returns the parsed record from a fresh nonce-bound chain-owner read; the
    /// caller must verify the raw evidence with did-sdk and the Host trust-roots document
    /// before an authorization decision. Mock uses its trusted in-process state.
    async fn get_participant_by_did_for_verification(
        &self,
        did: &str,
    ) -> Result<Option<ParticipantRecord>, ChainSdkError>;

    /// 列出全部参与方记录。
    async fn list_participants(&self) -> Result<Vec<ParticipantRecord>, ChainSdkError>;

    // ===== Person Provider Registry（两角色均可，只读发现 / 验证） =====

    /// Discovery read of active, currently valid Person Provider records.
    ///
    /// Reads chain-owner's `GET /person-providers` list, which only contains
    /// active Providers inside their validity window, and filters the result
    /// with [`PersonProviderRecord::is_active_at`] at the local current time.
    /// This read is unsigned: use [`ChainSdk::person_providers_with_roots`] for
    /// a nonce-bound, root-verified read. Registry availability and the default
    /// flag are discovery only and never encode Service trust policy. The
    /// default implementation returns `Unsupported`; Centralized implements it.
    async fn person_providers(&self) -> Result<Vec<PersonProviderRecord>, ChainSdkError> {
        Err(ChainSdkError::Unsupported("person_providers".into()))
    }

    /// Discovery read of one Person Provider record by `provider_id` (any state).
    ///
    /// Suspended and revoked records are returned as-is. This read is unsigned:
    /// use [`ChainSdk::person_provider_with_roots`] for verified evidence. The
    /// default implementation returns `Unsupported`; Centralized implements it.
    async fn person_provider(
        &self,
        _provider_id: &str,
    ) -> Result<PersonProviderRecord, ChainSdkError> {
        Err(ChainSdkError::Unsupported("person_provider".into()))
    }

    /// Discovery read of the current active default Provider, if any.
    ///
    /// The default flag is an App initial suggestion only: it is not a Service
    /// trust policy and does not require an App to select that Provider. This
    /// read is unsigned: use [`ChainSdk::default_person_provider_with_roots`]
    /// for verified evidence. The default implementation returns `Unsupported`;
    /// Centralized implements it.
    async fn default_person_provider(&self) -> Result<Option<PersonProviderRecord>, ChainSdkError> {
        Err(ChainSdkError::Unsupported("default_person_provider".into()))
    }

    /// Raw nonce-bound evidence for the active Person Provider list.
    ///
    /// Returns the `PersonProviderListAttestation-v1` proof over the exact
    /// `providers_json` array without validating it. Callers must verify the
    /// evidence, for example with [`verify_attested_person_provider_list`],
    /// against a signer selected from their trusted AnchorProof roots; or use
    /// [`ChainSdk::person_providers_with_roots`].
    async fn person_providers_attested(
        &self,
        _nonce: &str,
    ) -> Result<AttestedPersonProviderList, ChainSdkError> {
        Err(ChainSdkError::Unsupported(
            "person_providers_attested".into(),
        ))
    }

    /// Raw nonce-bound evidence for one Person Provider record (any state).
    ///
    /// Returns the `PersonProviderAttestation-v1` proof over the exact
    /// `provider_json` without validating it. Callers must verify the evidence,
    /// for example with [`verify_attested_person_provider`], against a signer
    /// selected from their trusted AnchorProof roots; or use
    /// [`ChainSdk::person_provider_with_roots`].
    async fn person_provider_attested(
        &self,
        _provider_id: &str,
        _nonce: &str,
    ) -> Result<AttestedPersonProvider, ChainSdkError> {
        Err(ChainSdkError::Unsupported(
            "person_provider_attested".into(),
        ))
    }

    /// Raw nonce-bound evidence for the active default Provider, if any.
    ///
    /// Returns `Ok(None)` when no active default exists. Callers must verify the
    /// evidence, for example with [`verify_attested_person_provider`], against a
    /// signer selected from their trusted AnchorProof roots; or use
    /// [`ChainSdk::default_person_provider_with_roots`].
    async fn default_person_provider_attested(
        &self,
        _nonce: &str,
    ) -> Result<Option<AttestedPersonProvider>, ChainSdkError> {
        Err(ChainSdkError::Unsupported(
            "default_person_provider_attested".into(),
        ))
    }

    /// Verified active Person Provider list using a fresh nonce and trusted roots.
    ///
    /// Generates a fresh nonce, reads the attested list, requires its
    /// `proof.signer` to be present in `anchor_proof_roots`, verifies the
    /// `PersonProviderListAttestation-v1` proof and exact JSON with
    /// [`verify_attested_person_provider_list`], and returns records that are
    /// active at the local current time. Service trust policy stays with the
    /// caller: filter with its own `accepted_provider_ids` and
    /// `minimum_assurance`.
    async fn person_providers_with_roots(
        &self,
        anchor_proof_roots: &did_sdk::AnchorProofRoots,
    ) -> Result<Vec<PersonProviderRecord>, ChainSdkError> {
        let nonce = crate::attestation::fresh_attestation_nonce()?;
        let attested = self.person_providers_attested(&nonce).await?;
        if !anchor_proof_roots.contains(&attested.proof.signer) {
            return Err(ChainSdkError::AttestationInvalid(
                "person provider list attestation signer is not a trusted Host root".into(),
            ));
        }
        let providers =
            verify_attested_person_provider_list(&attested, &nonce, &attested.proof.signer)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or_default();
        Ok(providers
            .into_iter()
            .filter(|record| record.is_active_at(now))
            .collect())
    }

    /// Verified Person Provider record (any state) using a fresh nonce and roots.
    ///
    /// Generates a fresh nonce, reads the attested record, requires its
    /// `proof.signer` to be present in `anchor_proof_roots`, verifies the
    /// `PersonProviderAttestation-v1` proof and exact JSON with
    /// [`verify_attested_person_provider`], and checks that the record's
    /// `provider_id` equals `provider_id`.
    async fn person_provider_with_roots(
        &self,
        provider_id: &str,
        anchor_proof_roots: &did_sdk::AnchorProofRoots,
    ) -> Result<PersonProviderRecord, ChainSdkError> {
        let nonce = crate::attestation::fresh_attestation_nonce()?;
        let attested = self.person_provider_attested(provider_id, &nonce).await?;
        if !anchor_proof_roots.contains(&attested.proof.signer) {
            return Err(ChainSdkError::AttestationInvalid(
                "person provider attestation signer is not a trusted Host root".into(),
            ));
        }
        verify_attested_person_provider(
            &attested,
            Some(provider_id),
            &nonce,
            &attested.proof.signer,
        )
    }

    /// Verified active default Provider using a fresh nonce and trusted roots.
    ///
    /// Generates a fresh nonce, reads the attested default, requires its
    /// `proof.signer` to be present in `anchor_proof_roots`, and verifies the
    /// `PersonProviderAttestation-v1` proof and exact JSON. Returns `Ok(None)`
    /// when no active default exists. The default remains an App suggestion and
    /// never overrides a caller's Service trust policy.
    async fn default_person_provider_with_roots(
        &self,
        anchor_proof_roots: &did_sdk::AnchorProofRoots,
    ) -> Result<Option<PersonProviderRecord>, ChainSdkError> {
        let nonce = crate::attestation::fresh_attestation_nonce()?;
        let Some(attested) = self.default_person_provider_attested(&nonce).await? else {
            return Ok(None);
        };
        if !anchor_proof_roots.contains(&attested.proof.signer) {
            return Err(ChainSdkError::AttestationInvalid(
                "person provider default attestation signer is not a trusted Host root".into(),
            ));
        }
        verify_attested_person_provider(&attested, None, &nonce, &attested.proof.signer).map(Some)
    }

    // ===== DID（两角色均可） =====

    /// 解析链上 DID 记录（`did-sdk` 不提供该能力）。
    async fn resolve_did(&self, did: &str) -> Result<Option<DidRecord>, ChainSdkError>;

    /// 离线解析 `did:key` 的 Ed25519 公钥（自包含，不访问网络）。
    fn resolve_did_key(&self, did: &str) -> Result<Ed25519PublicKey, ChainSdkError>;

    /// 解析 `did:web` 文档（HTTPS `.well-known`）。
    async fn resolve_did_web(&self, did: &str) -> Result<DidDocument, ChainSdkError>;

    // ===== 锚定写（仅 Issuer） =====

    /// 创建锚定，返回新 `anchor_id`。
    ///
    /// `valid_until == 0` 表示永久。
    async fn create_anchor(
        &self,
        anchor_type: AnchorType,
        payload_hash: &str,
        valid_until: u64,
    ) -> Result<String, ChainSdkError>;

    /// 按 M3 scoped create path 创建锚定，携带可选 subject/public_payload。
    async fn create_anchor_with_options(
        &self,
        anchor_type: AnchorType,
        payload_hash: &str,
        valid_until: u64,
        options: AnchorCreateOptions,
    ) -> Result<String, ChainSdkError>;

    /// Submit a Host-signed `HostIdentityAnchor` through chain-owner's dedicated endpoint.
    ///
    /// Default implementations fail closed. Centralized forwards the exact Host-signed body;
    /// the chain-owner service validates the initial authority HostBindings, HostKeyBinding
    /// single HostKeyBinding. A chain-sdk proxy cannot substitute these checks.
    async fn register_host_identity_anchor(
        &self,
        _anchor: &HostIdentityAnchor,
    ) -> Result<HostIdentityAnchorRegistration, ChainSdkError> {
        Err(ChainSdkError::Unsupported(
            "register_host_identity_anchor".into(),
        ))
    }

    /// Ask chain-owner for proposed Service HostBinding claims.
    ///
    /// The caller must be an active `Issuer`/`ChainOwner` participant and root or an
    /// approved platform authority for the service. The target Host signs the returned
    /// claims separately; default implementations fail closed.
    async fn offer_service_host_binding(
        &self,
        _service_id: &str,
        _host_id: &str,
        _initial_host_key_binding_hash: &str,
    ) -> Result<HostBindingClaims, ChainSdkError> {
        Err(ChainSdkError::Unsupported(
            "offer_service_host_binding".into(),
        ))
    }

    /// Submit Host-accepted Service HostBinding claims for chain-owner authority signing.
    async fn issue_service_host_binding(
        &self,
        _claims: &HostBindingClaims,
        _host_acceptance: &HostExecutionProof,
    ) -> Result<PrincipalHostBinding, ChainSdkError> {
        Err(ChainSdkError::Unsupported(
            "issue_service_host_binding".into(),
        ))
    }

    /// 撤销锚定。已撤销返回 [`ChainSdkError::AnchorRevoked`]。
    async fn revoke_anchor(&self, anchor_id: &str) -> Result<(), ChainSdkError>;

    /// 续期锚定。永久锚定返回 [`ChainSdkError::AnchorPermanent`]。
    async fn renew_anchor(
        &self,
        anchor_id: &str,
        new_valid_until: u64,
    ) -> Result<(), ChainSdkError>;

    // ===== 参与方自身管理写（仅 Issuer，且仅自身，S19） =====

    /// 更新自身参与方的 `controller_did`；修改他人返回 `Unauthorized`。
    ///
    /// `new_did_signature` is the chain-owner governance proof envelope from the
    /// new controller; the authoritative service verifies it. The Mock backend
    /// requires a non-empty proof but does not implement chain-owner governance
    /// proof verification.
    async fn update_controller_did(
        &self,
        participant_id: u32,
        new_controller_did: &str,
        new_did_signature: &[u8],
    ) -> Result<(), ChainSdkError>;

    // ===== 参与方断言签名（仅 Issuer；S9 / S17） =====

    /// 用 `participant-did/`（ed25519）密钥对载荷签名。
    ///
    /// `purpose` is advisory and is not part of the signed bytes; callers must
    /// domain-separate the payload. Verifier calls return
    /// [`ChainSdkError::SignerUnavailable`].
    async fn sign_participant_assertion(
        &self,
        payload: &[u8],
        purpose: AssertionPurpose,
    ) -> Result<Ed25519Signature, ChainSdkError>;

    // ===== 事件订阅（两角色均可，S11） =====

    /// 订阅链上事件。返回的句柄被调用时取消订阅（幂等）。
    ///
    /// 本方法是同步方法；实现内部不得在持有回调表锁时跨 `.await`。
    fn subscribe_event(
        &self,
        event_name: &str,
        callback: Box<dyn Fn(EventData) + Send + Sync>,
    ) -> Result<Unsubscribe, ChainSdkError>;
}
