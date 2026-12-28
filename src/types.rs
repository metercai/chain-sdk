//! 链上数据模型：参与方、锚定、DID、签名与健康状态。
//!
//! 字段命名与 `docs/ChainSdk-Interface-Contract.md` §3.3 完全一致；
//! JSON 序列化使用 snake_case 字段名（与中心化模拟链服务契约一致）。
//! Anchor read/verification types are re-exported from the shared did-sdk layer.

use serde::{Deserialize, Serialize};

use did_sdk::host::{HostExecutionProof, HostRef};

pub use did_sdk::anchor::{
    AnchorProfileClass, AnchorProof, AnchorRecord, AnchorSubject, AnchorType, AttestedAnchor,
};

/// Result of a chain-owner HostIdentityAnchor registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostIdentityAnchorRegistration {
    /// Newly created anchor id.
    pub anchor_id: String,
    /// Chain-owner attestation over the stored HostIdentityAnchor record.
    pub attested_anchor: AttestedAnchor,
}

/// Signed participant-record evidence from chain-owner.
///
/// `participant_json` is the exact JSON string covered by `proof`; callers must
/// verify it with [`crate::verify_attested_participant`] before using it for an
/// authorization decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestedParticipant {
    /// Exact serialized participant record.
    pub participant_json: String,
    /// Nonce-bound chain-owner proof over the participant JSON.
    pub proof: AnchorProof,
}

/// Signed service-identity evidence from chain-owner.
///
/// `service_json` is the exact JSON string covered by `proof`; callers must
/// verify it with [`crate::verify_attested_service`] before authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestedService {
    /// Exact serialized service identity.
    pub service_json: String,
    /// Nonce-bound chain-owner proof over the service JSON.
    pub proof: AnchorProof,
}

/// Signed Person Provider Registry evidence for one Provider record.
///
/// `provider_json` is the exact JSON string covered by `proof`; callers must
/// verify it with [`crate::verify_attested_person_provider`] before using it.
/// The registry contains Provider discovery metadata only, never Person data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestedPersonProvider {
    /// Exact serialized [`crate::PersonProviderRecord`].
    pub provider_json: String,
    /// Nonce-bound chain-owner proof using domain `PersonProviderAttestation-v1`.
    pub proof: AnchorProof,
}

/// Signed Person Provider Registry evidence for the active Provider list.
///
/// `providers_json` is the exact JSON array string covered by `proof`; callers
/// must verify it with [`crate::verify_attested_person_provider_list`] before
/// using it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestedPersonProviderList {
    /// Exact serialized JSON array of [`crate::PersonProviderRecord`] values.
    pub providers_json: String,
    /// Nonce-bound chain-owner proof using domain `PersonProviderListAttestation-v1`.
    pub proof: AnchorProof,
}

/// Current chain-owner evidence that a ServiceID↔HostID HostBinding is active.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceHostBindingEvidence {
    /// Exact ServiceID subject.
    pub service_id: String,
    /// Exact HostID subject.
    pub host_id: String,
    /// Current HostKeyBinding hash covered by the binding.
    pub host_key_binding_hash: String,
    /// Hash/id of the active HostBinding record.
    pub binding_hash: String,
    /// Optional validity end.
    pub valid_until: Option<u64>,
}

/// Nonce-bound chain-owner proof over a ServiceHostBindingEvidence JSON string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestedServiceHostBinding {
    /// Exact serialized [`ServiceHostBindingEvidence`].
    pub binding_json: String,
    /// Chain-owner proof using domain `ServiceHostBindingAttestation-v1`.
    pub proof: AnchorProof,
}

/// 参与方记录：`controller_did` ↔ `participant_id` ↔ `operator` 三段式硬绑定（S15）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParticipantRecord {
    /// 链上主键，单调递增。
    pub participant_id: u32,
    /// 参与方 `did:web`（身份根）。
    pub controller_did: String,
    /// 链账户 SS58 地址。
    pub operator: String,
    /// 链上角色（由链主治理分配）。
    pub chain_role: ChainRole,
    /// 业务类型：**语义描述，不参与鉴权**（S20）。
    pub business_types: Vec<BusinessType>,
    /// 授权域名；仅 Issuer 有意义。
    pub authorized_domains: Vec<String>,
    /// 是否激活。
    pub active: bool,
}

/// 链上角色（`ParticipantRecord.chain_role`）。
///
/// 与 SDK 构造角色 [`crate::SdkRole`] 是两个概念：本枚举由链主治理分配，
/// 决定**链上**能力边界；`SdkRole` 决定本进程加载哪些密钥与能力。
///
/// 线性包含：`Verifier ⊂ Issuer ⊂ ChainOwner`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ChainRole {
    /// 验证方。
    Verifier,
    /// 发行方。
    Issuer,
    /// 链主（治理）。
    ChainOwner,
}

/// 业务类型：仅用于语义描述与展示，**不得参与鉴权**（S20）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BusinessType {
    /// 链主。
    ChainOwner,
    /// 法律锚定。
    LegalAnchor,
    /// 承运见证。
    CarrierWitness,
    /// 应用成员。
    AppMembership,
    /// 邮箱绑定。
    EmailBinding,
    /// 域名控制。
    DomainControl,
    /// 邮件网关。
    EmailGateway,
    /// 依赖方。
    RelyingParty,
    /// 授权书。
    Warrant,
    /// 委托。
    Delegation,
}

/// Optional scoped-anchor create options.
///
/// The legacy `create_anchor` path uses defaults; M3 clients use
/// `create_anchor_with_options` to supply the G9 subject and public payload.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorCreateOptions {
    /// Typed G9 subject.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<AnchorSubject>,
    /// Optional public payload (for example a retired encryption claim `enc_pub_b64`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_payload: Option<serde_json::Value>,
    /// Stable ServiceID for this anchor (M3 Self Identity supplement; AIMail M3 anchors require it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_id: Option<String>,
    /// Optional idempotency key for create-anchor retries. Chain-owner must
    /// honor it (CO-B); absent keeps the legacy non-idempotent behavior.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    /// Optional exact host-grounded Anchor profile ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Optional Host that executed the issuer's Anchor claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_host: Option<HostRef>,
    /// Optional issuer Host execution proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_host_proof: Option<HostExecutionProof>,
    /// Optional subject HostID for Address-associated Anchor profiles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_host: Option<String>,
}

/// Public, subject-scoped anchor projection returned by chain-owner's list API.
///
/// It intentionally omits submitter/delegation/internal service metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorSummary {
    /// Anchor id.
    pub anchor_id: String,
    /// Anchor type.
    pub anchor_type: AnchorType,
    /// Semantic issuer/trust-root DID.
    pub issuer_did: String,
    /// Anchored payload hash.
    pub payload_hash: String,
    /// Whether revoked (public listings normally exclude revoked entries).
    pub revoked: bool,
    /// Created-at Unix seconds.
    pub created_at: u64,
    /// Validity end Unix seconds (0 = permanent).
    pub valid_until: u64,
    /// Typed anchor subject.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<AnchorSubject>,
    /// Optional public payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_payload: Option<serde_json::Value>,
}

/// 链上 DID 记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DidRecord {
    /// DID 字符串。
    pub did: String,
    /// DID 文档哈希（链上可选）。
    pub doc_hash: Option<String>,
    /// 拥有者 DID / 账户。
    pub owner: Option<String>,
    /// 所在区块号（若适用）。
    pub block_number: Option<u64>,
}

/// W3C DID Document 的扁平子集。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DidDocument {
    /// 文档 id。
    pub id: String,
    /// 验证方法列表。
    pub verification_methods: Vec<VerificationMethod>,
    /// `authentication` verification relationship (service role).
    #[serde(default)]
    pub authentication: Vec<String>,
    /// `assertionMethod` verification relationship (issuer role).
    #[serde(
        default,
        rename = "assertionMethod",
        alias = "assertion_method",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub assertion_method: Vec<String>,
}

/// DID 文档中的验证方法。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationMethod {
    /// 验证方法 id。
    pub id: String,
    /// 控制者 DID。
    pub controller: String,
    /// Ed25519 公钥原始字节。
    pub public_key_bytes: Vec<u8>,
}

/// 参加方断言签名的用途（提示性标签）。
///
/// 该值**不进入签名字节**；需要重放隔离的调用方必须在 `payload` 中自行加入
/// 域分隔。did-sdk 的 `IssuedVc-v1` 等输入已包含域分隔。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AssertionPurpose {
    /// 参与方注册。
    ParticipantRegistration,
    /// VC 签发。
    VcIssuance,
    /// 委托确认。
    DelegationAck,
}

/// Ed25519 签名（`participant-did/` namespace）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Ed25519Signature(pub Vec<u8>);

impl Ed25519Signature {
    /// 原始签名字节。
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Ed25519 公钥（32 字节）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Ed25519PublicKey(pub [u8; 32]);

impl Ed25519PublicKey {
    /// 原始公钥字节。
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// sr25519 签名（`chain-account/` namespace）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Sr25519Signature(pub Vec<u8>);

impl Sr25519Signature {
    /// 原始签名字节。
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// 后端健康状态。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthStatus {
    /// 是否健康。
    pub healthy: bool,
    /// 后端模式（`mock` / `centralized` / `chain`）。
    pub mode: String,
    /// 诊断信息。
    pub detail: Option<String>,
    /// 区块高度（若适用）。
    pub block_number: Option<u64>,
}
