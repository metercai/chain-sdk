//! 统一错误类型与 `keyvault-core` 错误映射。
//!
//! **映射必须唯一**：所有后端只通过 `map_vault_err` 把
//! `did_sdk::keyvault_core::KeyVaultError` 转成 [`ChainSdkError`]，不得各自 `match`。

use crate::types::AnchorType;

/// `chain-sdk` 对外错误。
///
/// 与 `did-sdk::DidSdkError` 保持风格一致：错误变体承载足够的诊断信息，
/// 但**不包含**私钥、密码或密文。
#[derive(Debug, thiserror::Error)]
pub enum ChainSdkError {
    /// 锚定不存在。
    #[error("Anchor not found: {0}")]
    AnchorNotFound(String),
    /// 锚定类型未在链上注册。
    #[error("Anchor type not registered: {0:?}")]
    AnchorTypeNotRegistered(AnchorType),
    /// 永久锚定（`valid_until == 0`）不能续期。
    #[error("Anchor is permanent: {0}")]
    AnchorPermanent(String),
    /// 锚定已撤销，不能重复撤销。
    #[error("Anchor already revoked: {0}")]
    AnchorRevoked(String),
    /// 锚定已过期（`valid_until != 0` 且当前时间超过）。
    #[error("Anchor expired: {0}")]
    AnchorExpired(String),
    /// 锚定载荷哈希与重算值不一致（VC 被篡改或锚定错配）。
    #[error("Anchor payload hash mismatch: {0}")]
    AnchorPayloadMismatch(String),
    /// 参与方不存在。
    #[error("Participant not found: {0}")]
    ParticipantNotFound(u32),
    /// 参与方 `controller_did` 未注册。
    #[error("Participant DID not found: {0}")]
    ParticipantDidNotFound(String),
    /// 参与方已停用。
    #[error("Participant inactive: {0}")]
    ParticipantInactive(u32),
    /// 角色或自身范围越权（S9 / S19）。
    #[error("Unauthorized: {0}")]
    Unauthorized(String),
    /// 密钥 namespace 前缀不匹配（S14）。
    #[error("Key namespace violation: {0}")]
    KeyNamespaceViolation(String),
    /// 当前角色没有对应签名器（Verifier 调断言签名）。
    #[error("Signer not available in role: {0}")]
    SignerUnavailable(String),
    /// 链后端不可用。
    #[error("Chain unavailable: {0}")]
    ChainUnavailable(String),
    /// 网络错误（HTTP / WebSocket / RPC）。
    #[error("Network error: {0}")]
    NetworkError(String),
    /// 参数非法。
    #[error("Invalid argument: {0}")]
    InvalidArgument(String),
    /// 签名失败。
    #[error("Signing failed: {0}")]
    SigningFailed(String),
    /// 用户拒绝签名。来源：`KeyVaultError::UserRejected` 1:1 透传。
    #[error("User rejected signing")]
    UserRejected,
    /// 需要用户确认但未安装请求处理器。
    #[error("No request handler is installed")]
    ConfirmationUnavailable,
    /// 用户确认超时。
    #[error("User confirmation timeout")]
    Timeout,
    /// Disclosure 重算哈希不在 `_sd` 数组中。
    #[error("Disclosure hash mismatch")]
    DisclosureHashMismatch,
    /// 同一属性被多次披露。
    #[error("Duplicate disclosure: {0}")]
    DisclosureDuplicate(String),
    /// 披露哈希匹配到多个凭证，归属不唯一。
    #[error("Ambiguous disclosure: {0}")]
    DisclosureAmbiguous(String),
    /// VC 缺少 `_sd` / `_sd_alg`，或 VP 缺少必要的 disclosures。
    #[error("Missing selective disclosure data: {0}")]
    DisclosureMissing(String),
    /// did-sdk proof/VC/VP verification failed with a stable reason.
    #[error("Credential verification failed: {0:?}")]
    VerificationFailed(did_sdk::VerificationReason),
    /// `_sd_alg` 不是受支持的算法。
    #[error("Unsupported SD algorithm: {0}")]
    SdAlgUnsupported(String),
    /// chain-owner attestation 校验失败。
    #[error("Attestation invalid: {0}")]
    AttestationInvalid(String),
    /// Profile Host chain-owner route rejected the operation with a stable status/code.
    #[error("Profile Host chain-owner rejected {status} {code}: {message}")]
    ProfileHostRejected {
        /// HTTP status code returned by chain-owner.
        status: u16,
        /// Stable chain-owner error code, or a client marker for a redirect/non-JSON error.
        code: String,
        /// Human-readable diagnostic; informational only.
        message: String,
    },
    /// 配置错误。
    #[error("Configuration error: {0}")]
    ConfigError(String),
    /// Service identity 不存在。
    #[error("Service identity not found: {0}")]
    ServiceIdentityNotFound(String),
    /// Service identity credential 无效。
    #[error("Service identity binding invalid: {0}")]
    ServiceIdentityBindingInvalid(String),
    /// Person Provider Registry record not found.
    #[error("Person provider not found: {0}")]
    PersonProviderNotFound(String),
    /// Host identity record not found.
    #[error("Host identity not found: {0}")]
    HostIdentityNotFound(String),
    /// HostIdentityAnchor or currentness proof is invalid.
    #[error("Host identity invalid: {0}")]
    HostIdentityInvalid(String),
    /// HostIdentityAnchor current pointer/currentness or authority state conflicts.
    #[error("Host identity conflict: {0}")]
    HostIdentityConflict(String),
    /// HostBinding authority was rejected.
    #[error("Host identity authority rejected: {0}")]
    HostIdentityAuthorityRejected(String),
    /// 当前后端/阶段不支持该操作。
    #[error("Operation not supported: {0}")]
    Unsupported(String),
}

/// 把 [`did_sdk::keyvault_core::KeyVaultError`] 映射为 [`ChainSdkError`]。
///
/// 注意：`keyvault-core` 0.1.0 的 `KeyVaultError` 比规格书多两个变体
/// （`NamespaceViolation` / `AlgorithmMismatch`），此处完整覆盖，避免
/// 非穷尽匹配编译失败。
#[allow(dead_code)] // P0 起由 keys.rs 与三个后端统一使用。
pub(crate) fn map_vault_err(error: did_sdk::keyvault_core::KeyVaultError) -> ChainSdkError {
    use did_sdk::keyvault_core::KeyVaultError as KE;
    match error {
        KE::KeyNotFound(message) => {
            ChainSdkError::SignerUnavailable(format!("key not found: {message}"))
        }
        KE::KeyAlreadyExists(message) => {
            ChainSdkError::InvalidArgument(format!("key exists: {message}"))
        }
        KE::UserRejected => ChainSdkError::UserRejected,
        KE::InvalidPassword => ChainSdkError::SignerUnavailable("invalid keystore password".into()),
        KE::Locked => ChainSdkError::SignerUnavailable("keystore locked".into()),
        KE::SigningFailed(message) => ChainSdkError::SigningFailed(message),
        KE::AgreementFailed(message) => {
            ChainSdkError::SigningFailed(format!("key agreement failed: {message}"))
        }
        KE::DerivationFailed(message) => {
            ChainSdkError::SigningFailed(format!("key derivation failed: {message}"))
        }
        KE::IoError(message) => ChainSdkError::ChainUnavailable(message),
        KE::InvalidKeyFormat(message) => ChainSdkError::InvalidArgument(message),
        KE::DecryptionFailed => ChainSdkError::SigningFailed("decryption failed".into()),
        KE::SerializationError(message) => ChainSdkError::InvalidArgument(message),
        KE::Unsupported => ChainSdkError::InvalidArgument("unsupported keystore operation".into()),
        KE::NamespaceViolation {
            key,
            actual,
            expected,
        } => ChainSdkError::KeyNamespaceViolation(format!(
            "key {key} is {actual:?}, expected {expected:?}"
        )),
        KE::AlgorithmMismatch {
            key,
            actual,
            expected,
        } => ChainSdkError::InvalidArgument(format!(
            "key {key} algorithm is {actual:?}, expected {expected:?}"
        )),
    }
}
