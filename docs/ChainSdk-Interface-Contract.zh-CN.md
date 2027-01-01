# ChainSdk 接口契约

[English](ChainSdk-Interface-Contract.md) | **简体中文**

| 项目 | 值 |
|---|---|
| 包 | `chain-sdk` `0.8.0`（单一基础：`did-sdk` `0.8.0`，随 `did_sdk::keyvault_core` 重新导出） |
| 文档日期 | 2026-12-28 |
| 状态 | 规范性 |
| 后端 | `Mock`、`Centralized`；`Chain` 后端未实现 |

本文件是 chain-sdk 公共接口的规范性契约，覆盖：角色与能力门禁、后端行为、anchor 与 attested 证据的处理、ServiceID 签名、选择性披露（SD）、HostLicense v2 与配置。本契约消费的类型、哈希、证明格式、Host 运行时、密钥存储与验证机制归 did-sdk 所有。

## 相关契约

- [Trusted-Service-Environment（简体中文）](https://github.com/metercai/chain-owner/blob/main/docs/guides/Trusted-Service-Environment.md) — 跨契约的 Principal、Key、Role、Credential、Anchor、VC 与 Proof 信任模型。
- [DidSdk 接口契约（简体中文）](https://github.com/metercai/did-sdk/blob/main/docs/DidSdk-Interface-Contract.zh-CN.md) — DID/VC/SD 原语、Host 运行时与已签名的 `host-trust-roots` 文档、AnchorProof 与 Host 证据类型及其验证规则。
- [ChainOwnerSdk 接口契约（简体中文）](https://github.com/metercai/chain-owner/blob/main/docs/ChainOwnerSdk-Interface-Contract.zh-CN.md) — 治理与 service registry 管理。
- [Centralized Chain Service 契约（简体中文）](https://github.com/metercai/chain-owner/blob/main/docs/CentralizedChain-Service-Contract.zh-CN.md) — `Centralized` 使用的 HTTP/WS 服务、线协议与错误码。
- [身份备份与 Host 迁移契约](https://github.com/metercai/did-sdk/blob/main/docs/DidSdk-Identity-Backup-Host-Migration-Contract.zh-CN.md) — Person 加密备份与新 Host 迁移（规范性草案，尚未实现）。

## 1. 定位与信任模型

`chain-sdk` 是构建在单一 did-sdk 基础库之上的服务端 Rust 库。它重新导出 `did_sdk` 和
`did_sdk::keyvault_core`，并提供 `ChainSdk` trait、anchor/participant/DID 的访问与写入、
断言签名、事件、`did:web` 解析、ServiceID 校验与 `ServiceSigner`、带链上 anchor 的 SD
签发/验证，以及 HostLicense v2。v0.9 增加 chain-owner Person Provider Registry 的发现与
attested 证据读取（只有 Provider 元数据，不含 Person 数据）。service registry 管理与链治理
不属于本 crate。

- **Host 身份。** HostID = HostDID = Host 的 Ed25519 `did:key`。Host 有一个自签名的
  `HostKeyBinding`（`host.key-binding/v2`）；不存在独立的 Host DID、generation 或轮换链。
  `HostRef { host_id, host_key_binding_hash }` 标识一个 Host 及其当前 binding。
  `HostExecutionProof` 是 Host 签名的 `host.execution-proof/v2` 证明，覆盖一个 purpose 与
  payload 哈希。
- **Service 身份。** ServiceID 是稳定、规范、裸的 `did:web` DID。其 DID 文档发布验证方法
  和关系；chain-owner 记录 `ServiceRoleBinding`（method、role、scope、state、authority、
  epoch、validity）。role binding 不携带 Host；执行需要一个针对精确 Host 与 HostKeyBinding
  的有效 Service HostBinding。
- **信任根。** AnchorProof 信任根的唯一来源是 did-sdk 定义的、由 Host 签名的
  `host-trust-roots` 文档。调用方把得到的 `AnchorProofRoots` 传给基于信任根的 API。
  chain-sdk 没有标量信任根配置、没有 trust store，也没有回退根；只有位于所提供 roots 中的
  signer 才被信任（any-of）。
- **证明不等于验收。** `AnchorRecord` 是 Anchor Credential，其 `AnchorProof` 证明所签名的
  记录。证明、生命周期与 VC-binding 验证本身并不等于 VC 验收：issuer 权限、service binding
  以及 credential-status/策略检查仍是独立的必需步骤。

## 2. 角色、后端与能力

`SdkRole` 是本地运行时能力选择，不是 Principal 类别。`Verifier` 拥有所有读能力（包括
基于信任根的 SD 验证）且没有 KeyVault。`Issuer` 是其超集：anchor 写入、自身 controller
更新、participant 断言签名与 SD 签发；它加载 `chain-account/`（sr25519）以及
`participant-did/` 或 `issuer-did/`（ed25519）。`Verifier ⊂ Issuer`。

`ParticipantRecord.chain_role` 是独立的链上数据（`Verifier`、`Issuer`、`ChainOwner`）；
SD 验证接受 chain role 为 `Issuer` 或 `ChainOwner` 的 issuer participant；Mock 的
revoke/renew 接受 anchor 提交者或 `ChainOwner`。`business_types` 仅作描述，绝不是授权输入。

按角色收敛后，`Capabilities` 可通过 `ChainSdk::capabilities()` 获取（`Verifier` 的
`issuer_signing` 被强制为 `false`）；所有开关默认 `true`。

| 开关 | 禁用时的效果 |
|---|---|
| `did_resolution` | `resolve_did`、`resolve_did_key`、`resolve_did_web`、基于信任根的 SD 验证与 Mock 的无 roots SD 验证返回 `Unsupported` |
| `vc_wallet` | `issue_sd_credential`、基于信任根的 SD 验证与 Mock 的无 roots SD 验证返回 `Unsupported` |
| `issuer_signing` | `sign_participant_assertion` 与 `issue_sd_credential` 返回 `SignerUnavailable`；读与 Issuer 写入不受影响 |

Centralized 的无 roots `verify_sd_presentation` 总是先以 `ConfigError` 失败，不做能力检查。

| 后端 | 行为 |
|---|---|
| `Mock` | 完全进程内的受信任测试/诊断权威。原始 anchor/participant attestation、Host identity-status 读取与全部 Person Provider Registry 读取为 `Unsupported`；HostBinding register/offer/issue 与 `ServiceIdentityRegistry` 不受支持。Mock SD 验证使用受信任的进程内状态，且 `verify_sd_presentation_with_roots` 会忽略传入的 roots 并委派给该路径。 |
| `Centralized` | 通过配置的 HTTPS 链服务及其 WebSocket 流进行读取、写入与事件。接收到的 anchor/participant/service/person-provider 证据在针对 roots 验证之前都是原始证据。 |
| `Chain` | 未实现；不存在链节点/subxt 依赖。 |

写入方法（`create_anchor`、`create_anchor_with_options`、`revoke_anchor`、`renew_anchor`、
`register_host_identity_anchor`、`offer_service_host_binding`、`issue_service_host_binding`）
需要 `Issuer`；`update_controller_did` 需要 `Issuer` 且仅限自身；
`sign_participant_assertion` 还要求 `issuer_signing`。Centralized 会为 `update_controller_did`
验证新 controller 的治理证明信封；Mock 只要求非空值，不实现该验证。

## 3. ChainSdk 核心接口

`ChainSdk` 是 `SelectiveDisclosure + Send + Sync`，且是 object-safe 的。

- **身份与生命周期。** `participant_did()` 是本地 controller DID，也是已签发 VC 的 issuer
  DID；本地 `update_controller_did` 会为后续操作更新它。`preflight` 加载两个 Issuer 密钥
  （不检查信任根）；Verifier 的 preflight 是空操作。`set_request_handler` 安装 did-sdk 的
  确认策略，超时 30 秒；没有处理器时，需要确认的操作以 `ConfirmationUnavailable` 失败。
  `health_check` 报告后端；传输失败以 `HealthStatus { healthy: false, .. }` 返回。
- **发现读取（永不是授权输入）。** `get_participant`、`get_participant_by_did`、
  `list_participants`、`get_anchor`、`get_anchor_fresh`、`list_anchors`、
  `list_anchors_by_subject`、`resolve_did`、`ServiceIdentityRegistry::service_identity` 与
  `person_providers`、`person_provider`、`default_person_provider`。
  `get_anchor` 在 Centralized 可缓存（`cache_ttl_secs`）；`get_anchor_fresh` 绕过该缓存。
  `list_anchors_by_subject` 要求非空 subject，并返回公开的、按 subject 限定的
  `AnchorSummary`；不带范围的 `list_anchors` 已弃用，因为 chain-owner 拒绝它。
  `get_participant_by_did` 对未知 DID 返回 `Ok(None)`；`resolve_did_key` 是离线解码；
  `resolve_did_web` 使用 `ChainDidWebResolver`。
- **基于信任根与原始证据的读取** 见 §4。
- **写入。** `AnchorCreateOptions` 携带 `subject`、`public_payload`、`service_id`、
  `idempotency_key`、`profile`、`issuer_host`、`issuer_host_proof` 与 `subject_host`。
  `AnchorRecord` 携带 anchor id/type、issuer、payload hash、生命周期、subject 与 public
  payload、service id，以及可选的 host-grounded profile 证据。`valid_until == 0` 表示永久；
  撤销已撤销的 anchor 与续期永久 anchor 分别返回 `AnchorRevoked` / `AnchorPermanent`。
  `AnchorType` 恰为 `EmailBinding`、`DomainControl`、`HostIdentityAnchor`（core）与
  `IssuedVc`（extension；只有显式注册 claim verifier 后才被接受）；未知 kind 解码失败。
  Host-grounded core profile `anchor.email-binding/v2` 与 `anchor.domain-control/v1` 携带
  `profile`、`issuer_host`、`issuer_host_proof`，EmailBinding 还携带 `subject_host`；
  chain-sdk 只转发它们。客户端用 did-sdk `AnchorVerifier` 及其已注册的 claim verifier
  验证。
- **幂等与重试。** 只有 `create_anchor_with_options`（以及 `create_anchor`）会重试：最多
  3 次总尝试，仅针对 `NetworkError`/`ChainUnavailable`，且仅在存在 anchor idempotency key
  时。没有其他写入会重试。安全重试要求链服务对该 key 实现幂等创建；Mock 忽略该 key，
  从不重试。
- **事件与断言。** `subscribe_event` 是同步的，`"*"` 订阅所有事件，`Unsubscribe` 是
  `FnOnce`；panic 的回调会被捕获。`AssertionPurpose` 是提示性的，不属于签名字节；调用方
  自行在 payload 中加入域分隔。`sign_participant_assertion` 使用已配置的 participant 密钥。
- **Person 控制传输。** `person_control::PersonControlClient` 使用 pinned chain-owner 信任根
  提交已签名的 Person 对象：初始登记、恢复转换、backup-head 锚定、当前 Host 凭证与
  host-operation 请求，以及 `delete_person(&PersonDeletion)`。每个响应在返回前都按 pinned
  roots 验证；客户端从不签名、派生密钥、重定向或回退到其他 URL。

所有记录以 snake_case 名称序列化；enum 的线上字面量就是 Rust variant 名称，标准 JSON 名称
（如 `assertionMethod`）除外。确切的公共字段就是 Rust API；本契约命名的字段承载规范语义。

## 4. 信任根、AnchorProof 与 attested 证据

### 4.1 AnchorProof 验证

基于信任根的 anchor 验证是 did-sdk `AnchorVerifier` / `AnchorProofV1Verifier`，使用提供的
`AnchorProofRoots` 以及由请求的 anchor id 与 nonce 构建的显式 `Expectation`。它验证
`proof.version == 1`、期望的 nonce、`proof.signer` 属于 roots、`anchor_json` 解析为具有所
请求 id 的 `AnchorRecord`，以及针对域分隔的
`AnchorProof-v1\n{nonce}\n{attested_at}\n{anchor_json}`、使用根 `did:key` 的 Ed25519 签名。
did-sdk 路径还执行相关的 claim、生命周期与 VC-binding 检查（`IssuedVcClaimVerifier`、
`verify_anchor_active`、`verify_vc_anchor_binding`）。chain-sdk 增加 issuer-participant、
service-binding 与 credential-status 策略检查。原始响应在这些检查通过前不可信；任何代码
路径都不得回退到已配置或编译期的标量根。

### 4.2 Anchor 与 Host 身份读取

| 方法 | 契约 |
|---|---|
| `get_anchor_attested_evidence(anchor_id, nonce)` | Centralized 的 nonce 绑定原始读取（`GET /anchors/{anchor_id}/attested?nonce=...`）；nonce 为 1–256 个字符；404 为 `AnchorNotFound`。不作验证。trait 默认实现与 Mock 返回 `Unsupported`。 |
| `get_anchor_attested(anchor_id, nonce)` | 同一份原始证据（Centralized 委派给 evidence 方法）；不是已验证的读取。Mock 返回 `Unsupported`。 |
| `get_anchor_for_verification(anchor_id)` | 仅原始旧版方法。Centralized 读取带 fresh nonce 的证据并解析 `anchor_json`，但不做证明验证；Mock 返回其受信任的进程内记录。永不是授权输入。 |
| `get_anchor`、`get_anchor_fresh`、列表与发现读取 | 不携带证明；任何安全决策都使用基于信任根的验证。 |
| `get_host_identity_status(host_id, nonce)` | Centralized 的原始 `AttestedHostIdentityStatus`（`GET /hosts/{host_id}/identity-status?nonce=...`）；nonce 为 1–256 个字符。客户端用 did-sdk `verify_host_identity_status_proof`（及其 active/currentness 检查）针对 Host 信任根验证。Mock 返回 `Unsupported`。 |

### 4.3 Attested participant、service 与 Service HostBinding 证据

Chain-owner 在彼此独立的域中对精确 JSON 签名：`ParticipantAttestation-v1`、
`ServiceAttestation-v1`、`ServiceHostBindingAttestation-v1`、`PersonProviderAttestation-v1`
与 `PersonProviderListAttestation-v1`，每个形如
`{domain}\n{nonce}\n{attested_at}\n{record_json}`。Centralized 的原始读取为
`get_participant_attested(participant_id, nonce)`、
`get_participant_by_did_attested(did, nonce)`，以及（通过 `ServiceIdentityRegistry`）
`service_identity_attested(service_id, nonce)` 与
`service_host_binding_attested(service_id, host_id, nonce)`。它们返回
`AttestedParticipant`、`AttestedService` 或 `AttestedServiceHostBinding`（精确 JSON 加
`AnchorProof`）；它们不作验证，也不要求配置任何 root。Mock 对原始 participant attestation
返回 `Unsupported`。缺失的 Service HostBinding 为 `Ok(None)`；传输失败会传播。

公共验证 helper 显式接收所选的签名者 `did:key`：

```rust
verify_attested_participant(attested: &AttestedParticipant, expected_participant_id: Option<u32>, expected_controller_did: Option<&str>, expected_nonce: &str, trust_root: &str) -> Result<ParticipantRecord, ChainSdkError>;
verify_attested_service(attested: &AttestedService, expected_service_id: &str, expected_nonce: &str, trust_root: &str) -> Result<ServiceIdentity, ChainSdkError>;
verify_attested_service_host_binding(attested: &AttestedServiceHostBinding, expected_service_id: &str, expected_host: &HostRef, expected_nonce: &str, trust_root: &str) -> Result<ServiceHostBindingEvidence, ChainSdkError>;
```

它们检查证明 version 1、nonce、`proof.signer == trust_root`、`attested_at` 在 ±300 秒内、
针对精确返回 JSON 的 Ed25519 签名，以及所请求记录标识符。`verify_attested_participant`
至少需要一个预期 id/controller DID。`verify_attested_service_host_binding` 还要求证据的
`service_id`、`host_id` 与 `host_key_binding_hash` 匹配所请求的 service 和 `HostRef`，且
`binding_hash` 非空。这些 helper 不检查 `AnchorProofRoots` 集合：调用方从可信 roots 中选择
signer 并作为 `trust_root` 传入；基于信任根的便捷 API 在调用 helper 前执行该成员关系检查。

### 4.4 旧版原始辅助方法及其替代

旧版 helper 仅用于受信任进程内兼容：`get_anchor_for_verification`（改为
`get_anchor_attested_evidence` + did-sdk `AnchorVerifier`，或
`verify_sd_presentation_with_roots`）、`get_participant_for_verification` /
`get_participant_by_did_for_verification`（使用 attested participant 读取、roots 成员关系与
`verify_attested_participant`）、`service_identity_for_verification`（使用 attested 读取 +
roots，或 `ServiceSigner::sign` / `verify_delegation`），以及无 roots 的
`verify_sd_presentation` / `check_credential_status`（使用 `_with_roots` 方法；Centralized
以 `ConfigError` 拒绝无 roots SD）。participant/anchor helper 在 Centralized 生成 fresh
nonce，但只解析返回记录。无 roots 的 `verify_sd_presentation` 仅用于 Mock 或被 Centralized
拒绝；无 roots 的 `check_credential_status` 是原始旧版（§7.3）。基于信任根的 SD 验证从不
调用这些 helper。无签名的发现读取同样不得用于 issuer、service、VC 验收或任何其他授权决策。

### 4.5 Person Provider Registry 证据

`PersonProviderRecord` 是 chain-owner 的 Provider 发现记录，包含 `provider_id`、`display_name`、
`service_id`、`verification_method`、`assurance`（列表）、`auth_endpoint`、可选
`auth_metadata`、`state`（`active`、`suspended`、`revoked`）、`is_default`（线上字段
`default`）、`revision`、`valid_from`、`valid_until`（null 表示无到期）、`created_at` 与
`updated_at`。它只携带 Provider 元数据：不含 PersonID、地址、PersonIdentityCredential 或
Person profile。`is_active_at(now)` 仅在 `state == Active` 且有效性窗口包含 `now` 时为真
（边界含等号；`None` 表示无到期）。

`ChainSdk` 的发现读取为 `person_providers()`（`GET /person-providers`，并在本地按
`is_active_at` 再次过滤）、`person_provider(provider_id)`（任意状态；缺失 →
`PersonProviderNotFound`）与 `default_person_provider()`（无 active default 时 `Ok(None)`）。
它们是无签名发现读取，永不是授权输入。`provider_id` 形状校验为
`validate_person_provider_id`：规范裸 did:web ServiceID，或 1–128 个 ASCII 字母/数字
（中间可有 `.`、`_`、`-`）；`default` 与 `attested` 保留。

原始 attested 读取返回未验证证据：`person_providers_attested(nonce)` →
`AttestedPersonProviderList { providers_json, proof }`、`person_provider_attested(provider_id,
nonce)` → `AttestedPersonProvider { provider_json, proof }`，以及
`default_person_provider_attested(nonce)` → `Option<AttestedPersonProvider>`（无 active default
为 `Ok(None)`）。域为 `PersonProviderListAttestation-v1` 与
`PersonProviderAttestation-v1`，签名输入为 `{domain}\n{nonce}\n{attested_at}\n{json}`。

`verify_attested_person_provider(attested, expected_provider_id: Option<&str>, expected_nonce,
trust_root)` 与 `verify_attested_person_provider_list(attested, expected_nonce, trust_root)`
使用与 §4.3 相同的证明检查（version 1、nonce、signer、±300 秒新鲜度、针对精确 JSON 的
Ed25519），并解析记录/列表；记录 helper 在提供预期 `provider_id` 时还会比对。
`person_providers_with_roots(anchor_proof_roots)`、`person_provider_with_roots(provider_id,
anchor_proof_roots)` 与 `default_person_provider_with_roots(anchor_proof_roots)` 生成 fresh
nonce、要求 `proof.signer` 位于调用方提供的 roots 中，并通过上述 helper 验证。列表变体只返回
本地验证时 active 的记录；`person_provider_with_roots` 返回任意生命周期状态。

Registry 仅用于发现/验证，绝不提供或暗示 Service 信任：`accepted_provider_ids` 与
`minimum_assurance` 仍是 Service 自己的策略（例如 did-sdk `PersonProviderPolicy`），default
标志只是 App 的初始建议。PersonServiceRelationshipVC 与 Person 凭证沿用既有的 `IssuedVc`
anchor 与 VC 验证路径；不新增关系 anchor 类型。

### 4.6 Person 控制传输证据

`PersonControlClient::new(endpoint, trust_root)` 与 `with_trust_roots` 在构造时固定 Ed25519
chain-owner roots。HTTP 客户端禁用重定向，只接受不带 credentials、query 或 fragment 的
http(s) endpoint。每个方法都要求 attested proof signer 属于这些 roots，并调用对应的 did-sdk
验证 helper：

- `get_person_control_state`、`register_person_control_state` 与 `anchor_backup_head` 返回经
  验证的 `PersonControlState`，检查 proof nonce、Person/登记绑定与新鲜度。已有 Person 的登记
  重放成功；Host 被另一个 Person 占用时，chain-owner 返回 409
  `PERSON_CONTROL_HOST_OCCUPIED`，客户端映射为 `InvalidArgument`。
- `submit_recovery_transition` 返回绑定 transition digest 与前一 state 的已验证
  `RecoveryTransitionReceipt`。最后一次已接受转换的精确重放在旧 Host 已被复用后仍幂等。
- `delete_person(&PersonDeletion)` 请求
  `POST /person-control-states/{person_id}/deletions?nonce={body.nonce}`，返回已验证的
  `PersonDeletionReceipt`。它要求 attested proof signer 属于 pinned roots、proof nonce 等于
  已签名删除的 nonce，且回执的 `person_id`、`previous_epoch`、`previous_state_digest` 与
  `deletion_digest` 精确匹配。回执持久保存，验证不施加读取新鲜度窗口。回执的 `host_id` 不在
  已签名删除 body 内，因此需要固定释放 Host 的调用方必须与上次验证的 state 比对。
- 删除的精确重放幂等并返回存储回执；该 Person 的不同删除冲突（409，映射为
  `InvalidArgument`）。tombstoned Person 的读取、恢复、凭证、操作或 head 请求返回 410 Gone
  （HTTP 客户端的通用客户端错误映射将其归为 `InvalidArgument`）。

## 5. Service 身份、role binding 与 ServiceSigner

`ServiceKind` 是 `BaseGateway`、`AdvancedPlatform` 或 `ChainOwner`（snake_case；
`scope_kind()` 为 `system`、`platform`、`chain_owner`）。`ServiceRole` 是 `Service` 或
`Issuer`，分别映射到 DID 文档关系 `authentication` 或 `assertionMethod`。`service` 的
`scope` 为 `None`，`issuer` 的为非空业务 scope。多个 active `ServiceRoleBinding` 可在密钥
轮换期间共享同一个 role/scope；它们以完整的 `verification_method` DID URL 区分。不会为
新的 key 复用 method id。

`ServiceIdentity` 包含 `service_id`、可选的 `service_name`、`service_kind`、`role_bindings`
与 `state`（`Active`、`Suspended`、`Revoked`）。`ServiceRoleBinding` 包含
`verification_method`、`role`、`scope`、`state`（`Active`、`Revoked`、`Expired`）、
`authority`（SS58）、`epoch`、`valid_from` 与 `valid_until: Option<u64>`。
`active_role_bindings(now)` 只有在 identity 为 active 且每个 binding 在其有效性窗口内为 active
时才返回 binding。

`service_name` 仅是可选展示元数据。`validate_service_name` 要求 1–128 个已去除首尾空白的
字符且不含控制字符；该名称永不是身份、签名或授权输入。`validate_service_id` 要求规范的
裸 `did:web` DID（无 fragment 或 query）；`validate_verification_method` 要求该 service
下带 fragment 的 method；`validate_service_role_scope` 强制 scope 规则。

`ServiceIdentityRegistry` 提供 `service_identity`（发现）、`service_identity_attested`
（原始证据）、`service_host_binding_attested(service_id, host_id, nonce)`（精确 Host 的
原始证据；缺失/inactive → `Ok(None)`）、`verify_delegation(credential, anchor_proof_roots)`
（基于信任根），以及原始旧版 `service_identity_for_verification`（永不是授权）。

`ServiceSigner` 是无状态的。`new(service_id, key_id, verification_method, role, scope)` 校验
ServiceID/method/role/scope 形状并保持可选上下文未设置。调用方必须通过 `with_trust_roots`、
`with_expected_authority`、`with_min_epoch` 与 `with_host_ref` 设置 `trust_roots`、
`expected_authority`、正的 `min_epoch` 与 `host_ref`。每次
`sign(vault, registry, resolver, payload)` 都会：

1. 以 fresh nonce 读取 `service_identity_attested`，要求其 proof signer 位于
   `trust_roots`，并用 `verify_attested_service` 验证；
2. 读取 `service_host_binding_attested(service_id, host_ref.host_id, fresh_nonce)`；
   `Ok(None)` 即失败。要求 proof signer 位于 `trust_roots`，并用
   `verify_attested_service_host_binding` 验证 `ServiceHostBindingAttestation-v1` 证明，
   匹配精确的 `service_id`、`host_id` 与 `host_key_binding_hash`；
3. 解析 live DID 文档，并要求当前时间存在有效的 ServiceIdentity binding 与针对
   `(verification_method, role, scope)` 的文档关系；
4. 要求该 binding 的 `authority` 等于 `expected_authority`、`epoch` 至少为 `min_epoch`，
   然后用 `key_id` 签名并针对已发布 method 验证签名。

缺少 `trust_roots`、`expected_authority`、正的 `min_epoch` 或 `host_ref` 即为
`ConfigError`；不匹配一律 fail closed。检查在每次 sign 时执行；不保留本地 active/inactive
ServiceID 状态。role binding 没有 Host 字段，本身永远不授权 Host：attested Service
HostBinding 才是 live 授权，由 chain-owner 在
`GET /services/{service_id}/host-bindings/{host_id}/attested?nonce=...` 提供。撤销或替换它
会阻止后续签名。

`CentralizedChainSdk::verify_delegation(credential, anchor_proof_roots)` 解析 did-sdk
`ServiceIdentityBinding`（`credential.service-identity-binding/v2`），验证其 proof，读取
fresh nonce 的 `service_identity_attested`，要求该 proof signer 位于所提供的 roots，用
`verify_attested_service` 验证，并匹配 active role binding 的 method/role/scope 及
authority、epoch 与 validity。不匹配返回 `valid = false` 并带 reason；格式错误的 credential
以及 signer/root 失败一律 fail closed。

## 6. HostLicense v2

`chain_sdk::host_license` 定义由 ServiceID 签发的 `ProviderVc`（非 W3C/native Provider VC）：profile 为
`credential.host-license/v2`（`HOST_LICENSE_V2_PROFILE`），grant profile 为
`credential.host-license-grant/v2`（`HOST_LICENSE_V2_GRANT_PROFILE`），issuer scope 为
`HOST_LICENSE_V2_SCOPE = "mail"`，Host execution-proof purpose 为
`HOST_LICENSE_V2_ISSUE_PURPOSE = "credential.host-license.issue"`。

`HostLicenseV2Claims` 包含 `issuer_service_id`、`issuer_verification_method`、被许可 Host
的字段（`host_id`、`subject_host`、`machine_pubkey`、`hostname`、`admin_email`、
`product_id`）、配额（`max_domains`、`max_addresses`、`max_daily_emails`、`max_attachments`、
`max_attachment_size`、`max_whitelist_entries`、`max_active_boards`）、可选的
`archive_retention_days`、`expires_at`、可选的 `hmac_db_context` / `hmac_code_context`，以及
`issuer_host: HostRef`。`validate` 要求 `host_id == subject_host`、
`issuer_host.host_id == host_id`、非空 HostKeyBinding hash 与非零 `expires_at`。
`signing_input` 是 did-sdk 针对 v2 profile 的规范 provider-claims 签名输入；
`is_active_at(now)` 对 `expires_at` 含等号。

`HostLicenseV2Grant::verify_issuer_signature(identity, document, now)` 校验信封与
`identity.service_id == claims.issuer_service_id`，然后以 `ServiceRole::Issuer`、scope
`mail` 与该 claim 的 `issuer_verification_method` 调用 `verify_service_role_signature`。
ServiceIdentity 必须为 active、该精确 role binding 在 `now` 时 active，且 live DID 文档
必须在 `assertionMethod` 中发布该 method，controller 等于该 ServiceID。issuer 签名必须
在规范 claims 输入上验证通过。

`complete_host_license_v2_grant(licensed_host, grant, identity, document, now)` 验证 grant，
要求 `issuer_host` 与 `host_id` 匹配所提供的 `HostContext`，并在同一 claims 输入上加入
被许可 Host 的 `HostExecutionProof`。`HostLicenseV2` 包含 `profile`、`claims`、
`issuer_signature` 与 `subject_host_proof`。

`HostLicenseV2::verify_with_context(identity, document, expected_host, now)` 检查 profile 与
claims，重复 grant 的 issuer 签名检查，要求 license 在 `now` 时 active，在提供时检查
`expected_host`，并用 did-sdk `verify_issuer_host_proof` 与 purpose
`HOST_LICENSE_V2_ISSUE_PURPOSE` 验证 Host 证明。它不获取也不验证 chain-owner attestation、
roots 或 Host currentness：调用方必须自行提供经 chain-owner attest、并已针对 Host 信任根
验证的 `ServiceIdentity`，加上 live DID 文档，并遵守自己的 currentness 策略。只接受 v2
profile。

HostKeyAgreement binding 与加密交付信封（`host.license-delivery/v1`）位于 did-sdk host
模块：`HostKeyAgreementBinding`、`HostContext::host_key_agreement_binding`、
`HostContext::open_host_license_delivery` 与 `seal_host_license_delivery`。其格式与验证见
did-sdk 契约。它们把交付绑定到被许可的 HostID 与 HostKeyBinding，并不改变许可证类型。

## 7. 选择性披露与凭证状态

SD 是 `SelectiveDisclosure` 超 trait：`issue_sd_credential`、`verify_sd_presentation` 与
`verify_sd_presentation_with_roots(presentation, expected, anchor_proof_roots)`。did-sdk 拥有
VC/VP 结构、盐、披露哈希、签名输入（`IssuedVc-v1`、`VP-SD-v1`）与证明验证规则；chain-sdk
提供 issuer signer、anchor provider、确认策略与链上检查。

### 7.1 签发

`issue_sd_credential` 要求 `Issuer`、`vc_wallet` 与 `issuer_signing`。issuer 是
`participant_did()`。`anchor_type` 必须为 `IssuedVc`；至少需要一个可披露 claim；`id`、
`_sd` 和 `_sd_alg` 不能被 claim；一个 claim 不能同时是 mandatory 与 disclosable。有效
idempotency key 来自 `SdIssueRequest.idempotency_key` 或
`anchor_options.idempotency_key`（若两者都有则必须相等）；否则 chain-sdk 生成一个并总是
放入 `AnchorIntent`。did-sdk 构建 VC body 与 anchor payload hash，在任何 anchor 写入
**之前**询问 host 确认 handler，然后创建 anchor 并签名。缺少 handler 以
`ConfirmationUnavailable` 失败。若 anchor 创建后签发失败，chain-sdk 撤销已知 anchor；
取消/panic 由撤销 guard 处理。

### 7.2 基于信任根的验证

`verify_sd_presentation_with_roots` 是 Centralized 上唯一可安全用于授权的 SD 验证入口。
它要求 `vc_wallet` 与 `did_resolution`。无 roots 的 `verify_sd_presentation` 仅用于受信任
Mock 路径；Centralized 返回 `ConfigError`。

1. Challenge 与 domain 必须等于 `SdExpected`（否则 `Unauthorized`）。presentation 需要
   disclosures（`DisclosureMissing`）、holder proof、至少一个 credential，且最多 8 个
   credential（`InvalidArgument`）。
2. did-sdk 验证 holder proof、challenge、VC proofs、disclosure digests 与 `_sd_alg`；否定
   结果变为 `VerificationFailed(reason)`。每个 `credentialSubject.id` 必须等于 presentation
   holder。
3. 对每个 credential，顶层 `anchor_id` 是必需的（`DisclosureMissing`）。基于信任根的路径
   以 fresh nonce 读取 `get_anchor_attested_evidence`，并用 did-sdk `AnchorVerifier`
   （`IssuedVcClaimVerifier`）针对 roots 验证 AnchorProof。随后共享生命周期/binding 检查
   拒绝 revoked/expired anchor，并要求 `IssuedVc`、issuer 匹配且 payload hash 匹配。
4. issuer participant 通过 fresh nonce 的 `get_participant_by_did_attested` 读取；其 proof
   signer 必须位于 roots 中，并用 `verify_attested_participant` 验证。它必须存在、处于
   active、满足 `controller_did == credential.issuer`，且 chain role 为 `Issuer` 或
   `ChainOwner`。
5. 若存在 `credentialStatus`，roots 路径调用 `check_credential_status_with_roots`。限制为
   每个 credential 8 个 status 条目、每个 presentation 32 个 status anchor。`Revoked` 或
   `Unknown` 使验证以 `InvalidArgument` 失败；proof 失败为 `AttestationInvalid`，缺失的
   status anchor 会传播 `AnchorNotFound`。fact anchor 的 payload hash 永不与 VC hash 比较。
6. 成功返回 `SdVerificationReport`（`verified = true`、首个 `anchor_id`、聚合 `disclosed`、
   `undisclosed_count`、各 credential 的 anchor id 与 disclosures）。失败是错误，而不是
   `verified = false` 的报告。

顶层 `anchor_id` 缺失的 credential 不属于此 SD profile。Mock 路径通过原始旧版 helper 读取
受信任进程内记录并使用无 roots 的 status 方法；这是显式的受信任测试例外，不是生产验证。

### 7.3 凭证状态

`check_credential_status_with_roots(vc, anchor_proof_roots)` 是基于信任根的默认方法。对每个
`credentialStatus.anchorId`，它读取 fresh 的 `get_anchor_attested_evidence`，用 did-sdk
`AnchorProofV1Verifier` 针对 roots 验证 AnchorProof，并应用：无 `credentialStatus` →
`Ok(None)`；无可解析 `anchorId` 或超过 8 项 → `Some(Unknown)`；revoked anchor →
`Some(Revoked)`；expired anchor 或 issuer 不同于 VC issuer → `Unknown`；proof/parse 失败为
`AttestationInvalid`；传输错误传播；在 roots 路径中缺失 anchor 为 `AnchorNotFound`。

`check_credential_status(vc)` 是无 roots 旧版：Centralized 读取 `get_anchor_for_verification`
而不做证明验证（不是授权）；Mock 使用受信任状态。Mock 在 roots status 方法背后没有
attested 证据路径，因此可解析的 status anchor 在那里返回 `Unsupported`（无 status 仍为
`None`；不可解析 status 为 `Unknown`）。两个方法都只解析 fact anchor，且从不执行顶层
`IssuedVc` anchor 检查。

## 8. 配置、错误与符合性

### 8.1 配置

配置分组在 `[chain_sdk]` 下：`mode`（`mock` | `centralized`）、`role`（`verifier` |
`issuer`）、`participant_id`、`cache_ttl_secs`，以及保留且无运行时效果的
`chain_endpoint`、`require_finalized_node` 与 `valid_until_refresh_window_secs`。
`[chain_sdk.key_vault]` 包含 `scheme`（`file-keystore` | `memory-keystore`）、`path`、
`password_env`、`password_file`、`allow_auto_generate_password`，以及 `keys.operator`
（`chain-account/<SS58>`，sr25519）/ `keys.participant_did`（`participant-did/...` 或
`issuer-did/...`，ed25519）。其他 section 为 `[chain_sdk.participant]` `controller_did`、
`[chain_sdk.did]` `vc_storage_path`、`[chain_sdk.mock]` `state_path`、
`[chain_sdk.capabilities]` `did_resolution`/`vc_wallet`/`issuer_signing`，以及
`[chain_sdk.centralized]` `endpoint`。

默认值为 `mode = "mock"`、`role = "verifier"`、`participant_id = 0`、
`cache_ttl_secs = 300`，所有能力开关为 `true`；优先级为显式 `ConfigOverrides` > 环境变量 >
TOML > 默认值。构建 SDK 时 `participant.controller_did` 必须非空。没有信任根配置：
roots 总是调用方从 Host 签名文档中得到并传入的 `AnchorProofRoots`。

`CHAIN_SDK_HOME`、`CHAIN_SDK_CONFIG_FILE`、`CHAIN_SDK_MODE`、`CHAIN_SDK_ROLE`、
`CHAIN_SDK_PARTICIPANT_ID`、`CHAIN_SDK_CONTROLLER_DID`、`CHAIN_SDK_KEYVAULT_SCHEME`、
`CHAIN_SDK_KEYVAULT_PATH`、`CHAIN_SDK_KEYVAULT_PASSWORD_FILE`、`CHAIN_SDK_OPERATOR_KEY_ID`、
`CHAIN_SDK_PARTICIPANT_DID_KEY_ID`、`CHAIN_SDK_VC_WALLET`、`CHAIN_SDK_DID_RESOLUTION`、
`CHAIN_SDK_ISSUER_SIGNING`、`CHAIN_SDK_CENTRALIZED_ENDPOINT`、`CHAIN_SDK_CHAIN_ENDPOINT`、
`CHAIN_SDK_REQUIRE_FINALIZED`、`CHAIN_SDK_CACHE_TTL_SECS`、`CHAIN_SDK_DID_VC_STORAGE_PATH` 与
`CHAIN_SDK_MOCK_STATE_PATH` 镜像配置；`key_vault.password_env` 指定密码变量（默认
`CHAIN_KEYSTORE_PASSWORD`）。Centralized 要求 `https`，环回 `http` 除外；Issuer 配置会
做 key id 前缀校验。file-keystore 密钥按如下顺序解析：显式密码、指定环境变量、密码文件或
自动生成；scheme 为 `file-keystore` / `memory-keystore`。

`ChainDidWebResolver` 有 10 秒超时，禁用重定向与环境变量代理，拒绝 localhost/private/
non-global host，响应体限制为 1 MiB，检查文档 id，对传输层 fetch 失败最多重试 3 次，并缓存
60 秒（最多 256 项；`with_cache_ttl(Duration::ZERO)` 禁用缓存）。Centralized 写认证、
错误体与线协议语义由 Centralized Chain Service Contract 定义；chain-sdk 用
`chain-account/` 密钥签名 `ChainOwnerRequest-v2` 规范信封。构建使用 Rust 1.88、edition
2024；did-sdk 0.8.0 由 Cargo.lock 固定。可选的 `development-chain-owner-roots` 与
`test-host-provider` feature 转发 did-sdk fixture/注入的 Host provider，仅用于测试。

### 8.2 错误

`ChainSdkError` 分组：anchor（`AnchorNotFound`、`AnchorTypeNotRegistered`、`AnchorPermanent`、
`AnchorRevoked`、`AnchorExpired`、`AnchorPayloadMismatch`）；participant
（`ParticipantNotFound`、`ParticipantDidNotFound`、`ParticipantInactive`）；access
（`Unauthorized`、`KeyNamespaceViolation`、`SignerUnavailable`）；transport/configuration
（`ChainUnavailable`、`NetworkError`、`ConfigError`、`Unsupported`）；input/signing
（`InvalidArgument`、`SigningFailed`、`UserRejected`、`ConfirmationUnavailable`、`Timeout`）；
SD（`DisclosureHashMismatch`、`DisclosureDuplicate`、`DisclosureAmbiguous`、
`DisclosureMissing`、`SdAlgUnsupported`）；verification
（`VerificationFailed(VerificationReason)`）；attestation（`AttestationInvalid`）；service
identity（`ServiceIdentityNotFound`、`ServiceIdentityBindingInvalid`）；Person Provider Registry
（`PersonProviderNotFound`）；Host identity（`HostIdentityNotFound`、`HostIdentityInvalid`、
`HostIdentityConflict`、
`HostIdentityAuthorityRejected`）。

共享 anchor 验证错误映射如下：proof 失败 → `AttestationInvalid`，生命周期 →
`AnchorRevoked`/`AnchorExpired`，hash 不匹配 → `AnchorPayloadMismatch`，type/issuer/
anchor-id/credential 失败 → `InvalidArgument`，缺少顶层 anchor id → `DisclosureMissing`。
did-sdk 的 `verified = false` 结果暴露为 `VerificationFailed(reason)`（原因缺省时为
`CredentialInvalid`）。

`KeyVaultError` 映射：`UserRejected` 1:1；`NamespaceViolation` → `KeyNamespaceViolation`；
`KeyNotFound`、`InvalidPassword` 与 `Locked` → `SignerUnavailable`；`SigningFailed`、
`AgreementFailed`、`DecryptionFailed` 与 `DerivationFailed` → `SigningFailed`；`IoError` →
`ChainUnavailable`；`KeyAlreadyExists`、`InvalidKeyFormat`、`SerializationError`、
`Unsupported` 与 `AlgorithmMismatch` → `InvalidArgument`。

### 8.3 安全与符合性

- 密钥保留在 `keyvault-core` 中；namespace 检查先于 vault 调用，role gate 先于后端工作。
  Centralized 写入绑定 operation、path、timestamp、nonce 与规范 body；`canonical_json` 是
  公开的并拒绝浮点数。
- 验证需要调用方提供 roots，且 signer 位于这些 roots 中。缺失 roots、signer 不在 roots 中、
  nonce/claim 不匹配、stale/forged/malformed 证据与缺失记录一律 fail closed。原始 attested
  读取与发现读取永不是授权输入。role binding 单独永远不授权 Host；`ServiceSigner` 在每次
  sign 时检查其精确 HostRef 的 live attested Service HostBinding。
- Mock 仅是受信任测试/诊断后端：它有原始 attestation 缺口，忽略 anchor idempotency key，
  并提供状态/故障注入。它不是生产验证权威。SD/VC 证明规则属于 did-sdk；chain-sdk 从不
  削弱它们，并增加 issuer-participant、service 与 credential-status 策略。隐私仍受 did-sdk
  的披露设计约束（固定的 `_sd` hash、不可撤销披露、无 BBS+）。
- 符合性由仓库测试覆盖：Mock/Centralized 一致性、role 与 capability 门禁、key namespace
  与 vault 注入、Mock 共享状态、SD 签发/基于信任根的验证、credential-status 验证、
  attested 证据验证、service 身份与 HostBinding、Person Provider Registry 发现/attestation、
  HostLicense v2，以及 did-sdk hash 对齐。对公共 trait、data types、错误、配置键/环境变量、
  canonical JSON、attested 证据格式、role/capability 门禁、HostLicense v2 profile 或
  trust-root 策略的修改，必须同步更新本契约、实现与测试。
