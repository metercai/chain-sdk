# chain-sdk

服务端 Rust SDK（`Mock` / `Centralized` 两后端 × `Verifier` / `Issuer` 两角色）：
**did-sdk 0.8 的服务侧超集**。在 did-sdk 的 DID 方法/VC 钱包/SD/校验之上，增加 `did:web`、
参与方/发行方签名、服务侧 VC 签发编排、锚定读写、链上 DID 解析、断言签名与事件订阅。

> **当前状态：chain-sdk `0.8.0`（did-sdk `0.8.0` 统一 store / HostRuntime / AnchorVerifier / ServiceID did:web role_bindings / EmailBinding v2）。**
> Mock 和 Centralized 是已实现后端；Substrate `Chain` 后端不在本版本中（保留配置字段）。
>
> **Phase 1 新增（Person Provider Registry 只读）：** `person_providers` / `person_provider` /
> `default_person_provider` 及 `*_attested` 原始 nonce 证据、`*_with_roots` fresh-nonce /
> AnchorProof 验证读取（仅 `Centralized`）。只登记 Provider 元数据，不含 Person 数据，也不
> 定义 Service 信任策略：`accepted_provider_ids` / `minimum_assurance` 由调用方决定。
>
> **0.4.0 breaking changes:** 写请求使用 v2 签名（method/path/query/op/timestamp/nonce/canonical body）；所有 controller 变更要求 new-controller proof；`authorized_domains` 仅 root 可更新；service-scoped 锚（EmailBinding/KeyEncryption/DomainControl）强制 `service_id`；host-profile VC 签发在创建 anchor 前确认 anchor intent；participant/service 验证消费 CS-2 attested 读取。不保留旧 did-sdk/chain-sdk 兼容层或旧写请求签名。
> **0.5.1 patch:** `examples/mini_cli.rs` 的 service bootstrap 改用 chain-owner request-auth v2；库 API 无变化。
> **0.7.0:** ServiceID did:web role bindings、Host trust-roots 与 AnchorVerifier、统一 DidStore/HostRuntime、EmailBinding v2/X25519；移除 KeyEncryption/旧 ServiceDID 本地身份 API。
> **0.6.0:** host-grounded anchor 证据、HostBinding/retired anchor 错误、AuthorityDelegation v2 / ServiceIdentityBinding v1 支持、`mini_cli register-service-dids-remote`。
>
> **0.5.0 breaking changes:** ServiceDID/IssuerDID self identity 的 `self_id` 改为稳定 ServiceID，`active_did` 可轮换；`LocalServiceIdentity`/`ServiceIdentityManager` 的本地生成、轮换、显式 key adoption API 使用 stable ServiceID，移除 `adopt_existing_keys`。不保留 ID=DID 本地状态兼容。
> 直接升级：不保留旧 did-sdk/chain-sdk 兼容层；SD 使用 did-sdk SD v2（`sha-256-v2`）。
>
> - 契约与实现：[`docs/ChainSdk-Interface-Contract.md`](docs/ChainSdk-Interface-Contract.md)（唯一规范文档）
> - 本地门禁：完整测试通过；`cargo fmt --check`、`cargo clippy -D warnings` 干净
> - CI：`ci` / `rust-musl` / `consistency` / `roles` 四个 workflow 全绿
> - did-sdk contract: [DidSdk Interface Contract](https://github.com/metercai/did-sdk/blob/main/docs/DidSdk-Interface-Contract.md)
> - 依赖：`did-sdk` 是唯一外部基础 SDK 依赖；`keyvault-core` 是 did-sdk 内部模块，
>   经 `did_sdk::keyvault_core` 使用，不单独声明依赖。
>   `Disclosure` / `verify_vp` / `VP-SD-v1` 对齐，VC 哈希复用 did-sdk 公开 API

| 项目 | 内容 |
|---|---|
| 仓库 | [`metercai/chain-sdk`](https://github.com/metercai/chain-sdk)（`main` 已推送，4 个 workflow 全绿） |
| 语言 | Rust 1.88.0（`edition 2024`，`resolver = "3"`） |
| 依赖 | `did-sdk` 是外部基础 SDK；`keyvault-core` 是其内部模块，通过 `did_sdk::keyvault_core` 使用 |
| 跨平台 | 四目标矩阵，统一由 GitHub Actions runner 编译 |
| 绑定 | **不提供** Python / Node / WASM 绑定 |

---

## 1. 职责边界

```text
chain-owner-sdk（治理：注册参与方 / 注册锚定类型 / 委托锚定提交）
        │ 依赖
        ▼
chain-sdk（本仓库：did-sdk 服务侧超集；锚定读、锚定写、参与方查询、DID 解析、断言签名；anchor 验证委托 did-sdk）
        │ 依赖
        └── did-sdk（DID 方法 + VC 钱包 + anchor 证据验证；无链上查询、无 subxt）
              └── keyvault-core（KeyVault trait / FileKeystore / MemoryKeystore）
```

- **锚定获取/查询在本 crate，验证在 did-sdk**：`get_anchor` / `list_anchors_by_subject` 是验证方核对
  锚定状态的入口；`did-sdk` 不提供链上查询，但提供宿主传入 anchor 证据的 G8/记录/VC 绑定
  验证与多 root、按 source 绑定的 trust store。chain-sdk 只做薄适配和错误映射。
- **VC 钱包/SD/anchor 验证不重复实现**：VC 钱包/credential store、VC/VP 校验、SD v2 body/
  哈希、issuer proof 和 anchor 证据验证由 did-sdk 基础 SDK 提供；chain-sdk 只做 issuer
  signer/anchor/credentialStatus 编排、读路径和链侧策略。宿主通过 `chain_sdk::did_sdk`
  使用 did-sdk 的 VC 钱包与 anchor 验证接口。
- **治理接口不在本 crate**：`register_participant` / `deactivate_participant` /
  `update_operator` / `register_anchor_type` / `submit_delegated_anchor` 属于
  `chain-owner-sdk`（S18）。CI 用 `grep` 断言。
- **不提供 Python / Node / WASM 绑定**；若未来需要，作为独立仓库。

---

## 2. 角色模型：`Verifier ⊂ Issuer`

`chain-sdk` 只暴露两种**配置角色**（`SdkRole`）：

| 角色 | 能力 | 密钥 |
|---|---|---|
| `Verifier` | 只读：锚定、参与方、DID、事件 | **不加载** `KeyVault` |
| `Issuer` | Verifier 全部读能力 + 锚定写 + 自身管理写 + 断言签名 | 加载 `chain-account/` + `participant-did/` |

- **线性包含**：`Verifier ⊂ Issuer`；不存在“纯 Issuer 不能验证”的情况。
- **不保留 `role = "app"` 旧别名**：M1/M2 未生产，M3 只接受 `verifier`/`issuer`。
- **`ChainRole` 与 `SdkRole` 是两个概念**：
  - `ChainRole`（`Verifier` / `Issuer` / `ChainOwner`）是**链上注册表字段**，
    由链主治理分配，决定链上能力边界；
  - `SdkRole` 是 **SDK 实例化配置**，决定本进程加载哪些密钥与能力。

### 两后端 × 两角色

| 模式 \ 角色 | `Verifier` | `Issuer` |
|---|---|---|
| `Mock` | 内存读；无 `KeyVault`；断言签名返回 `SignerUnavailable` | 内存读写；两类密钥 |
| `Centralized` | HTTP 只读；无 `KeyVault` | HTTP 读写；链账户签名 + did:web 断言签名 |
| `Chain` | 本版本未实现；配置字段保留 | 本版本未实现；配置字段保留 |

**越权行为（两后端一致）**：

| 调用 | Verifier | Issuer |
|---|---|---|
| 写方法（`create_anchor` 等） | `Unauthorized` | 允许（Chain 未实现时 `Unsupported`） |
| `update_*` 修改他人 | `Unauthorized` | `Unauthorized`（S19） |
| `sign_participant_assertion` | `SignerUnavailable` | 允许 |

---

## 3. 两类服务端密钥与 namespace 隔离（S14）

| namespace | 算法 | 用途 | 唯一入口 |
|---|---|---|---|
| `chain-account/` | sr25519 | extrinsic 签名、HTTP 写请求体签名 | `keys::sign_extrinsic` |
| `participant-did/` | ed25519 | 参与方 `did:web` 断言签名 | `keys::sign_participant_assertion_inner` |

- 两个函数是**唯一入口**，返回类型不同（`Sr25519Signature` vs `Ed25519Signature`），
  类型级不可互换；
- 入口处强制校验 `KeyId` 前缀，不匹配返回
  `ChainSdkError::KeyNamespaceViolation`；
- `keyvault-core` 自身也校验 namespace + algorithm，两层防护。

**密钥 provisioning**：`keyvault-core` 的 `generate(namespace, algorithm)` 会按公钥
生成 `KeyId`（sr25519 为 `chain-account/<SS58>`，ed25519 为
`participant-did/did_key_<multibase>`）。配置中的 `operator` / `participant_did`
必须指向**已存在**的 `KeyId`；`chain-sdk` 不会静默创建身份密钥。

---

## 4. 参与方身份三段式硬绑定（S15）

`ParticipantRecord`：

```text
controller_did（did:web，身份根） ↔ participant_id（链上主键） ↔ operator（SS58 链账户）
```

- Mock/Centralized 维护 `did_participant` 与 `account_participant` 双向索引；
- `get_participant_by_did` 先查 DID 索引，再取记录；
- `update_controller_did` 同步维护双向索引。

### 委托锚定语义（S16）

`AnchorRecord` 三字段分离：

| 字段 | 语义 |
|---|---|
| `issuer_did` | **语义签发者 = 信任链根**（委托锚定时为被代理方） |
| `submitter_id` | 实际提交者（治理审计） |
| `delegated_by_did` | 委托锚定的代理方（透明审计） |

`chain-sdk` 的 `create_anchor` 由 Issuer 自身提交：`issuer_did = controller_did`、
`delegated_by_did = None`。委托锚定由 `chain-owner-sdk.submit_delegated_anchor`
提交，本 crate 只读。

### `business_types` 不参与鉴权（S20）

权限判定只依赖 `chain_role` + `authorized_domains`；`role_gate.rs` 不读取
`business_types`。

---

## 5. 按角色装配能力（S17）

| 能力 | Verifier | Issuer | 配置项 |
|---|---|---|---|
| `did-resolution` | 是 | 是 | `capabilities.did_resolution` |
| `vc-wallet` / SD / VC verification | 继承 did-sdk，可运行时开关 | 继承 did-sdk，可运行时开关 | `capabilities.vc_wallet`（默认 `true`；`false` 时服务 VC/SD 路径返回 `Unsupported`） |
| `issuer-signing` | **否** | **是** | `capabilities.issuer_signing`（默认 `true`；Verifier 强制 `false`；`false` 时断言签名返回 `SignerUnavailable`） |
| `KeyVault` | 不加载 | 加载两类密钥 | — |
| 写操作 | 无 | 锚定写 + 自身管理写 + 断言签名 | — |

chain-sdk 嵌入**单一的 did-sdk 基础 SDK**，不再使用 `did-sdk<Client>/<Server>` 模式。
服务侧的 `did:web`、参与方签名私钥和 anchor/status 编排由 chain-sdk 自己持有和实现；
VC body、SD v2 和 issuer proof 机制由 did-sdk 提供。参与方签名私钥只在 `chain-sdk` 侧，
经 namespace 校验后使用（S14/S17）。

---

## 6. 配置与环境变量

优先级：**显式 `ConfigOverrides` > 环境变量 > TOML 文件 > 内置默认值**。
密码单独一条链（仅 `role = "issuer"` 时解析）：
`CHAIN_KEYSTORE_PASSWORD` → `password_file` → `allow_auto_generate_password`
自动生成 → 报错。

| 环境变量 | 覆盖项 |
|---|---|
| `CHAIN_SDK_HOME` / `CHAIN_SDK_CONFIG_FILE` | 根目录 / 配置路径 |
| `CHAIN_SDK_MODE` | `mock` / `centralized` |
| `CHAIN_SDK_ROLE` | `verifier` / `issuer`（不保留 `app` 别名） |
| `CHAIN_SDK_PARTICIPANT_ID` | `participant_id` |
| `CHAIN_SDK_CONTROLLER_DID` | `participant.controller_did` |
| `CHAIN_KEYSTORE_PASSWORD` | 密钥库密码（仅 Issuer） |
| `CHAIN_SDK_KEYVAULT_SCHEME` / `_PATH` / `_PASSWORD_FILE` | KeyVault 配置 |
| `CHAIN_SDK_OPERATOR_KEY_ID` / `_PARTICIPANT_DID_KEY_ID` | 两类密钥的 `KeyId` |
| `CHAIN_SDK_VC_WALLET` / `_DID_RESOLUTION` / `_ISSUER_SIGNING` | 能力开关 |
| `CHAIN_SDK_ATTESTATION_TRUST_ROOT` | G8 验证信任根（Centralized 验证需要） |
| `CHAIN_SDK_CENTRALIZED_ENDPOINT` | 端点（`_CHAIN_ENDPOINT` 为保留项） |
| `CHAIN_SDK_REQUIRE_FINALIZED` / `_CACHE_TTL_SECS` | 行为 |
| `CHAIN_SDK_DID_VC_STORAGE_PATH` | `did-sdk` 的 VC 存储目录 |

完整样例见 [`configs/chain-sdk.toml.example`](configs/chain-sdk.toml.example)。
模式切换（`CHAIN_SDK_MODE`）需要重启进程。

> **注意**：did-sdk 基础 SDK 构造时会创建 VC 存储目录（`vc_storage_path`）及其
> `.vc_password` / `.vc_meta` 文件是在首次 VC 操作时才惰性创建的；构造 `DidSdk` 本身不创建。
> 这是 `did-sdk` 0.5 的 lazy VC store 行为。
> 存储初始化行为，`chain-sdk` 不读写这些文件。

---

### 6.3 宿主集成 API（v0.1.1）

供 `chain-owner-sdk` 等宿主复用同一份密钥库与 Mock 状态；M3 按新接口直接改写，不保留旧构造兼容。

| API | 用途 |
|---|---|
| `build_key_vault(&cfg)` | 按配置只打开一次 `KeyVault` |
| `build_chain_sdk_with_vault(&cfg, vault)` | 用注入的 vault 构造 `Arc<dyn ChainSdk>` |
| `build_{mock,centralized}_*_with_vault` | 具体后端变体 |
| `MockStateHandle::{new,snapshot,update}` | 共享 `Arc<RwLock<MockState>>` |
| `MockChainSdk::{state_handle,persist}` | 取得共享句柄 / 显式持久化 |
| `build_mock_chain_sdk_with_state_handle[_and_vault]` | 共享状态的 Mock 构造 |
| `canonical_json(&value)` | 公开的 canonical JSON（服务端逐字节验签） |

约束：

- vault 注入要求 `role = Issuer`，`Verifier + vault` 返回 `ConfigError`；
- 注入模式下 `key_vault.keys` 仍决定 `KeyId`，`scheme/path/password_file` 不再用于打开存储；
- 通过 `MockStateHandle` 做外部写不会自动发事件，宿主需显式 `persist()`；
- Centralized 写错误体按 `{code, message, request_id, details?}` 解析（16 KiB 上限），
  409 + `ANCHOR_PERMANENT` / `ANCHOR_REVOKED` 分别映射到对应错误变体；
- 线协议签名夹具见 [`tests/fixtures/centralized_wire.json`](tests/fixtures/centralized_wire.json)。

---

## 7. 平台支持与 musl 静态链接

| 目标 | Runner | 产物要求 |
|---|---|---|
| `x86_64-unknown-linux-musl` | `ubuntu-latest` | **完全静态**（`file` / `ldd` 断言） |
| `aarch64-unknown-linux-musl` | `ubuntu-latest` | **完全静态** |
| `aarch64-apple-darwin` | `macos-15` | 原生 |
| `x86_64-pc-windows-msvc` | `windows-latest` | 原生 |

- **跨平台编译只在 GitHub Actions runner 执行**（本地不做交叉编译）；
- TLS 统一 `rustls`（纯 Rust）：`reqwest(rustls-tls)` +
  `tokio-tungstenite(rustls-tls-webpki-roots)`；
- 禁止 `native-tls` / `openssl` / 未 bundled 的 `-sys` 依赖；
- `ring` 是 `rustls` 的传递依赖（纯 Rust + 汇编，无系统库），被接受；
- 本版本不包含 `subxt`/Chain 后端；`did-sdk` 依赖树中也不出现 `subxt`。

---

## 8. 快速开始

```bash
# 工具链：rust-toolchain.toml 固定 1.88.0
cargo check --locked --all-targets --all-features
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
cargo run --locked --example mini_cli
```

> **沙箱环境提示**（本机）：`~/.cargo` 与 `~/.rustup` 不可写时，使用仓库内
> gitignored 的 `.cargo-home` / `.rustup` 与 `.cargo/config.toml`（Tuna 稀疏镜像、
> `git-fetch-with-cli`）。普通开发机与 CI 无需这些文件。

---

## 9. 仓库结构

```text
chain-sdk/
├── Cargo.toml / rust-toolchain.toml / .gitignore / README.md / LICENSE
├── src/
│   ├── lib.rs            # ChainSdk trait + SdkCore
│   ├── config.rs         # 配置解析（TOML / env / overrides / 密码链）
│   ├── types.rs          # 数据模型
│   ├── error.rs          # ChainSdkError + map_vault_err
│   ├── events.rs         # 回调表 / EventData / Unsubscribe
│   ├── keys.rs           # 两类密钥 + namespace 唯一入口
│   ├── role_gate.rs      # ensure_issuer / ensure_self / ensure_signer
│   ├── did_adapter.rs    # DidPort（did-sdk 0.5 base/服务侧超集适配）
│   ├── canonical.rs      # 公开 canonical JSON（写请求签名）
│   ├── mock.rs           # Mock 后端 + MockStateHandle
│   ├── centralized.rs    # Centralized 后端（HTTP + WS + TTL）
│   └── sd.rs             # 选择性披露签发/验证
├── examples/mini_cli.rs
├── tests/                # 22 个验收测试文件 + fixtures
├── configs/chain-sdk.toml.example
├── scripts/{build-rust-musl,run-consistency,verify-roles}.sh
├── .github/workflows/{ci,rust-musl,consistency,roles}.yml
├── metadata/README.md    # 为何不提交 identity_chain.scale
└── docs/
    └── ChainSdk-Interface-Contract.md   # 唯一规范文档（英文）
```

---

## 10. VC 选择性披露（盐化哈希）

选择性披露在**不修改链上锚定原语**的前提下实现：链上仍然只存 VC 整体哈希。

| 产物 | 内容 |
|---|---|
| VC | `did_sdk::VerifiableCredential`，`credentialSubject._sd` + `_sd_alg`，锚定 id 在 `anchor_id` |
| Disclosures | `did_sdk::Disclosure { salt, name, value }`，与 VC 一并交付持有者 |
| VP | `did_sdk::VerifiablePresentation`，`disclosures: Some([...])` + holder proof |
| 锚定 | `payload_hash` 覆盖去掉 `proof` / `anchor_id` 的 VC，生命周期语义不变 |

- **Issuer**（本仓库）：提供 issuer signer、anchor provider 与 host `RequestHandler`，
  调用 did-sdk `issue_service_vc` 完成 SD v2 body、proof 和锚定；拒绝/超时/取消时补偿撤销锚定；
- **Verifier**（本仓库）：复用 did-sdk 0.5 `verify_vp`（holder/VC/Disclosure），
  再检查 holder=subject、锚定 `revoked` / `valid_until` / `payload_hash`、IssuedVc 类型、
  issuer 注册与 `credentialStatus`；
- **持有者**（did-sdk 0.5）：`store_vc_with_disclosures`、`build_vp_selective` 构造
  `VP-SD-v1` 出示；VC store 以内容哈希为 key。

SD v2 哈希公式、字段/类型边界与 `_sd_alg = "sha-256-v2"` 由 did-sdk 所有；chain-sdk 只做
字节一致性测试，不再保留旧 `sd-v1` 公式。
隐私边界（同一 VC 跨出示可关联、验证方合谋拼接不可防）见规格书 §7.7。

## 11. 安全说明

- 私钥永不导出：`KeyVault` 只提供 `sign` / `public_key`；
- 两层 namespace 校验：`chain-sdk::keys` 前缀校验 + `keyvault-core` 内部校验；
- 配置与日志不包含密码、私钥、密文；`SecretString` 使用 redacted `Debug`；
- 写请求体签名 v2 覆盖 `method + path/query + op + timestamp + nonce + canonical JSON`，通过 `x-chain-*` 头传递；canonical 实现已公开
  (`chain_sdk::canonical_json`)，服务端可逐字节复现；
- `UserRejected` 从 `KeyVaultError::UserRejected` 1:1 透传，不做字符串比较；
- 服务 VC 签发在写 anchor 前确认 anchor intent/payload hash；handler 拒绝、缺失或超时
  不产生 anchor。签发请求未带 idempotency key 时生成 32-byte hex 键；Centralized 对
  `NetworkError`/`ChainUnavailable` 使用同一键最多重试到 3 次（仅存在 key 时）。
  重试安全性依赖 chain-owner CO-B 幂等端点，未部署前不得在可能产生重复 anchor 的环境启用重试。
- Centralized 验证路径使用 G8 attested anchor、attested participant 与 attested
  service（fresh random nonce）；未配置 `attestation_trust_root` 时 fail closed。
  participant/service 的无 attestation 读取仅作为 discovery/admin 使用；非 loopback
  的 Centralized 端点必须是 HTTPS。
- SD 验证 profile 限制 8 个 credential、每个 credential 最多 8 个 credentialStatus
  entry（全 VP 合计最多 32 个 status anchor）；读取响应有 16 MiB body cap，anchor cache
  有 1024 条上限。
- `did:web` 解析拒绝 localhost/私网/链路本地/保留地址（含 IPv4-mapped IPv6）及解析到这些
  地址的 DNS 结果，禁用重定向/环境代理并限制 body 大小；成功文档缓存 60s（256 条）。

---

## 12. 文档索引

| 文档 | 说明 |
|---|---|
| [`docs/ChainSdk-Interface-Contract.md`](docs/ChainSdk-Interface-Contract.md) | **唯一规范文档**：契约、后端、选择性披露、配置、验收、状态 |

## 13. 未来扩展

- `keyvault-device` / `keyvault-server` 通过 `keyvault.scheme` 切换，只新增 crate +
  在 `build_key_vault` 加 feature 门控分支；`ChainSdk` trait 与 `SdkRole` 不改动；
- BBS+ 作为选择性披露的并存机制（`_bbs` 字段），不替换当前选择性披露机制；
- 写请求时间戳/nonce（重放保护）与 Mock 外部事件注入在 v0.1.1 中暂缓。

## 14. 许可

Apache-2.0，见 [LICENSE](LICENSE)。
