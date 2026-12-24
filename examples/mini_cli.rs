//! `chain-sdk` 最小命令行工具。
//!
//! ```text
//! mini_cli init-keys <service_id>     # 为稳定 ServiceID 生成 ServiceDID/IssuerDID 等密钥并打印 KeyId
//! mini_cli health                     # health_check
//! mini_cli get-anchor <anchor_id>     # 查询锚定
//! mini_cli create-anchor <type> <payload_hash> [valid_until]
//! mini_cli bootstrap-service <endpoint> <service_id> <issuer_did> <operator_key_id> <host_home>
//! mini_cli register-service <endpoint> <service_id> <operator_key_id> [service_kind]
//! mini_cli register-service-dids <endpoint> <service_id> <issuer_did> <operator_key_id> <host_home>
//! mini_cli enroll-gateway-host <service_id> <host_home> <authority_did>
//! mini_cli register-service-dids-remote <chain_owner> <service_id> <issuer_did> <operator_key_id> <admin_token>
//! ```
//!
//! `enroll-gateway-host` resolves the Gateway chain-sdk actor from `CHAIN_SDK_CONFIG_FILE`
//! (centralized issuer config for the Gateway participant). With chain-owner
//! `[host_bindings].enabled`, use register-service -> enroll-gateway-host ->
//! register-service-dids; `bootstrap-service` remains the combined path for host-bindings-
//! disabled fixtures.
//!
//! 配置解析顺序见 `docs/ChainSdk-Interface-Contract.md` §8；可用
//! `CHAIN_SDK_HOME` / `CHAIN_SDK_CONFIG_FILE` / 环境变量覆盖。

use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use chain_sdk::config::{ChainSdkConfig, ConfigOverrides, build_key_vault, resolve_config};
use chain_sdk::did_sdk::FileSelfIdentityStateStore;
use chain_sdk::did_sdk::host::{
    HostBindingAuthorityVerifier, HostBindingError, HostBindingState, HostContext, HostRuntime,
    accept_principal_host_binding,
};
use chain_sdk::did_sdk::provider::{
    ServiceIdentityBindingAuthoritySigner, ServiceIdentityBindingClaims,
    issue_service_identity_binding,
};
use chain_sdk::did_sdk::{ProviderAuthorityProof, SERVICE_IDENTITY_BINDING_AUTHORITY_SCHEME};
use chain_sdk::{
    AnchorType, LocalServiceIdentity, PrincipalHostBinding, ServiceDidRole, build_chain_sdk,
};
use did_sdk::keyvault_core::{KeyAlgorithm, KeyId, KeyNamespace, KeyVault};
use did_sdk::{DidSdkError, SelfIdentity};
use secrecy::ExposeSecret;
use serde_json::{Value, json};

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_else(|| "health".to_string());
    match command.as_str() {
        "init-keys" => {
            let service_id = args
                .next()
                .ok_or_else(|| "usage: mini_cli init-keys <service_id>".to_string())?;
            init_keys(&service_id).await
        }
        "bootstrap-service" => {
            let endpoint = args.next().ok_or_else(|| {
                "usage: mini_cli bootstrap-service <endpoint> <service_id> <issuer_did> <operator_key_id> <host_home>".to_string()
            })?;
            let service_id = args.next().ok_or_else(|| {
                "usage: mini_cli bootstrap-service <endpoint> <service_id> <issuer_did> <operator_key_id> <host_home>".to_string()
            })?;
            let issuer_did = args.next().ok_or_else(|| {
                "usage: mini_cli bootstrap-service <endpoint> <service_id> <issuer_did> <operator_key_id> <host_home>".to_string()
            })?;
            let operator_key = args.next().ok_or_else(|| {
                "usage: mini_cli bootstrap-service <endpoint> <service_id> <issuer_did> <operator_key_id> <host_home>".to_string()
            })?;
            let host_home = args.next().ok_or_else(|| {
                "usage: mini_cli bootstrap-service <endpoint> <service_id> <issuer_did> <operator_key_id> <host_home>".to_string()
            })?;
            bootstrap_service(
                &endpoint,
                &service_id,
                &issuer_did,
                &operator_key,
                &host_home,
            )
            .await
        }
        "register-service" => {
            let endpoint = args.next().ok_or_else(|| {
                "usage: mini_cli register-service <endpoint> <service_id> <operator_key_id> [service_kind]"
                    .to_string()
            })?;
            let service_id = args.next().ok_or_else(|| {
                "usage: mini_cli register-service <endpoint> <service_id> <operator_key_id> [service_kind]"
                    .to_string()
            })?;
            let operator_key = args.next().ok_or_else(|| {
                "usage: mini_cli register-service <endpoint> <service_id> <operator_key_id> [service_kind]"
                    .to_string()
            })?;
            let service_kind = args.next().unwrap_or_else(|| "base_gateway".to_string());
            register_service_command(&endpoint, &service_id, &operator_key, &service_kind).await
        }
        "register-service-dids" => {
            let endpoint = args.next().ok_or_else(|| {
                "usage: mini_cli register-service-dids <endpoint> <service_id> <issuer_did> <operator_key_id> <host_home>".to_string()
            })?;
            let service_id = args.next().ok_or_else(|| {
                "usage: mini_cli register-service-dids <endpoint> <service_id> <issuer_did> <operator_key_id> <host_home>".to_string()
            })?;
            let issuer_did = args.next().ok_or_else(|| {
                "usage: mini_cli register-service-dids <endpoint> <service_id> <issuer_did> <operator_key_id> <host_home>".to_string()
            })?;
            let operator_key = args.next().ok_or_else(|| {
                "usage: mini_cli register-service-dids <endpoint> <service_id> <issuer_did> <operator_key_id> <host_home>".to_string()
            })?;
            let host_home = args.next().ok_or_else(|| {
                "usage: mini_cli register-service-dids <endpoint> <service_id> <issuer_did> <operator_key_id> <host_home>".to_string()
            })?;
            register_service_dids_command(
                &endpoint,
                &service_id,
                &issuer_did,
                &operator_key,
                &host_home,
            )
            .await
        }
        "register-service-dids-remote" => {
            let chain_owner = args.next().ok_or_else(|| {
                "usage: mini_cli register-service-dids-remote <chain_owner> <service_id> <issuer_did> <operator_key_id> <admin_token>".to_string()
            })?;
            let service_id = args.next().ok_or_else(|| {
                "usage: mini_cli register-service-dids-remote <chain_owner> <service_id> <issuer_did> <operator_key_id> <admin_token>".to_string()
            })?;
            let issuer_did = args.next().ok_or_else(|| {
                "usage: mini_cli register-service-dids-remote <chain_owner> <service_id> <issuer_did> <operator_key_id> <admin_token>".to_string()
            })?;
            let operator_key = args.next().ok_or_else(|| {
                "usage: mini_cli register-service-dids-remote <chain_owner> <service_id> <issuer_did> <operator_key_id> <admin_token>".to_string()
            })?;
            let admin_token = args.next().ok_or_else(|| {
                "usage: mini_cli register-service-dids-remote <chain_owner> <service_id> <issuer_did> <operator_key_id> <admin_token>".to_string()
            })?;
            register_service_dids_remote_command(
                &chain_owner,
                &service_id,
                &issuer_did,
                &operator_key,
                &admin_token,
            )
            .await
        }
        "enroll-gateway-host" => {
            let service_id = args.next().ok_or_else(|| {
                "usage: mini_cli enroll-gateway-host <service_id> <host_home> <authority_did>"
                    .to_string()
            })?;
            let host_home = args.next().ok_or_else(|| {
                "usage: mini_cli enroll-gateway-host <service_id> <host_home> <authority_did>"
                    .to_string()
            })?;
            let authority = args.next().ok_or_else(|| {
                "usage: mini_cli enroll-gateway-host <service_id> <host_home> <authority_did>"
                    .to_string()
            })?;
            enroll_gateway_host(&service_id, &host_home, &authority).await
        }
        "health" => {
            let sdk = sdk()?;
            let health = sdk
                .health_check()
                .await
                .map_err(|error| error.to_string())?;
            print_json(&health)
        }
        "get-anchor" => {
            let anchor_id = args
                .next()
                .ok_or_else(|| "usage: mini_cli get-anchor <anchor_id>".to_string())?;
            let sdk = sdk()?;
            let anchor = sdk
                .get_anchor(&anchor_id)
                .await
                .map_err(|error| error.to_string())?;
            print_json(&anchor)
        }
        "create-anchor" => {
            let anchor_type = args.next().ok_or_else(|| {
                "usage: mini_cli create-anchor <type> <payload_hash> [valid_until]".to_string()
            })?;
            let payload_hash = args.next().ok_or_else(|| {
                "usage: mini_cli create-anchor <type> <payload_hash> [valid_until]".to_string()
            })?;
            let valid_until = args
                .next()
                .map(|value| value.parse::<u64>())
                .transpose()
                .map_err(|error| format!("valid_until: {error}"))?
                .unwrap_or(0);
            let sdk = sdk()?;
            let anchor_id = sdk
                .create_anchor(parse_anchor_type(&anchor_type), &payload_hash, valid_until)
                .await
                .map_err(|error| error.to_string())?;
            println!("{anchor_id}");
            Ok(())
        }
        "help" | "--help" | "-h" => {
            println!(
                "mini_cli <init-keys|health|get-anchor|create-anchor|bootstrap-service>\n\
                 mini_cli <register-service|register-service-dids|enroll-gateway-host>\n\
                 env: CHAIN_SDK_HOME, CHAIN_SDK_CONFIG_FILE, CHAIN_SDK_MODE, CHAIN_SDK_ROLE, ..."
            );
            Ok(())
        }
        other => Err(format!("unknown command: {other}")),
    }
}

fn sdk() -> Result<std::sync::Arc<dyn chain_sdk::ChainSdk>, String> {
    let config = resolve_config(ConfigOverrides::default()).map_err(|error| error.to_string())?;
    build_chain_sdk(&config).map_err(|error| error.to_string())
}

fn identity_state_path(config: &ChainSdkConfig, namespace: &str) -> std::path::PathBuf {
    let base = config
        .key_vault
        .path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    base.join(format!("{namespace}.self-identity.json"))
}

async fn open_local_identity(
    config: &ChainSdkConfig,
    vault: Arc<dyn KeyVault>,
) -> Result<LocalServiceIdentity, String> {
    LocalServiceIdentity::open(
        vault,
        Arc::new(FileSelfIdentityStateStore::new(identity_state_path(
            config, "service",
        ))),
        Arc::new(FileSelfIdentityStateStore::new(identity_state_path(
            config, "issuer",
        ))),
    )
    .await
    .map_err(|error| error.to_string())
}

async fn init_keys(service_id: &str) -> Result<(), String> {
    let config = resolve_config(ConfigOverrides {
        role: Some("issuer".into()),
        ..Default::default()
    })
    .map_err(|error| error.to_string())?;

    if config.key_vault.scheme != "file-keystore" {
        return Err("init-keys requires key_vault.scheme = \"file-keystore\"".into());
    }
    let vault = build_key_vault(&config).map_err(|error| error.to_string())?;
    let identity_manager = open_local_identity(&config, vault.clone()).await?;
    let chain_key = vault
        .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
        .await
        .map_err(|error| error.to_string())?;
    let did_key = vault
        .generate(KeyNamespace::ParticipantDid, KeyAlgorithm::Ed25519)
        .await
        .map_err(|error| error.to_string())?;
    let service = identity_manager
        .generate_service_did(service_id, Some("m3-gateway-service"))
        .await
        .map_err(|error| error.to_string())?;
    let issuer = identity_manager
        .generate_issuer_did(service_id, Some("m3-gateway-issuer"))
        .await
        .map_err(|error| error.to_string())?;

    tracing::info!(
        path = %config.key_vault.path.display(),
        "generated service keys (update your config with the KeyIds below)"
    );
    println!("[chain_sdk.key_vault.keys]");
    println!("operator = \"{}\"", chain_key.0);
    println!("participant_did = \"{}\"", did_key.0);
    println!("service_did = \"{}\"", service.key_id.0);
    println!("service_identity_did = \"{}\"", service.active_did);
    println!("issuer_did_key = \"{}\"", issuer.key_id.0);
    println!("issuer_did = \"{}\"", issuer.active_did);
    let _ = config
        .resolved_password
        .as_ref()
        .map(ExposeSecret::expose_secret);
    Ok(())
}

struct OperatorServiceBindingAuthority {
    authority: String,
    operator_key: KeyId,
    vault: Arc<dyn KeyVault>,
}

#[async_trait]
impl ServiceIdentityBindingAuthoritySigner for OperatorServiceBindingAuthority {
    fn authority(&self) -> &str {
        &self.authority
    }

    async fn sign_service_identity_binding_claims(
        &self,
        signing_input: &[u8],
    ) -> Result<Vec<u8>, DidSdkError> {
        let signature = self
            .vault
            .sign_checked(
                &self.operator_key,
                signing_input,
                KeyNamespace::ChainAccount,
                KeyAlgorithm::Sr25519,
            )
            .await
            .map_err(|error| DidSdkError::SigningFailed(error.to_string()))?;
        Ok(signature.0)
    }
}

async fn open_fixture_host(host_home: &str) -> Result<(HostRuntime, HostContext), String> {
    let home = std::path::PathBuf::from(host_home);
    std::fs::create_dir_all(&home)
        .map_err(|error| format!("create fixture Host home {}: {error}", home.display()))?;
    let state = home.join(".aimail-host").join("host-state.json");
    let runtime = if state.exists() {
        HostRuntime::open_main(&home)
            .await
            .map_err(|error| format!("open fixture Host at {}: {error}", home.display()))?
    } else {
        HostRuntime::initialize_main(&home)
            .await
            .map_err(|error| format!("initialize fixture Host at {}: {error}", home.display()))?
    };
    let context = runtime.context();
    Ok((runtime, context))
}

async fn operator_context(
    operator_key_id: &str,
) -> Result<(ChainSdkConfig, Arc<dyn KeyVault>, String, KeyId), String> {
    let config = resolve_config(ConfigOverrides {
        role: Some("issuer".into()),
        ..Default::default()
    })
    .map_err(|error| error.to_string())?;
    let vault = build_key_vault(&config).map_err(|error| error.to_string())?;
    let operator_key = KeyId(operator_key_id.to_string());
    let operator = operator_key_id
        .strip_prefix("chain-account/")
        .ok_or_else(|| "operator key must be chain-account/<SS58>".to_string())?
        .to_string();
    Ok((config, vault, operator, operator_key))
}

async fn open_service_identity(
    config: &ChainSdkConfig,
    vault: Arc<dyn KeyVault>,
    service_id: &str,
) -> Result<SelfIdentity, String> {
    let manager = open_local_identity(config, vault.clone()).await?;
    if manager
        .list_service_dids()
        .await
        .map_err(|error| error.to_string())?
        .is_empty()
    {
        let keys = vault
            .list_keys(Some(KeyNamespace::ServiceDid))
            .await
            .map_err(|error| error.to_string())?;
        match keys.as_slice() {
            [key] => {
                manager
                    .adopt_service_did_key(service_id, key, Some("mini-cli-service"))
                    .await
                    .map_err(|error| error.to_string())?;
            }
            [] => return Err("no service-did key in the vault; run init-keys first".to_string()),
            _ => {
                return Err(
                    "multiple service-did keys exist without managed state; configure an explicit key"
                        .to_string(),
                );
            }
        }
    }
    manager
        .list_service_dids()
        .await
        .map_err(|error| error.to_string())?
        .into_iter()
        .find(|identity| identity.state == chain_sdk::did_sdk::SelfIdentityState::Active)
        .ok_or_else(|| "no service-did key in the vault; run init-keys first".to_string())
}

async fn register_service_record(
    client: &reqwest::Client,
    endpoint: &str,
    service_id: &str,
    service_kind: &str,
    operator: &str,
    operator_key: &KeyId,
    vault: &Arc<dyn KeyVault>,
) -> Result<(), String> {
    signed_post(
        client,
        endpoint,
        "register_service",
        "/services",
        &json!({"service_id": service_id, "service_kind": service_kind}),
        operator,
        operator_key,
        vault,
    )
    .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn register_service_dids_impl(
    client: &reqwest::Client,
    endpoint: &str,
    service_id: &str,
    issuer_did: &str,
    service: &SelfIdentity,
    operator: &str,
    operator_key: &KeyId,
    vault: &Arc<dyn KeyVault>,
    host_context: &HostContext,
) -> Result<(), String> {
    let authority = OperatorServiceBindingAuthority {
        authority: operator.to_string(),
        operator_key: operator_key.clone(),
        vault: vault.clone(),
    };
    for (did, role, binding_target, roles) in [
        (
            issuer_did.to_string(),
            ServiceDidRole::Issuer,
            "issuer_did",
            vec!["issuer".to_string()],
        ),
        (
            service.active_did.clone(),
            ServiceDidRole::Service,
            "service_did",
            vec!["service".to_string()],
        ),
    ] {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_secs();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_nanos();
        let claims = ServiceIdentityBindingClaims {
            binding_id: format!("m3-{binding_target}-{now}-{nonce}"),
            service_id: service_id.to_string(),
            subject_did: did.clone(),
            binding_target: binding_target.to_string(),
            roles,
            scope_kind: "system".into(),
            scope_id: service_id.to_string(),
            authority_kind: "chain_account".into(),
            authority: operator.to_string(),
            issued_at: now,
            valid_from: now.max(1),
            valid_until: None,
            epoch: 1,
            issuer_host: host_context.host_ref(),
        };
        let credential = issue_service_identity_binding(host_context, &authority, claims)
            .await
            .map_err(|error| error.to_string())?;
        let path = format!("/services/{service_id}/dids");
        signed_post(
            client,
            endpoint,
            "register_service_did",
            &path,
            &json!({"did": did, "role": role, "credential": credential}),
            operator,
            operator_key,
            vault,
        )
        .await?;
    }
    Ok(())
}

async fn register_service_dids_remote_command(
    chain_owner: &str,
    service_id: &str,
    issuer_did: &str,
    operator_key_id: &str,
    admin_token: &str,
) -> Result<(), String> {
    let (config, vault, operator, operator_key) = operator_context(operator_key_id).await?;
    let service = open_service_identity(&config, vault.clone(), service_id).await?;
    let client = reqwest::Client::new();
    let host_ref_value: Value = client
        .get(format!("{chain_owner}/host-authority"))
        .send()
        .await
        .map_err(|error| error.to_string())?
        .json()
        .await
        .map_err(|error| error.to_string())?;
    let host_ref: chain_sdk::did_sdk::host::HostRef = serde_json::from_value(
        host_ref_value
            .get("host_ref")
            .cloned()
            .ok_or_else(|| "chain-owner /host-authority has no host_ref".to_string())?,
    )
    .map_err(|error| error.to_string())?;
    let authority = OperatorServiceBindingAuthority {
        authority: operator.to_string(),
        operator_key: operator_key.clone(),
        vault: vault.clone(),
    };
    for (did, role, binding_target, roles) in [
        (
            issuer_did.to_string(),
            ServiceDidRole::Issuer,
            "issuer_did",
            vec!["issuer".to_string()],
        ),
        (
            service.active_did.clone(),
            ServiceDidRole::Service,
            "service_did",
            vec!["service".to_string()],
        ),
    ] {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_secs();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_nanos();
        let claims = ServiceIdentityBindingClaims {
            binding_id: format!("m3-{binding_target}-{now}-{nonce}"),
            service_id: service_id.to_string(),
            subject_did: did.clone(),
            binding_target: binding_target.to_string(),
            roles,
            scope_kind: "system".into(),
            scope_id: service_id.to_string(),
            authority_kind: "chain_account".into(),
            authority: operator.to_string(),
            issued_at: now,
            valid_from: now.max(1),
            valid_until: None,
            epoch: 1,
            issuer_host: host_ref.clone(),
        };
        let input = claims.signing_input().map_err(|error| error.to_string())?;
        let signature = authority
            .sign_service_identity_binding_claims(&input)
            .await
            .map_err(|error| error.to_string())?;
        let authority_proof = ProviderAuthorityProof {
            scheme: SERVICE_IDENTITY_BINDING_AUTHORITY_SCHEME.into(),
            data: json!({
                "signer": authority.authority(),
                "signature": hex::encode(signature),
            }),
        };
        let response = client
            .post(format!("{chain_owner}/platform/service-dids"))
            .bearer_auth(admin_token)
            .json(&json!({
                "service_id": service_id,
                "did": did,
                "role": role,
                "claims": claims,
                "authority_proof": authority_proof,
            }))
            .send()
            .await
            .map_err(|error| error.to_string())?;
        if !response.status().is_success() {
            return Err(format!(
                "chain-owner SIB bootstrap returned {}: {}",
                response.status(),
                response.text().await.unwrap_or_default()
            ));
        }
    }
    Ok(())
}

async fn register_service_command(
    endpoint: &str,
    service_id: &str,
    operator_key_id: &str,
    service_kind: &str,
) -> Result<(), String> {
    let (_config, vault, operator, operator_key) = operator_context(operator_key_id).await?;
    let client = reqwest::Client::new();
    register_service_record(
        &client,
        endpoint,
        service_id,
        service_kind,
        &operator,
        &operator_key,
        &vault,
    )
    .await
}

async fn register_service_dids_command(
    endpoint: &str,
    service_id: &str,
    issuer_did: &str,
    operator_key_id: &str,
    host_home: &str,
) -> Result<(), String> {
    let (config, vault, operator, operator_key) = operator_context(operator_key_id).await?;
    let service = open_service_identity(&config, vault.clone(), service_id).await?;
    let (_host_runtime, host_context) = open_fixture_host(host_home).await?;
    let client = reqwest::Client::new();
    register_service_dids_impl(
        &client,
        endpoint,
        service_id,
        issuer_did,
        &service,
        &operator,
        &operator_key,
        &vault,
        &host_context,
    )
    .await
}

async fn bootstrap_service(
    endpoint: &str,
    service_id: &str,
    issuer_did: &str,
    operator_key_id: &str,
    host_home: &str,
) -> Result<(), String> {
    let (config, vault, operator, operator_key) = operator_context(operator_key_id).await?;
    let service = open_service_identity(&config, vault.clone(), service_id).await?;
    let (_host_runtime, host_context) = open_fixture_host(host_home).await?;
    let client = reqwest::Client::new();
    register_service_record(
        &client,
        endpoint,
        service_id,
        "base_gateway",
        &operator,
        &operator_key,
        &vault,
    )
    .await?;
    register_service_dids_impl(
        &client,
        endpoint,
        service_id,
        issuer_did,
        &service,
        &operator,
        &operator_key,
        &vault,
        &host_context,
    )
    .await
}

struct ExpectedGatewayAuthority {
    issuer_did: String,
}

#[async_trait]
impl HostBindingAuthorityVerifier for ExpectedGatewayAuthority {
    async fn verify(
        &self,
        binding: &PrincipalHostBinding,
        claims_input: &[u8],
    ) -> Result<(), HostBindingError> {
        if binding.claims.issuer != self.issuer_did {
            return Err(HostBindingError::AuthorityRejected(
                "issuer is not the configured chain-owner Service HostBinding authority".into(),
            ));
        }
        binding.verify_did_key_authority_signature(claims_input)
    }
}

async fn enroll_gateway_host(
    service_id: &str,
    host_home: &str,
    authority_did: &str,
) -> Result<(), String> {
    let sdk = sdk()?;
    sdk.preflight().await.map_err(|error| error.to_string())?;
    let (_host_runtime, host) = open_fixture_host(host_home).await?;
    let hkb = host.current_host_key_binding();
    let claims = sdk
        .offer_service_host_binding(
            service_id,
            &hkb.host_id,
            &hkb.binding_hash(),
            hkb.generation,
        )
        .await
        .map_err(|error| error.to_string())?;
    if claims.issuer != authority_did {
        return Err("Service HostBinding offer issuer does not match the authority".into());
    }
    if claims.subject_kind != "service"
        || claims.subject_id != service_id
        || claims.host_id != hkb.host_id
        || claims.initial_host_key_binding_hash != hkb.binding_hash()
        || claims.initial_hkb_generation != hkb.generation
        || claims.binding_state != HostBindingState::Active
    {
        return Err("Service HostBinding offer does not match this Service/Host".into());
    }
    claims.validate().map_err(|error| error.to_string())?;
    let acceptance =
        accept_principal_host_binding(&host, &claims).map_err(|error| error.to_string())?;
    if acceptance.host_key_binding_hash != claims.initial_host_key_binding_hash
        || acceptance.generation != claims.initial_hkb_generation
    {
        return Err("Host acceptance does not match the offered HostKeyBinding".into());
    }
    let binding = sdk
        .issue_service_host_binding(&claims, &acceptance)
        .await
        .map_err(|error| error.to_string())?;
    if binding.claims != claims || binding.host_acceptance != acceptance {
        return Err("chain-owner returned a Service HostBinding that does not match".into());
    }
    if !binding.host_acceptance_matches_initial_hkb() {
        return Err(
            "Service HostBinding acceptance does not match the initial HostKeyBinding".into(),
        );
    }
    let verifier = ExpectedGatewayAuthority {
        issuer_did: authority_did.to_string(),
    };
    binding
        .verify_claims(&verifier)
        .await
        .map_err(|error| error.to_string())?;
    let anchor = host
        .sign_initial_host_identity_anchor(vec![binding.clone()])
        .map_err(|error| error.to_string())?;
    let registration = sdk
        .register_host_identity_anchor(&anchor)
        .await
        .map_err(|error| error.to_string())?;
    let binding_hash = binding.binding_hash().map_err(|error| error.to_string())?;
    println!("binding_hash={binding_hash}");
    println!("host_identity_anchor={}", registration.anchor_id);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn signed_post(
    client: &reqwest::Client,
    endpoint: &str,
    operation: &str,
    path: &str,
    body: &Value,
    operator: &str,
    operator_key: &KeyId,
    vault: &Arc<dyn KeyVault>,
) -> Result<Value, String> {
    let canonical = chain_sdk::canonical_json(body).map_err(|error| error.to_string())?;
    let timestamp = chain_sdk::request_auth::current_request_timestamp();
    let nonce =
        chain_sdk::request_auth::generate_request_nonce().map_err(|error| error.to_string())?;
    let payload = chain_sdk::request_auth::request_signing_input(
        "POST", path, operation, timestamp, &nonce, &canonical,
    );
    let signature = vault
        .sign_checked(
            operator_key,
            &payload,
            KeyNamespace::ChainAccount,
            KeyAlgorithm::Sr25519,
        )
        .await
        .map_err(|error| error.to_string())?;
    let url = format!("{}{}", endpoint.trim_end_matches('/'), path);
    let response = client
        .post(url)
        .header("content-type", "application/json")
        .header(
            chain_sdk::request_auth::HEADER_VERSION,
            chain_sdk::request_auth::REQUEST_AUTH_VERSION,
        )
        .header(
            chain_sdk::request_auth::HEADER_TIMESTAMP,
            timestamp.to_string(),
        )
        .header(chain_sdk::request_auth::HEADER_NONCE, nonce)
        .header("x-chain-op", operation)
        .header("x-chain-signer", format!("chain-account/{operator}"))
        .header("x-chain-signature", hex::encode(signature.0))
        .json(body)
        .send()
        .await
        .map_err(|error| error.to_string())?;
    let status = response.status();
    let text = response.text().await.map_err(|error| error.to_string())?;
    if !status.is_success() {
        return Err(format!("{operation} failed ({status}): {text}"));
    }
    Ok(serde_json::from_str(&text).unwrap_or_else(|_| json!({"status": status.as_u16()})))
}

fn parse_anchor_type(value: &str) -> AnchorType {
    match value {
        "EmailBinding" => AnchorType::EmailBinding,
        "DomainControl" => AnchorType::DomainControl,
        "DidDocument" => AnchorType::DidDocument,
        "Warrant" => AnchorType::Warrant,
        "Delegation" => AnchorType::Delegation,
        "OrgMembership" => AnchorType::OrgMembership,
        "IssuedVc" => AnchorType::IssuedVc,
        "GatewayAccess" => AnchorType::GatewayAccess,
        other => AnchorType::Custom(other.to_string()),
    }
}

fn print_json<T: serde::Serialize>(value: &T) -> Result<(), String> {
    let json = serde_json::to_string_pretty(value).map_err(|error| error.to_string())?;
    println!("{json}");
    Ok(())
}
