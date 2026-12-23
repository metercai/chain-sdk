//! `chain-sdk` 最小命令行工具。
//!
//! ```text
//! mini_cli init-keys <service_id>     # 为稳定 ServiceID 生成 ServiceDID 等密钥并打印 KeyId
//! mini_cli health                     # health_check
//! mini_cli get-anchor <anchor_id>     # 查询锚定
//! mini_cli create-anchor <type> <payload_hash> [valid_until]
//! mini_cli bootstrap-service <endpoint> <service_id> <issuer_did> <operator_key_id> <host_home>
//! ```
//!
//! 配置解析顺序见 `docs/ChainSdk-Interface-Contract.md` §8；可用
//! `CHAIN_SDK_HOME` / `CHAIN_SDK_CONFIG_FILE` / 环境变量覆盖。

use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use chain_sdk::config::{ChainSdkConfig, ConfigOverrides, build_key_vault, resolve_config};
use chain_sdk::did_sdk::FileSelfIdentityStateStore;
use chain_sdk::did_sdk::host::{HostContext, HostRuntime};
use chain_sdk::did_sdk::provider::{
    ServiceIdentityBindingAuthoritySigner, ServiceIdentityBindingClaims,
    issue_service_identity_binding,
};
use chain_sdk::{AnchorType, LocalServiceIdentity, ServiceDidRole, build_chain_sdk};
use did_sdk::DidSdkError;
use did_sdk::keyvault_core::{KeyAlgorithm, KeyId, KeyNamespace, KeyVault};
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

async fn bootstrap_service(
    endpoint: &str,
    service_id: &str,
    issuer_did: &str,
    operator_key_id: &str,
    host_home: &str,
) -> Result<(), String> {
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
    let manager = open_local_identity(&config, vault.clone()).await?;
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
            _ => return Err(
                "multiple service-did keys exist without managed state; configure an explicit key"
                    .to_string(),
            ),
        }
    }
    let service = manager
        .list_service_dids()
        .await
        .map_err(|error| error.to_string())?
        .into_iter()
        .find(|identity| identity.state == chain_sdk::did_sdk::SelfIdentityState::Active)
        .ok_or_else(|| "no service-did key in the vault; run init-keys first".to_string())?;
    let (_host_runtime, host_context) = open_fixture_host(host_home).await?;
    let authority = OperatorServiceBindingAuthority {
        authority: operator.clone(),
        operator_key: operator_key.clone(),
        vault: vault.clone(),
    };
    let client = reqwest::Client::new();
    signed_post(
        &client,
        endpoint,
        "register_service",
        "/services",
        &json!({"service_id": service_id, "service_kind": "base_gateway"}),
        &operator,
        &operator_key,
        &vault,
    )
    .await?;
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
            authority: operator.clone(),
            issued_at: now,
            valid_from: now.max(1),
            valid_until: None,
            epoch: 1,
            issuer_host: host_context.host_ref(),
        };
        let credential = issue_service_identity_binding(&host_context, &authority, claims)
            .await
            .map_err(|error| error.to_string())?;
        let path = format!("/services/{service_id}/dids");
        signed_post(
            &client,
            endpoint,
            "register_service_did",
            &path,
            &json!({"did": did, "role": role, "credential": credential}),
            &operator,
            &operator_key,
            &vault,
        )
        .await?;
    }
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
