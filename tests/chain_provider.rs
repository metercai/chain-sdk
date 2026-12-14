#![allow(clippy::unwrap_used, clippy::expect_used)]

//! A non-subxt provider can be injected without changing the `ChainSdk` contract.

use std::sync::Arc;

use async_trait::async_trait;
use chain_sdk::{
    ChainProvider, ChainSdk, ChainSdkConfig, ChainSdkMode, EventSink, HealthStatus,
    build_chain_mode_sdk_with_provider,
};

struct FakeProvider;

#[async_trait]
impl ChainProvider for FakeProvider {
    fn endpoint(&self) -> &str {
        "fake://chain"
    }

    async fn health(&self) -> HealthStatus {
        HealthStatus {
            healthy: true,
            mode: "fake".into(),
            detail: Some("injected provider".into()),
            block_number: Some(42),
        }
    }

    async fn run_event_stream(&self, sink: EventSink) {
        sink.emit(chain_sdk::EventData {
            event_name: "AnchorCreated".into(),
            anchor_id: Some("anchor-1".into()),
            participant_id: None,
            block_number: Some(42),
            payload: serde_json::json!({}),
        });
        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_injected_provider_drives_health_and_events() {
    let mut config = ChainSdkConfig {
        mode: ChainSdkMode::Chain,
        ..ChainSdkConfig::default()
    };
    config.require_finalized_node = false;
    config.participant.controller_did = "did:web:example.com".into();
    let sdk = build_chain_mode_sdk_with_provider(&config, Arc::new(FakeProvider)).unwrap();

    let health = sdk.health_check().await.unwrap();
    assert!(health.healthy);
    assert_eq!(health.block_number, Some(42));
    assert_eq!(health.mode, "fake");

    let (tx, rx) = std::sync::mpsc::channel();
    let _handle = sdk
        .subscribe_event(
            "*",
            Box::new(move |event| {
                let _ = tx.send(event);
            }),
        )
        .unwrap();
    let event = rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("provider event reaches the subscriber");
    assert_eq!(event.event_name, "AnchorCreated");
    assert_eq!(event.block_number, Some(42));
}
