//! Default `ChainProvider`: a subxt connection to a Substrate node.

use std::time::Duration;

use subxt::{OnlineClient, SubstrateConfig};
use tokio::sync::OnceCell;

use crate::error::ChainSdkError;
use crate::events::EventData;
use crate::providers::{ChainProvider, EventSink};
use crate::types::HealthStatus;

/// Subxt-backed provider.
pub struct SubxtProvider {
    endpoint: String,
    client: OnceCell<OnlineClient<SubstrateConfig>>,
}

impl SubxtProvider {
    /// Build a provider for `endpoint`; the connection is lazy.
    #[must_use]
    pub fn new(endpoint: &str) -> Self {
        Self {
            endpoint: endpoint.to_string(),
            client: OnceCell::new(),
        }
    }

    async fn client(&self) -> Result<&OnlineClient<SubstrateConfig>, ChainSdkError> {
        self.client
            .get_or_try_init(|| async {
                OnlineClient::<SubstrateConfig>::from_url(&self.endpoint)
                    .await
                    .map_err(|error| {
                        ChainSdkError::ChainUnavailable(format!(
                            "connect {}: {error}",
                            self.endpoint
                        ))
                    })
            })
            .await
    }
}

#[async_trait::async_trait]
impl ChainProvider for SubxtProvider {
    fn endpoint(&self) -> &str {
        &self.endpoint
    }

    async fn health(&self) -> HealthStatus {
        match self.client().await {
            Ok(client) => match client.at_current_block().await {
                Ok(at) => HealthStatus {
                    healthy: true,
                    mode: "chain".into(),
                    detail: None,
                    block_number: Some(at.block_number()),
                },
                Err(error) => HealthStatus {
                    healthy: false,
                    mode: "chain".into(),
                    detail: Some(format!("current block: {error}")),
                    block_number: None,
                },
            },
            Err(error) => HealthStatus {
                healthy: false,
                mode: "chain".into(),
                detail: Some(error.to_string()),
                block_number: None,
            },
        }
    }

    async fn run_event_stream(&self, sink: EventSink) {
        loop {
            if let Ok(client) = OnlineClient::<SubstrateConfig>::from_url(&self.endpoint).await {
                if let Ok(mut blocks) = client.stream_blocks().await {
                    while let Some(block) = blocks.next().await {
                        let Ok(block) = block else { break };
                        let number = block.number();
                        let Ok(at) = block.at().await else { continue };
                        let Ok(events) = at.events().fetch().await else {
                            continue;
                        };
                        for event in events.iter().flatten() {
                            sink.emit(EventData {
                                event_name: event.event_name().to_string(),
                                anchor_id: None,
                                participant_id: None,
                                block_number: Some(number),
                                payload: serde_json::json!({ "pallet": event.pallet_name() }),
                            });
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}
