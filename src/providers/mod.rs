//! Chain interaction providers.
//!
//! `ChainModeSdk` owns role gates, DID resolution and the `ChainSdk` contract; the transport to a
//! concrete chain lives behind [`ChainProvider`]. The built-in implementation uses subxt, but a
//! host can inject another provider (for example a different chain SDK) without changing the
//! `ChainSdk` surface.

use std::sync::Arc;

use async_trait::async_trait;

use crate::events::{EventData, SubscriptionTable};
use crate::types::HealthStatus;

#[cfg(feature = "subxt-provider")]
pub mod subxt;

/// The event sink a provider writes into; the subscription table stays private.
pub struct EventSink {
    pub(crate) table: Arc<SubscriptionTable>,
}

impl EventSink {
    /// Emit one chain event to the registered callbacks.
    pub fn emit(&self, event: EventData) {
        self.table.emit(&event);
    }
}

/// One chain transport implementation (subxt or another SDK).
#[async_trait]
pub trait ChainProvider: Send + Sync {
    /// The configured endpoint, for diagnostics.
    fn endpoint(&self) -> &str;

    /// Current health and block height.
    async fn health(&self) -> HealthStatus;

    /// Run the event stream until the process exits. Providers reconnect on their own.
    async fn run_event_stream(&self, sink: EventSink);
}

/// Default provider for the `chain` mode.
#[cfg(feature = "subxt-provider")]
#[must_use]
pub fn default_provider(endpoint: &str) -> Arc<dyn ChainProvider> {
    Arc::new(subxt::SubxtProvider::new(endpoint))
}

/// When the subxt feature is off, `chain` mode stays constructible but reports unhealthy.
#[cfg(not(feature = "subxt-provider"))]
#[must_use]
pub fn default_provider(endpoint: &str) -> Arc<dyn ChainProvider> {
    Arc::new(UnavailableProvider {
        endpoint: endpoint.to_string(),
    })
}

#[cfg(not(feature = "subxt-provider"))]
struct UnavailableProvider {
    endpoint: String,
}

#[cfg(not(feature = "subxt-provider"))]
#[async_trait]
impl ChainProvider for UnavailableProvider {
    fn endpoint(&self) -> &str {
        &self.endpoint
    }

    async fn health(&self) -> HealthStatus {
        HealthStatus {
            healthy: false,
            mode: "chain".into(),
            detail: Some("chain provider feature is disabled".into()),
            block_number: None,
        }
    }

    async fn run_event_stream(&self, _sink: EventSink) {}
}

/// Start the provider's event stream on a runtime/thread.
pub(crate) fn spawn_event_stream(provider: Arc<dyn ChainProvider>, sink: EventSink) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            provider.run_event_stream(sink).await;
        });
        return;
    }
    std::thread::spawn(move || {
        if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            runtime.block_on(provider.run_event_stream(sink));
        }
    });
}
