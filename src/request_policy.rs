//! Host confirmation policy wrapper.
//!
//! did-sdk's service issuance awaits the host `RequestHandler` without a
//! timeout. chain-sdk bounds that wait so a stuck policy callback cannot pin
//! issuance forever (and can be compensated after the timeout).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use did_sdk::server_request::{AuthorizationResponse, SignatureResponse, VpResponse};
use did_sdk::{
    AuthorizationRequest, DidSdkError, RequestHandler, SignatureRequest, VcIssueRequest, VpRequest,
};

const REQUEST_HANDLER_TIMEOUT: Duration = Duration::from_secs(30);

struct TimedRequestHandler {
    inner: Arc<dyn RequestHandler>,
    timeout: Duration,
}

impl TimedRequestHandler {
    fn new(inner: Arc<dyn RequestHandler>) -> Self {
        Self {
            inner,
            timeout: REQUEST_HANDLER_TIMEOUT,
        }
    }
}

#[async_trait]
impl RequestHandler for TimedRequestHandler {
    async fn on_challenge(
        &self,
        request: &SignatureRequest<'_>,
    ) -> Result<SignatureResponse, DidSdkError> {
        match tokio::time::timeout(self.timeout, self.inner.on_challenge(request)).await {
            Ok(result) => result,
            Err(_) => Err(DidSdkError::Timeout),
        }
    }

    async fn on_vp_request(&self, request: &VpRequest<'_>) -> Result<VpResponse, DidSdkError> {
        match tokio::time::timeout(self.timeout, self.inner.on_vp_request(request)).await {
            Ok(result) => result,
            Err(_) => Err(DidSdkError::Timeout),
        }
    }

    async fn on_authorization_request(
        &self,
        request: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationResponse, DidSdkError> {
        match tokio::time::timeout(self.timeout, self.inner.on_authorization_request(request)).await
        {
            Ok(result) => result,
            Err(_) => Err(DidSdkError::Timeout),
        }
    }

    async fn on_vc_issue(
        &self,
        request: &VcIssueRequest<'_>,
    ) -> Result<AuthorizationResponse, DidSdkError> {
        match tokio::time::timeout(self.timeout, self.inner.on_vc_issue(request)).await {
            Ok(result) => result,
            Err(_) => Err(DidSdkError::Timeout),
        }
    }
}

pub(crate) fn wrap_request_handler(handler: Arc<dyn RequestHandler>) -> Arc<dyn RequestHandler> {
    Arc::new(TimedRequestHandler::new(handler))
}
