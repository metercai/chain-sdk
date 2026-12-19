//! Chain-owner write-request authentication v2.
//!
//! The signed preimage binds the HTTP method, exact path and query, operation,
//! timestamp, nonce, and canonical JSON body. A server must also consume the
//! nonce in durable state before treating the request as accepted.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::ChainSdkError;

/// Current write-request authentication version.
pub const REQUEST_AUTH_VERSION: &str = "2";
/// Accepted clock skew for request timestamps.
pub const REQUEST_AUTH_MAX_SKEW_SECS: u64 = 300;
/// Nonce size in bytes (encoded as 32 lowercase hex characters).
pub const REQUEST_NONCE_BYTES: usize = 16;

/// Header carrying [`REQUEST_AUTH_VERSION`].
pub const HEADER_VERSION: &str = "x-chain-version";
/// Header carrying the Unix-second request timestamp.
pub const HEADER_TIMESTAMP: &str = "x-chain-timestamp";
/// Header carrying the request nonce.
pub const HEADER_NONCE: &str = "x-chain-nonce";

/// Build the exact bytes signed by write-request authentication v2.
pub fn request_signing_input(
    method: &str,
    path_and_query: &str,
    operation: &str,
    timestamp: u64,
    nonce: &str,
    canonical_body: &[u8],
) -> Vec<u8> {
    let mut input = Vec::with_capacity(
        24 + method.len()
            + path_and_query.len()
            + operation.len()
            + nonce.len()
            + canonical_body.len()
            + 64,
    );
    input.extend_from_slice(b"ChainOwnerRequest-v2\n");
    input.extend_from_slice(method.as_bytes());
    input.push(b'\n');
    input.extend_from_slice(path_and_query.as_bytes());
    input.push(b'\n');
    input.extend_from_slice(operation.as_bytes());
    input.push(b'\n');
    input.extend_from_slice(timestamp.to_string().as_bytes());
    input.push(b'\n');
    input.extend_from_slice(nonce.as_bytes());
    input.push(b'\n');
    input.extend_from_slice(canonical_body);
    input
}

/// Generate a lowercase-hex 128-bit request nonce.
pub fn generate_request_nonce() -> Result<String, ChainSdkError> {
    let mut bytes = [0u8; REQUEST_NONCE_BYTES];
    getrandom::fill(&mut bytes)
        .map_err(|error| ChainSdkError::SigningFailed(format!("request nonce: {error}")))?;
    Ok(hex::encode(bytes))
}

/// Validate the wire form of a request nonce.
pub fn is_valid_request_nonce(nonce: &str) -> bool {
    nonce.len() == REQUEST_NONCE_BYTES * 2 && nonce.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Current Unix-second request timestamp.
pub fn current_request_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn preimage_is_domain_separated_and_field_bound() {
        let input = request_signing_input(
            "POST",
            "/participants/1/operator",
            "update_operator",
            1_700_000_000,
            "0123456789abcdef0123456789abcdef",
            b"{}",
        );
        assert_eq!(
            String::from_utf8(input).unwrap(),
            "ChainOwnerRequest-v2\nPOST\n/participants/1/operator\nupdate_operator\n\
             1700000000\n0123456789abcdef0123456789abcdef\n{}"
        );
    }

    #[test]
    fn nonces_have_a_fixed_hex_wire_form() {
        let nonce = generate_request_nonce().unwrap();
        assert_eq!(nonce.len(), 32);
        assert!(is_valid_request_nonce(&nonce));
        assert!(!is_valid_request_nonce("x"));
        assert!(!is_valid_request_nonce(&"z".repeat(32)));
    }
}
