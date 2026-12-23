//! M3.0a V2 golden wire fixtures.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use chain_sdk::{AnchorRecord, AnchorSubject, AnchorType, AttestedAnchor};
use serde_json::json;

#[test]
fn anchor_type_key_encryption_fixture_matches_the_wire_shape() {
    let value: AnchorType =
        serde_json::from_str(include_str!("fixtures/m3/anchor_type_key_encryption.json")).unwrap();
    assert_eq!(value, AnchorType::KeyEncryption);
    assert_eq!(
        serde_json::to_value(&value).unwrap(),
        json!({"kind":"KeyEncryption"})
    );
}

#[test]
fn anchor_subject_fixtures_match_the_wire_shape() {
    let email: AnchorSubject =
        serde_json::from_str(include_str!("fixtures/m3/anchor_subject_email.json")).unwrap();
    assert_eq!(email, AnchorSubject::Email("alice@example.com".into()));
    let domain: AnchorSubject =
        serde_json::from_str(include_str!("fixtures/m3/anchor_subject_domain.json")).unwrap();
    assert_eq!(domain, AnchorSubject::Domain("example.com".into()));
}

#[test]
fn anchor_record_fixture_round_trips_exactly() {
    let text = include_str!("fixtures/m3/anchor_record.json").trim();
    let record: AnchorRecord = serde_json::from_str(text).unwrap();
    assert_eq!(record.anchor_type, AnchorType::KeyEncryption);
    assert_eq!(
        record.subject,
        Some(AnchorSubject::Email("alice@example.com".into()))
    );
    assert_eq!(record.public_payload, Some(json!({"enc_pub_b64":"AAAA"})));
    assert_eq!(serde_json::to_string(&record).unwrap(), text);
}

#[test]
fn attested_anchor_fixture_matches_the_canonical_signing_input() {
    let attested: AttestedAnchor =
        serde_json::from_str(include_str!("fixtures/m3/attested_anchor.json")).unwrap();
    let input = format!(
        "AnchorAttestation-v1\n{}\n{}\n{}",
        attested.proof.nonce, attested.proof.attested_at, attested.anchor_json
    );
    assert_eq!(
        input,
        include_str!("fixtures/m3/attested_anchor_input.txt").trim_end()
    );
}

#[test]
fn scoped_create_options_are_api_compilable() {
    let options = chain_sdk::AnchorCreateOptions {
        subject: Some(AnchorSubject::Email("alice@example.com".into())),
        public_payload: Some(json!({"enc_pub_b64":"AAAA"})),
        service_id: Some("service:base".into()),
        idempotency_key: None,
        profile: None,
        issuer_host: None,
        issuer_host_proof: None,
        subject_host: None,
    };
    assert!(options.subject.is_some());
    assert!(options.public_payload.is_some());
    assert_eq!(options.service_id.as_deref(), Some("service:base"));
}
