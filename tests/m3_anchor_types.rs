//! M3 target wire shapes: KeyEncryption, typed subject, public payload and attested read.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use chain_sdk::{AnchorProof, AnchorRecord, AnchorSubject, AnchorType, AttestedAnchor};
use serde_json::json;

#[test]
fn key_encryption_anchor_type_wire_shape() {
    let value = serde_json::to_value(AnchorType::KeyEncryption).unwrap();
    assert_eq!(value, json!({"kind": "KeyEncryption"}));
    assert_eq!(AnchorType::KeyEncryption.as_str(), "KeyEncryption");
}

#[test]
fn host_identity_anchor_type_and_subject_wire_shape() {
    assert_eq!(
        serde_json::to_value(AnchorType::HostIdentityAnchor).unwrap(),
        json!({"kind": "HostIdentityAnchor"})
    );
    assert_eq!(
        AnchorType::HostIdentityAnchor.as_str(),
        "HostIdentityAnchor"
    );
    let subject = AnchorSubject::Host("host_abc".into());
    assert_eq!(
        serde_json::to_value(&subject).unwrap(),
        json!({"kind":"Host","value":"host_abc"})
    );
    assert_eq!(
        serde_json::from_value::<AnchorSubject>(json!({"kind":"Host","value":"host_abc"})).unwrap(),
        subject
    );
}

#[test]
fn typed_subject_wire_shape_and_roundtrip() {
    let email = AnchorSubject::Email("alice@example.com".into());
    assert_eq!(
        serde_json::to_value(&email).unwrap(),
        json!({"kind":"Email","value":"alice@example.com"})
    );
    assert_eq!(
        serde_json::from_value::<AnchorSubject>(
            json!({"kind":"Email","value":"alice@example.com"})
        )
        .unwrap(),
        email
    );

    let domain = AnchorSubject::Domain("example.com".into());
    assert_eq!(
        serde_json::to_value(&domain).unwrap(),
        json!({"kind":"Domain","value":"example.com"})
    );
    assert_eq!(
        serde_json::from_value::<AnchorSubject>(json!({"kind":"Domain","value":"example.com"}))
            .unwrap(),
        domain
    );
}

#[test]
fn anchor_record_subject_and_public_payload_roundtrip() {
    let record = AnchorRecord {
        anchor_id: "0x01".into(),
        anchor_type: AnchorType::KeyEncryption,
        submitter_id: 1,
        issuer_did: "did:web:issuer.example".into(),
        delegated_by_did: None,
        payload_hash: "blake2b:abc".into(),
        revoked: false,
        created_at: 1,
        valid_until: 2,
        subject: Some(AnchorSubject::Email("alice@example.com".into())),
        public_payload: Some(json!({"enc_pub_b64": "AAAA"})),
        service_id: Some("service:base".into()),
        profile: None,
        issuer_host: None,
        issuer_host_proof: None,
        subject_host: None,
    };
    let value = serde_json::to_value(&record).unwrap();
    assert_eq!(
        value["subject"],
        json!({"kind":"Email","value":"alice@example.com"})
    );
    assert_eq!(value["public_payload"], json!({"enc_pub_b64": "AAAA"}));
    let decoded: AnchorRecord = serde_json::from_value(value).unwrap();
    assert_eq!(decoded, record);
}

#[test]
fn optional_anchor_fields_are_omitted_when_absent() {
    let record = AnchorRecord {
        anchor_id: "0x02".into(),
        anchor_type: AnchorType::EmailBinding,
        submitter_id: 1,
        issuer_did: "did:web:issuer.example".into(),
        delegated_by_did: None,
        payload_hash: "blake2b:def".into(),
        revoked: false,
        created_at: 1,
        valid_until: 2,
        subject: None,
        public_payload: None,
        service_id: None,
        profile: None,
        issuer_host: None,
        issuer_host_proof: None,
        subject_host: None,
    };
    let value = serde_json::to_value(&record).unwrap();
    assert!(value.get("subject").is_none());
    assert!(value.get("public_payload").is_none());
}

#[test]
fn attested_anchor_wire_shape() {
    let attested = AttestedAnchor {
        anchor_json: "{\"anchor_id\":\"0x01\"}".into(),
        proof: AnchorProof {
            version: 1,
            nonce: "bm9uY2U".into(),
            attested_at: 1_700_000_000,
            signer: "did:key:z6MkExample".into(),
            signature: "00ff".into(),
        },
    };
    let value = serde_json::to_value(&attested).unwrap();
    assert_eq!(value["proof"]["version"], 1);
    assert_eq!(value["proof"]["signer"], "did:key:z6MkExample");
    assert_eq!(
        serde_json::from_value::<AttestedAnchor>(value).unwrap(),
        attested
    );
}
