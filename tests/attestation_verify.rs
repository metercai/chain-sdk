//! AnchorProof-v1 evidence verification through did-sdk's registered proof verifier.

#![allow(clippy::unwrap_used, clippy::expect_used)]
use chain_sdk::did_sdk::keyvault_core::crypto::{
    ed25519::sign_with_seed, ed25519_dalek::SigningKey, encode_did_key,
};
use chain_sdk::did_sdk::{
    AnchorEvidence, AnchorProof, AnchorProofError, AnchorProofRoots, AnchorProofV1Verifier,
    AnchorProofVerifier, AnchorRecord, AnchorType, AttestedAnchor, Expectation,
};

fn signer_did(seed: &[u8; 32]) -> String {
    let signing_key = SigningKey::from_bytes(seed);
    encode_did_key(&signing_key.verifying_key().to_bytes())
}

fn fixture() -> (AttestedAnchor, &'static str) {
    let seed: [u8; 32] = [0x33; 32];
    let signer = signer_did(&seed);
    let record = AnchorRecord {
        anchor_id: "anchor:1".into(),
        anchor_type: AnchorType::EmailBinding,
        submitter_id: 1,
        issuer_did: "did:web:issuer.example".into(),
        delegated_by_did: None,
        payload_hash: "blake2b:aa".into(),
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
    let anchor_json = serde_json::to_string(&record).unwrap();
    let nonce = "bm9uY2U";
    let attested_at = 1_700_000_000u64;
    let input = format!("AnchorProof-v1\n{nonce}\n{attested_at}\n{anchor_json}");
    let signature = hex::encode(sign_with_seed(&seed, input.as_bytes()));
    let attested = AttestedAnchor {
        anchor_json,
        proof: AnchorProof {
            version: 1,
            nonce: nonce.into(),
            attested_at,
            signer,
            signature,
        },
    };
    (attested, nonce)
}

fn verify(
    attested: &AttestedAnchor,
    anchor_id: &str,
    nonce: &str,
    signer: &str,
) -> Result<AnchorRecord, AnchorProofError> {
    let roots = AnchorProofRoots::from_dids([signer]).unwrap();
    let evidence = AnchorEvidence {
        anchor_json: attested.anchor_json.clone(),
        proof: attested.proof.clone(),
    };
    AnchorProofV1Verifier.verify(&evidence, &Expectation::new(anchor_id, nonce), &roots)
}

#[test]
fn verifies_valid_attestation() {
    let (attested, nonce) = fixture();
    let record = verify(&attested, "anchor:1", nonce, &attested.proof.signer).unwrap();
    assert_eq!(record.anchor_id, "anchor:1");
}

#[test]
fn rejects_nonce_signer_and_anchor_mismatch() {
    let (attested, nonce) = fixture();
    assert_eq!(
        verify(&attested, "anchor:1", "other", &attested.proof.signer).unwrap_err(),
        AnchorProofError::NonceMismatch
    );
    assert!(matches!(
        verify(&attested, "anchor:2", nonce, &attested.proof.signer).unwrap_err(),
        AnchorProofError::AnchorIdMismatch { .. }
    ));
    let other_signer = signer_did(&[0x44; 32]);
    assert!(matches!(
        verify(&attested, "anchor:1", nonce, &other_signer).unwrap_err(),
        AnchorProofError::UntrustedSigner(_)
    ));
}

#[test]
fn rejects_tampered_anchor_json() {
    let (mut attested, nonce) = fixture();
    attested.anchor_json = attested.anchor_json.replace("blake2b:aa", "blake2b:bb");
    assert!(matches!(
        verify(&attested, "anchor:1", nonce, &attested.proof.signer).unwrap_err(),
        AnchorProofError::InvalidProof(_)
    ));
}
