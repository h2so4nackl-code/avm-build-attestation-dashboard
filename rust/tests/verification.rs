use avm_build_attestation_dashboard::{Input, verify, verify_json};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
fn bundle() -> Value {
    serde_json::from_str(include_str!("../../examples/demo-bundle.json")).unwrap()
}
fn run(v: Value) -> Result<Value, String> {
    verify(&serde_json::from_value::<Input>(v).unwrap())
}
#[test]
fn authentic_signature_report_and_registry_match() {
    let r = run(bundle()).unwrap();
    assert_eq!(r["verdict"], "local_and_registry_verified");
    assert_eq!(
        r["attestation_id"],
        "dfc689234e50358bd337a70ee7183007725bfe68ad7633ee01a0db9f5150bc09"
    );
    assert_eq!(r["registry"]["data_hash_verified"], true);
}
#[test]
fn report_tampering_cannot_match() {
    let mut b = bundle();
    b["report_base64"] = json!(STANDARD.encode(b"altered report"));
    assert_eq!(run(b).unwrap()["verdict"], "local_verification_failed");
}
#[test]
fn signer_trust_is_independent_of_valid_signature() {
    let mut b = bundle();
    b["trusted_signer"] = json!("01".repeat(32));
    let r = run(b).unwrap();
    assert_eq!(r["local"]["signature_valid"], true);
    assert_eq!(r["local"]["signer_trusted"], false);
    assert_eq!(r["verdict"], "local_verification_failed");
}
#[test]
fn bad_signature_and_missing_registry_are_separate() {
    let mut b = bundle();
    b["registry"] = Value::Null;
    assert_eq!(
        run(b.clone()).unwrap()["verdict"],
        "local_verified_registry_incomplete"
    );
    b["envelope"]["signature"] = json!("00".repeat(64));
    assert_eq!(run(b).unwrap()["local"]["signature_valid"], false);
}
#[test]
fn wrong_code_and_missing_event_do_not_verify_registry() {
    let mut b = bundle();
    b["registry"]["expected_code_hash"] = json!("00".repeat(32));
    assert_ne!(run(b).unwrap()["registry"]["status"], "verified");
    let mut b = bundle();
    b["registry"]["events"] = json!([]);
    let r = run(b).unwrap();
    assert_eq!(r["registry"]["state_contains_id"], true);
    assert_eq!(r["registry"]["event_matched"], false);
}
#[test]
fn foreign_and_duplicate_event_fields_are_rejected() {
    let mut b = bundle();
    b["registry"]["events"][0]["src_account"] = json!("00".repeat(32));
    assert!(run(b).is_err());
    let mut b = bundle();
    let f = b["registry"]["events"][0]["fields"][0].clone();
    b["registry"]["events"][0]["fields"]
        .as_array_mut()
        .unwrap()
        .push(f);
    assert!(run(b).is_err());
}
#[test]
fn mismatched_event_payload_signature_or_topic_are_rejected() {
    for i in 0..3 {
        let mut b = bundle();
        if i == 0 {
            b["registry"]["events"][0]["topics"][0] = json!("00".repeat(32));
        } else {
            b["registry"]["events"][0]["fields"][i]["value"] = json!("00");
        }
        assert!(run(b).is_err());
    }
}
#[test]
fn corrupted_account_bytes_fail_data_hash() {
    let mut b = bundle();
    let mut raw = STANDARD
        .decode(b["registry"]["account"]["boc"].as_str().unwrap())
        .unwrap();
    *raw.last_mut().unwrap() ^= 1;
    b["registry"]["account"]["boc"] = json!(STANDARD.encode(raw));
    assert!(run(b).unwrap_err().contains("hash mismatch"));
}
#[test]
fn canonical_claim_domain_and_trailing_bytes_are_enforced() {
    for mode in 0..3 {
        let mut b = bundle();
        let mut p = hex::decode(b["envelope"]["payload"].as_str().unwrap()).unwrap();
        match mode {
            0 => p[0] ^= 1,
            1 => p.push(0),
            _ => {
                p.pop();
            }
        }
        b["envelope"]["payload"] = json!(hex::encode(p));
        assert!(run(b).is_err());
    }
}
#[test]
fn signed_fail_outcome_is_preserved() {
    use attestation_protocol::{Claim, MAX_CLAIM_BYTES, Outcome};
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};
    let key = SigningKey::from_bytes(&[7; 32]);
    let report = b"failing tests";
    let claim = Claim::new(
        "owner/project",
        [1; 20],
        "0.6.7",
        Outcome::Fail,
        Sha256::digest(report).into(),
    )
    .unwrap();
    let mut buf = [0; MAX_CLAIM_BYTES];
    let n = claim.encode(&mut buf);
    let payload = &buf[..n];
    let public = hex::encode(key.verifying_key().to_bytes());
    let b = json!({"envelope":{"signer":public,"signature":hex::encode(key.sign(&Sha256::digest(payload)).to_bytes()),"payload":hex::encode(payload)},"trusted_signer":public,"report_base64":STANDARD.encode(report),"registry":null});
    let r = run(b).unwrap();
    assert_eq!(r["claim"]["outcome"], "fail");
    assert_eq!(r["local"]["signature_valid"], true);
}
#[test]
fn input_limits_malformed_hex_and_unknown_fields_fail() {
    assert!(verify_json(&vec![0; 4194305]).get("error").is_some());
    let mut b = bundle();
    b["envelope"]["extra"] = json!(true);
    assert!(verify_json(b.to_string().as_bytes()).get("error").is_some());
    let mut b = bundle();
    b["trusted_signer"] = json!("not-hex");
    assert!(run(b).is_err());
}
