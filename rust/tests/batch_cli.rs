use serde_json::Value;
use std::{fs, path::Path, process::Command};

#[test]
fn batch_uses_independent_pin_and_preserves_partial_results_without_paths() {
    let demo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../examples/demo-bundle.json");
    let fixture: Value = serde_json::from_slice(&fs::read(&demo).unwrap()).unwrap();
    let pin = fixture["trusted_signer"].as_str().unwrap().to_owned();
    let private = std::env::temp_dir().join(format!("PRIVATE-ATTEST-{}", std::process::id()));
    fs::create_dir(&private).unwrap();
    let replaced = private.join("replaced.json");
    let mut candidate = fixture;
    candidate["trusted_signer"] = Value::String("ff".repeat(32));
    candidate["registry"] = Value::String("untrusted snapshot".into());
    fs::write(&replaced, candidate.to_string()).unwrap();
    let bin = env!("CARGO_BIN_EXE_avm-build-attestation-dashboard");
    let output = Command::new(bin)
        .args(["review-batch", "--trusted-signer", &pin])
        .arg(&replaced)
        .arg(private.join("missing.json"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let bytes = String::from_utf8(output.stdout).unwrap();
    let v: Value = serde_json::from_str(&bytes).unwrap();
    assert_eq!(v["inputs"][0]["status"], "signed_pass");
    assert_eq!(v["inputs"][1]["status"], "input_unavailable");
    assert_eq!(v["registry"], "not_checked");
    assert!(!bytes.contains("PRIVATE-ATTEST"));
    let bad = Command::new(bin)
        .args(["review-batch", "--trusted-signer", &"ff".repeat(32)])
        .arg(&demo)
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
    let bad: Value = serde_json::from_slice(&bad.stdout).unwrap();
    assert_eq!(bad["inputs"][0]["status"], "evidence_mismatch");
    assert_eq!(bad["inputs"][0]["signed_build_outcome"], Value::Null);
    let repeat = Command::new(bin)
        .args(["review-batch", "--trusted-signer", &pin])
        .arg(&demo)
        .arg(&replaced)
        .output()
        .unwrap();
    assert_eq!(repeat.status.code(), Some(2));
    let repeat: Value = serde_json::from_slice(&repeat.stdout).unwrap();
    assert_eq!(repeat["signed_pass_count"], 1);
    assert_eq!(repeat["inputs"][1]["status"], "duplicate_signed_claim");
    assert_eq!(repeat["inputs"][1]["first_input"], 1);
    fs::remove_dir_all(&private).unwrap();
}
