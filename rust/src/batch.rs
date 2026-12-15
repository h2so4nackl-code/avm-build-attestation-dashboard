use avm_build_attestation_dashboard::{Input, LIMIT, verify};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    fs::{self, File},
    io::{Read, Write},
    path::Path,
    process::ExitCode,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchEvidence {
    envelope: avm_build_attestation_dashboard::Envelope,
    report_base64: String,
    #[serde(default, rename = "trusted_signer")]
    _untrusted_signer: Option<serde::de::IgnoredAny>,
    #[serde(default, rename = "registry")]
    _untrusted_registry: Option<serde::de::IgnoredAny>,
}

fn inspect(path: &Path, pin: &str) -> Result<Value, &'static str> {
    let metadata = fs::symlink_metadata(path).map_err(|_| "input_unavailable")?;
    if !metadata.is_file() || metadata.len() > LIMIT as u64 {
        return Err("not_a_regular_file_or_too_large");
    }
    let mut buf = Vec::new();
    File::open(path)
        .map_err(|_| "input_unavailable")?
        .take(LIMIT as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "input_unavailable")?;
    if buf.len() > LIMIT {
        return Err("not_a_regular_file_or_too_large");
    }
    let evidence: BatchEvidence = serde_json::from_slice(&buf).map_err(|_| "invalid_input")?;
    verify(&Input {
        envelope: evidence.envelope,
        trusted_signer: pin.to_owned(),
        report_base64: evidence.report_base64,
        registry: None,
    })
    .map_err(|_| "invalid_evidence")
}

pub fn run(args: &[OsString]) -> ExitCode {
    if args.len() == 1 && args[0] == "--version" {
        println!(
            "avm-build-attestation-dashboard {}",
            env!("CARGO_PKG_VERSION")
        );
        return ExitCode::SUCCESS;
    }
    let [cmd, flag, pin, files @ ..] = args else {
        return usage();
    };
    let Some(pin) = pin.to_str() else {
        return usage();
    };
    if cmd != "review-batch"
        || flag != "--trusted-signer"
        || pin.len() != 64
        || !pin.bytes().all(|b| b.is_ascii_hexdigit())
        || !(1..=16).contains(&files.len())
    {
        return usage();
    }
    let mut rows = Vec::with_capacity(files.len());
    let mut passed = 0;
    for (i, path) in files.iter().enumerate() {
        let row = match inspect(Path::new(path), pin) {
            Ok(result) => {
                let valid = result["verdict"] == "local_verified_registry_incomplete";
                let outcome = &result["claim"]["outcome"];
                let status = if !valid {
                    "evidence_mismatch"
                } else if outcome == "pass" {
                    passed += 1;
                    "signed_pass"
                } else {
                    "signed_non_pass"
                };
                json!({"input": i + 1, "status": status, "signature_valid":result["local"]["signature_valid"],
                    "signer_matches_pin": result["local"]["signer_trusted"], "report_matches":result["local"]["report_matches"],
                    "signed_build_outcome": if valid {outcome.clone()} else {Value::Null}})
            }
            Err(status) => json!({"input": i + 1, "status": status}),
        };
        rows.push(row);
    }
    let report = json!({"format":"avm-attestation-local-batch/v1","scope":"local_signature_and_report_only",
        "registry":"not_checked", "builds":"not_rerun", "signed_pass_count":passed, "inputs":rows});
    if writeln!(std::io::stdout().lock(), "{report}").is_err() {
        return ExitCode::FAILURE;
    }
    if passed == files.len() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "Usage: avm-build-attestation-dashboard review-batch --trusted-signer HEX FILE [FILE ...]"
    );
    ExitCode::FAILURE
}
