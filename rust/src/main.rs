use std::{
    io::{Read, Write},
    process::ExitCode,
};
fn main() -> ExitCode {
    let mut input = Vec::new();
    if let Err(e) = std::io::stdin()
        .take(avm_build_attestation_dashboard::LIMIT as u64 + 1)
        .read_to_end(&mut input)
    {
        eprintln!("{e}");
        return ExitCode::FAILURE;
    }
    let result = avm_build_attestation_dashboard::verify_json(&input);
    let _ = writeln!(std::io::stdout(), "{}", result);
    if result.get("error").is_some() {
        ExitCode::FAILURE
    } else if result["ok"]["verdict"] == "local_and_registry_verified" {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}
