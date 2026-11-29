#![deny(unsafe_code)]
use attestation_protocol::Claim;
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
pub const LIMIT: usize = 4 * 1024 * 1024;
pub const REGISTRY_ADDRESS: &str = "0198989ed35cfe90753aafcb8fddc552d14e4aafce672bb6f2c546c473fba407:0198989ed35cfe90753aafcb8fddc552d14e4aafce672bb6f2c546c473fba407";
pub const REGISTRY_CODE: &str = "ffb3d909b08dec307f522ef40eaa33463177117ad9ae75463a9c68aacfb92246";
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub signer: String,
    pub signature: String,
    pub payload: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    pub address: String,
    pub expected_code_hash: String,
    pub account: Value,
    pub events: Vec<Value>,
    pub events_complete: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub envelope: Envelope,
    pub trusted_signer: String,
    pub report_base64: String,
    pub registry: Option<Registry>,
}
fn fixed<const N: usize>(s: &str) -> Result<[u8; N], String> {
    let mut out = [0; N];
    hex::decode_to_slice(s, &mut out).map_err(|_| format!("expected {N} bytes of hexadecimal"))?;
    Ok(out)
}
fn full_address(s: &str) -> Result<String, String> {
    let (d, a) = s.split_once(':').ok_or("expected full registry address")?;
    Ok(format!(
        "{}:{}",
        hex::encode(fixed::<32>(d)?),
        hex::encode(fixed::<32>(a)?)
    ))
}
pub fn verify(input: &Input) -> Result<Value, String> {
    let payload = hex::decode(&input.envelope.payload).map_err(|_| "invalid payload hex")?;
    let claim = Claim::decode(&payload).ok_or("invalid canonical claim")?;
    let id: [u8; 32] = Sha256::digest(&payload).into();
    let signer = fixed::<32>(&input.envelope.signer)?;
    let trusted = fixed::<32>(input.trusted_signer.trim())?;
    let sig = fixed::<64>(&input.envelope.signature)?;
    let key = VerifyingKey::from_bytes(&signer).map_err(|_| "invalid Ed25519 public key")?;
    let signature_valid = key.verify_strict(&id, &Signature::from_bytes(&sig)).is_ok();
    let signer_trusted = signer == trusted;
    let report = STANDARD
        .decode(&input.report_base64)
        .map_err(|_| "invalid report base64")?;
    if report.len() > 1024 * 1024 {
        return Err("report exceeds 1 MiB".into());
    }
    let report_hash: [u8; 32] = Sha256::digest(&report).into();
    let report_matches = &report_hash == claim.report_sha256();
    let local_valid = signature_valid && signer_trusted && report_matches;
    let registry = match &input.registry {
        Some(r) => check_registry(r, &input.envelope, &id, &signer)?,
        None => json!({"status":"not_checked"}),
    };
    let verdict = if !local_valid {
        "local_verification_failed"
    } else if registry["status"] == "verified" {
        "local_and_registry_verified"
    } else {
        "local_verified_registry_incomplete"
    };
    Ok(
        json!({"format":"avm-build-attestation-dashboard/v1","verdict":verdict,
 "local":{"signature_valid":signature_valid,"signer_trusted":signer_trusted,"report_matches":report_matches,"report_bytes":report.len(),"computed_report_sha256":hex::encode(report_hash)},
 "claim":{"repository":claim.repository(),"commit":hex::encode(claim.commit()),"report_sdk":claim.report_sdk(),"outcome":claim.outcome().label(),"report_sha256":hex::encode(claim.report_sha256())},
 "signer":hex::encode(signer),"attestation_id":hex::encode(id),"registry":registry,
 "scope":"signature_report_bytes_and_optional_reader_evidence","build_execution":"not_rerun","repository_commit_existence":"not_checked"}),
    )
}
fn check_registry(
    registry: &Registry,
    envelope: &Envelope,
    id: &[u8; 32],
    signer: &[u8; 32],
) -> Result<Value, String> {
    let address = full_address(&registry.address)?;
    let (dapp, account_id) = address.split_once(':').unwrap();
    let expected = hex::encode(fixed::<32>(&registry.expected_code_hash)?);
    let account = avm_shellnet_explorer::decode_account(&registry.account)?;
    if account["account_id"] != account_id {
        return Err("registry snapshot belongs to another account".into());
    }
    let raw = STANDARD
        .decode(
            registry.account["boc"]
                .as_str()
                .ok_or("missing account boc")?,
        )
        .map_err(|_| "invalid account boc")?;
    let length = account["data_bytes"].as_u64().ok_or("missing state size")? as usize;
    let state = &raw[raw.len().checked_sub(length).ok_or("invalid state size")?..];
    let code_matches = account["code_hash"] == expected && account["state"] == "active";
    if state.len() < 64 || (state.len() - 64) % 32 != 0 || (state.len() - 64) / 32 > 256 {
        return Err("unsupported registry state layout".into());
    }
    let state_signer_matches = &state[32..64] == signer;
    let state_contains_id = state[64..].chunks_exact(32).any(|entry| entry == id);
    let mut matches = Vec::new();
    let mut previous: Option<&str> = None;
    if registry.events.len() > 256 {
        return Err("registry event count exceeds 256".into());
    }
    for event in &registry.events {
        if event["src_dapp_id"] != dapp
            || event["src_account"] != account_id
            || event["event_name"] != "attestation.registered"
        {
            return Err("registration event belongs to another address or event name".into());
        }
        let order = event["chain_order"]
            .as_str()
            .ok_or("missing event chain_order")?;
        if order.is_empty() || previous.is_some_and(|p| order <= p) {
            return Err("registration events not strictly ordered".into());
        }
        previous = Some(order);
        let fields = event["fields"]
            .as_array()
            .ok_or("missing registration fields")?;
        let mut values = BTreeMap::new();
        for f in fields {
            let name = f["name"].as_str().ok_or("invalid field name")?;
            if f["type"] != "data"
                || values
                    .insert(name, f["value"].as_str().ok_or("invalid field value")?)
                    .is_some()
            {
                return Err("invalid or duplicate registration fields".into());
            }
        }
        let event_id = fixed::<32>(values.get("id").ok_or("missing event ID")?)?;
        let topics = event["topics"].as_array().ok_or("missing event topics")?;
        if topics.len() != 1 || fixed::<32>(topics[0].as_str().ok_or("invalid topic")?)? != event_id
        {
            return Err("registration topic and ID disagree".into());
        }
        if &event_id == id {
            let payload = hex::decode(values.get("payload").ok_or("missing event payload")?)
                .map_err(|_| "invalid event payload")?;
            let signature = fixed::<64>(values.get("signature").ok_or("missing event signature")?)?;
            if payload != hex::decode(&envelope.payload).unwrap()
                || signature != fixed::<64>(&envelope.signature)?
            {
                return Err("registration event conflicts with local attestation".into());
            }
            matches.push(json!({"chain_order":order,"time":event["time"]}));
        }
    }
    let event_matched = !matches.is_empty();
    let status = if code_matches && state_signer_matches && state_contains_id && event_matched {
        "verified"
    } else {
        "incomplete_or_mismatch"
    };
    Ok(
        json!({"status":status,"address":address,"expected_code_hash":expected,"observed_code_hash":account["code_hash"],"code_matches":code_matches,"state_signer_matches":state_signer_matches,"state_contains_id":state_contains_id,"event_matched":event_matched,"events_complete_as_reported":registry.events_complete,"matching_events":matches,"state_bytes":length,"data_hash_verified":true,"trust":"Block Manager readback; offline snapshots not authenticated"}),
    )
}
pub fn verify_json(bytes: &[u8]) -> Value {
    if bytes.len() > LIMIT {
        return json!({"error":"input exceeds 4 MiB"});
    }
    match serde_json::from_slice::<Input>(bytes)
        .map_err(|e| e.to_string())
        .and_then(|i| verify(&i))
    {
        Ok(v) => json!({"ok":v}),
        Err(e) => json!({"error":e}),
    }
}
#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
mod wasm {
    use std::cell::RefCell;
    thread_local! {static INPUT:RefCell<Vec<u8>>=const{RefCell::new(Vec::new())};static OUTPUT:RefCell<Vec<u8>>=const{RefCell::new(Vec::new())};}
    #[unsafe(no_mangle)]
    pub extern "C" fn reset() {
        INPUT.with(|b| b.borrow_mut().clear());
        OUTPUT.with(|b| b.borrow_mut().clear());
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn push_byte(byte: u32) {
        INPUT.with(|b| {
            let mut b = b.borrow_mut();
            if b.len() <= super::LIMIT {
                b.push(byte as u8);
            }
        });
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn execute() {
        let value = INPUT.with(|b| super::verify_json(&b.borrow()));
        OUTPUT.with(|b| *b.borrow_mut() = serde_json::to_vec(&value).unwrap());
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn result_len() -> usize {
        OUTPUT.with(|b| b.borrow().len())
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn result_byte(i: usize) -> u32 {
        OUTPUT.with(|b| b.borrow().get(i).copied().unwrap_or(0) as u32)
    }
}
