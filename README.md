# AVM Build Attestation Dashboard

A Romanian-language dashboard with a Rust / WebAssembly verification engine for AVM build attestations. Version 5.0.0 supports the `avm-build-attestation/v1` canonical claim and the Build Attestations registry deployed with AVM SDK 0.6.7.

## What it checks

1. Decode the canonical binary claim, enforcing its domain, name restrictions, sizes, outcome and exact end of payload.
2. Compute the attestation ID as SHA-256 of those canonical payload bytes.
3. Verify Ed25519 over the 32-byte attestation ID, using strict verification, and compare the envelope signer with an independently supplied trusted public key.
4. Compute SHA-256 of the exact original report bytes and compare with the signed digest.
5. Optionally check a registry's full DApp/account address, active code hash, BLAKE3-verified state, authorized signer, stored attestation ID and matching registration event (ID, payload, signature and topic).

A signature match, trusted-key match and report match are separate fields. The registry is a separate check. `local_and_registry_verified` requires both local verification and all four registry matches. Missing registration evidence yields an incomplete result, and invalid local evidence never receives an overall verified verdict. A signed `fail` build outcome remains `fail` even when its evidence is valid.

The engine verifies claims and evidence. It does not rerun builds, reproduce artifacts, inspect test semantics, verify GitHub commit existence, or prove that the signing key belongs to a particular human. A signed report hash does not establish reproducibility or maintainer approval.

## Use the dashboard

Click **Încarcă exemplul public** to verify the bundled historical evidence. The example's key is explicitly a sample trust anchor; independently choose a key for your own verification.

To check another attestation, select its JSON envelope, select the original report file and paste a trusted Ed25519 public key (64 hexadecimal characters). The envelope must contain exactly `signer`, `signature` and `payload`, all encoded in hexadecimal. The report can be any file up to 1 MiB; line endings and whitespace are part of its hash. The envelope is limited to 4 KiB and the complete verifier input to 4 MiB.

The advanced registry section accepts a full `dapp_id:account_id` address and expected BLAKE3 code hash. Defaults are the public registry and pinned code used by the bundled example. Click **Compară cu Shellnet live** to retrieve current reader evidence. Changing an input clears the previous verification display. Export JSON downloads the current result, source label and export timestamp.

Selected report/envelope files are read into browser memory and verified in Rust WASM. They are not uploaded to the hosting server. The live proxy receives the public registry address and reads only `https://shellnet.ackinacki.org`. The app has no signing, transaction submission, wallet-key collection or database storage.

## Replay a portable evidence bundle

**Exportă JSON** still exports a verification summary. To reproduce a check
on a different machine or browser, opt in to including the original report,
then use **Exportă pachetul de dovezi**. This separate bounded JSON bundle
contains the exact original report bytes (base64), the signed envelope, and
any account and event snapshots used for the last check. It includes no
independently trusted key or precomputed verdict. The signed envelope still
necessarily includes its signer public key. The bundle exposes the full
report contents to anyone who can read the file; its export is opt-in.

Upload the resulting file under **Pachet de dovezi salvat**, re-enter the
trusted public key from a source separate from the bundle, and verify. When
registry evidence is included, the candidate address and code hash must
match the independently configured expected registry fields. These fields
are not populated from the import. The default expected registry pins are
for the published example; set your own trusted values separately for
another registry. The replay makes no registry request and the interface
labels it as saved evidence, not live readback. A passing replay validates
the supplied evidence against those values, not its freshness, provenance,
attestation truth, or network finality.

## Local build

Linux or WSL, Rust 1.99.1, Cargo, Node.js with native test runner and curl for the preview's network transport. There are no npm dependencies.

```sh
rustup target add wasm32-unknown-unknown
cargo test --locked
node scripts/build.mjs
node --test tests/*.test.mjs
npm run dev -- --port 3000
```

Open `http://localhost:3000`. `npm run dev` runs the built Worker and supplies a curl-backed read-only transport for local development. Production uses the Worker platform's fetch implementation. `node scripts/build.mjs --skip-rust` only rebuilds web assets from an already compiled WASM binary.

The Rust library also has a native JSON entrypoint.

```sh
cargo run --locked -p avm-build-attestation-dashboard \
  < examples/demo-bundle.json
```

It accepts the `Input` JSON structure in `rust/src/lib.rs`. Exit codes are 0 for a full local-and-registry match, 2 for local failure or incomplete registry evidence, and 1 for malformed or unsupported input. Output is `{ "ok": result }` or `{ "error": message }`.

## Provenance and format

`protocol/` is copied from the user's Build Attestations project archive, `avm-build-attestations-sdk-0.6.7-shellnet.zip`. The bundled attestation, public signer, exact report bytes, registration event and registry WASM come from that archive; the raw account snapshot was read afresh for this dashboard. No private signing key is included. `examples/demo-bundle.json` combines these public inputs and is served as the demonstration asset.

The canonical payload encodes a domain, repository, 20-byte commit, SDK label, pass/fail byte and 32-byte report digest. Ed25519 signs `SHA256(payload)`, not the JSON envelope or the report directly. `signature` is 64 bytes, `signer` 32 bytes.

The sample attests historical Subscription Hub report bytes. Its signed SDK label is `avm-dev-2662a32e7c91-sdk-93e34e16e449`, preserved in the interface; deploying the registry with SDK 0.6.7 does not update or requalify that historical report. The default registry address is:

```text
0198989ed35cfe90753aafcb8fddc552d14e4aafce672bb6f2c546c473fba407:0198989ed35cfe90753aafcb8fddc552d14e4aafce672bb6f2c546c473fba407
```

Its expected active WASM BLAKE3 is `ffb3d909b08dec307f522ef40eaa33463177117ad9ae75463a9c68aacfb92246`. Registry state consists of 32 owner bytes, 32 authorized-signer bytes, and at most 256 32-byte attestation IDs. Merely supplying another code hash does not establish that an unknown contract implements this layout or those semantics.

The account decoder is pinned to [Explorer commit e8abb551](https://github.com/h2so4nackl-code/avm-shellnet-explorer/tree/e8abb551ce6668012c314bbb7932ed122ffc3da9/rust). The account and event API follows the SDK's [pinned Shellnet documentation](https://github.com/gosh-sh/avm-sdk/blob/6adc85f1ff3764e5735e14426f5ffd2b21a8deb2/docs/network.md#read-accounts-and-events).

## Readback limits

Registry account and event reads are separate, without an atomic snapshot. The Block Manager is the trust source for live readback and finalized-block indexing. Saved snapshots do not establish freshness or authenticate a server. The reader scans ascending pages of up to 50 matching registration events, with address/event-name/cursor checks, a 256-event limit, six-page maximum, 25-second shared timeout and 16 MiB per upstream response. Indexing can omit late events below a cursor already passed. `events_complete_as_reported` records the reader's paging flag; it is not a proof of completeness. A matching event can establish observed inclusion without requiring an exhaustive list.

Malformed account bytes, corrupted state hashes, wrong event sources, conflicting payloads and invalid pagination fail explicitly. An empty event list or an expected-code mismatch cannot produce a complete registry verification. The code hash and state comparison do not independently prove validator consensus or network finality.

## Validation

On 30 November 2026, 13 Rust tests (two canonical-protocol tests and 11 verification tests) and six Node tests passed. Node tests exercise the actual compiled WASM and the paginated reader. `evidence/native-verification.json` records the native check of the bundled example. Browser QA verified the saved example, the live Shellnet comparison and rejection of a different trusted public key. Live public readback required no transactions.

## Hosting

`scripts/build.mjs` emits the Cloudflare Worker module at `dist/server/index.js`, embedding the HTML, CSS, JS, example and compiled Rust WASM. The Worker only serves these assets and the fixed-host read-only proxy. The configured hosted Site starts owner-private. The public GitHub repository provides source and local build instructions; that does not make the hosted Site public. For another deployment, use your own hosting identity rather than reusing the owner's `.openai/hosting.json` project ID.

## Review multiple attestations offline (v3.0.0)

`cargo run --locked -p avm-build-attestation-dashboard -- review-batch --trusted-signer HEX examples/demo-bundle.json`

Replace HEX with a trusted public key from an independent source. For the
historical demo only, use the public key in `examples/signer.pub`.
Pass 1–16 native JSON inputs, each at most 4 MiB. The batch ignores the
bundles' own trust fields and registry snapshots. It checks signatures and
report bytes, preserves the signed build outcome, and reports files by order
without printing names, claims, or report contents. A signed failure does
not pass. Exit 0 means every input is a valid signed `pass`; exit 2 means at
least one input could not pass, with a row for each input; exit 1 is usage or
output failure. This does not re-run the build, verify registry state or
confirm that a repository commit exists. The web and native stdin entrypoints
are unchanged.

### Offline review safeguards

A repeated valid signed claim is reported as duplicate_signed_claim and points to its first input. It never counts as a second signed pass; a batch containing a duplicate exits with status 2. Different JSON formatting or untrusted metadata does not make a claim distinct.
