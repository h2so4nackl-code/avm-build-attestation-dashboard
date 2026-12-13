const schema = 'avm-attestation-evidence-bundle/v1';
export const BUNDLE_LIMIT = 4 * 1024 * 1024;
const hash = /^[a-f0-9]{64}$/i;
const fullAddress = /^[a-f0-9]{64}:[a-f0-9]{64}$/i;
const keys = (value, wanted) => value !== null && typeof value === 'object' &&
  !Array.isArray(value) && Object.keys(value).length === wanted.length &&
  wanted.every(key => Object.hasOwn(value, key));

export function readBundle(text) {
  if (new TextEncoder().encode(text).length > BUNDLE_LIMIT)
    throw Error('Pachetul depășește 4 MiB.');
  const doc = JSON.parse(text);
  if (!keys(doc, ['schema', 'envelope', 'report_base64', 'registry']) || doc.schema !== schema)
    throw Error('Format de pachet necunoscut.');
  if (!keys(doc.envelope, ['signer', 'signature', 'payload']) ||
    !Object.values(doc.envelope).every(v => typeof v === 'string') ||
    new TextEncoder().encode(JSON.stringify(doc.envelope)).length > 4096 ||
    typeof doc.report_base64 !== 'string' || doc.report_base64.length > 1398104)
    throw Error('Atestare sau raport invalid în pachet.');
  if (doc.registry !== null &&
    (!keys(doc.registry, ['address', 'expected_code_hash', 'account', 'events', 'events_complete']) ||
     typeof doc.registry.address !== 'string' || !fullAddress.test(doc.registry.address) ||
     typeof doc.registry.expected_code_hash !== 'string' || !hash.test(doc.registry.expected_code_hash) ||
     typeof doc.registry.events_complete !== 'boolean' || !Array.isArray(doc.registry.events)))
    throw Error('Dovezile registrului din pachet au un format invalid.');
  return doc;
}

export function exportBundle(input) {
  // A trust anchor is an independent verifier input, not portable evidence.
  const text = JSON.stringify({schema, envelope: input.envelope, report_base64: input.report_base64,
    registry: input.registry});
  readBundle(text);
  return text;
}

export function registryForReplay(evidence, address, code) {
  if (evidence === null) return null;
  if (evidence.address.toLowerCase() !== address.trim().toLowerCase() ||
      evidence.expected_code_hash.toLowerCase() !== code.trim().toLowerCase())
    throw Error('Adresa și codul registrului din pachet nu coincid cu valorile așteptate.');
  return {...evidence, address:address.trim().toLowerCase(), expected_code_hash:code.trim().toLowerCase()};
}
