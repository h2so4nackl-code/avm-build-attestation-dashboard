import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import{createEngine}from'../web/engine.js';import{registryApi}from'../worker/api.js';
const demo=JSON.parse(fs.readFileSync('examples/demo-bundle.json','utf8'));
const wasm=fs.readFileSync('build/public/verifier.wasm');
test('Rust WASM accepts the public demo and rejects changed report bytes',async()=>{const engine=await createEngine(wasm);assert.equal(engine(demo).verdict,'local_and_registry_verified');assert.equal(engine({...demo,report_base64:Buffer.from('modified').toString('base64')}).verdict,'local_verification_failed');assert.equal(engine(demo).local.signature_valid,true);});
test('Rust WASM agrees with native expected identifiers',async()=>{const engine=await createEngine(wasm);assert.equal(engine(demo).attestation_id,'dfc689234e50358bd337a70ee7183007725bfe68ad7633ee01a0db9f5150bc09');assert.equal(engine({...demo,registry:null}).registry.status,'not_checked');});
function response(edges,more=false,cursor=null){return{data:{blockchain:{avm_events:{edges:edges.map(node=>({node})),pageInfo:{hasNextPage:more,endCursor:cursor}}}}};}
test('reader only queries the fixed host and both address components',async()=>{let count=0;const result=await registryApi(demo.registry.address,async(url,options)=>{assert.ok(url.startsWith('https://shellnet.ackinacki.org/'));count++;if(url.includes('/v2/account'))return Response.json(demo.registry.account);const body=JSON.parse(options.body);assert.equal(body.variables.d,demo.registry.address.split(':')[0]);assert.equal(body.variables.a,demo.registry.address.split(':')[1]);assert.ok(body.query.includes('attestation.registered'));return Response.json(response(demo.registry.events));});assert.equal(count,2);assert.equal(result.events.length,1);assert.equal(result.events_complete,true);});
test('reader follows valid pagination',async()=>{let pages=0;await registryApi(demo.registry.address,async(url,options)=>{if(url.includes('/v2/account'))return Response.json(demo.registry.account);const after=JSON.parse(options.body).variables.after;pages++;if(pages===1)return Response.json(response(demo.registry.events,true,demo.registry.events[0].chain_order));assert.equal(after,demo.registry.events[0].chain_order);return Response.json(response([]));});assert.equal(pages,2);});
test('reader rejects wrong sources, repeated cursors and upstream errors',async()=>{for(const mode of ['source','cursor','error'])await assert.rejects(registryApi(demo.registry.address,async url=>{if(url.includes('/v2/account'))return Response.json(demo.registry.account);if(mode==='error')return Response.json({errors:[{message:'partial'}]});const node=structuredClone(demo.registry.events[0]);if(mode==='source')node.src_dapp_id='0'.repeat(64);return Response.json(response([node],mode==='cursor','wrong'));}));});
test('invalid addresses produce no network requests',async()=>{await assert.rejects(registryApi('https://evil.example',()=>{throw Error('unexpected fetch');}),/invalid/);});

test('portable evidence reproduces the saved result only with the independent anchor',async()=>{
  const {exportBundle,readBundle,registryForReplay}=await import('../web/bundle.js');
  const engine=await createEngine(wasm);
  const loaded=readBundle(exportBundle(demo));
  assert.equal(loaded.trusted_signer,undefined);
  assert.equal(loaded.result,undefined);
  assert.equal(loaded.report_base64,demo.report_base64);
  const input={envelope:loaded.envelope,report_base64:loaded.report_base64,
    registry:registryForReplay(loaded.registry,demo.registry.address,demo.registry.expected_code_hash)};
  assert.deepEqual(engine({...input,trusted_signer:demo.trusted_signer}),engine(demo));
  assert.equal(engine({...input,trusted_signer:'ab'.repeat(32)}).verdict,'local_verification_failed');
  assert.equal(engine({...input,report_base64:Buffer.from('modified').toString('base64'),
    trusted_signer:demo.trusted_signer}).verdict,'local_verification_failed');
});

test('portable evidence refuses changed pins, trust fields and unsupported shapes',async()=>{
  const {BUNDLE_LIMIT,exportBundle,readBundle,registryForReplay}=await import('../web/bundle.js');
  const load=()=>readBundle(exportBundle(demo));
  const evidence=load();
  const pin=evidence.registry;
  const [d,a]=pin.address.split(':');
  assert.throws(()=>registryForReplay(pin,'ab'.repeat(32)+':'+a,pin.expected_code_hash),/nu coincid/);
  assert.throws(()=>registryForReplay(pin,d+':'+a,'ab'.repeat(32)),/nu coincid/);
  assert.throws(()=>readBundle(JSON.stringify({...evidence,trusted_signer:demo.trusted_signer})),/Format/);
  assert.throws(()=>readBundle(JSON.stringify({...evidence,registry:{...pin,events_complete:'true'}})),/format invalid/);
  assert.throws(()=>readBundle('a'.repeat(BUNDLE_LIMIT+1)),/4 MiB/);
  const local=readBundle(exportBundle({...demo,registry:null}));
  assert.equal(registryForReplay(local.registry,pin.address,pin.expected_code_hash),null);
});
