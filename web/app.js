import {createEngine} from './engine.js';
import {BUNDLE_LIMIT, exportBundle, readBundle, registryForReplay} from './bundle.js';
const $=id=>document.getElementById(id);
const DEFAULT_ADDRESS='0198989ed35cfe90753aafcb8fddc552d14e4aafce672bb6f2c546c473fba407:0198989ed35cfe90753aafcb8fddc552d14e4aafce672bb6f2c546c473fba407';
const DEFAULT_CODE='ffb3d909b08dec307f522ef40eaa33463177117ad9ae75463a9c68aacfb92246';
$('address').value=DEFAULT_ADDRESS;$('code').value=DEFAULT_CODE;
let engine,envelope,report,registry=null,importedRegistry=null,last=null,lastInput=null,source='Fără dovezi',busy=false;
const status=text=>$('input-status').textContent=text;
function controls(){for(const el of document.querySelectorAll('input,textarea,button'))el.disabled=busy||!engine;$('download').disabled=busy||!last;$('download-bundle').disabled=busy||!lastInput||!$('include-original').checked;}
function clear(){last=null;lastInput=null;$('include-original').checked=false;controls();$('claim-panel').hidden=true;$('evidence-panel').hidden=true;$('summary').className='panel summary';$('verdict').textContent='Verificare necesară';$('context').textContent='Dovezile s-au schimbat. Rulează din nou verificarea.';for(const id of ['signature','report-result','registry-result'])$(id).textContent='În așteptare';$('registry-detail').textContent='Cod, semnatar, stare și eveniment';}
function rows(target,values){target.replaceChildren();for(const [key,value]of values){const dt=document.createElement('dt'),dd=document.createElement('dd');dt.textContent=key;dd.textContent=String(value);target.append(dt,dd);}}
function render(r,checkedInput){last=r;lastInput=checkedInput;$('include-original').checked=false;$('summary').className='panel summary '+(r.verdict==='local_verification_failed'?'bad':r.verdict==='local_and_registry_verified'?'good':'partial');$('verdict').textContent=({'local_verification_failed':'Verificare locală eșuată','local_and_registry_verified':'Dovezi locale și registru verificate','local_verified_registry_incomplete':'Dovezi locale valide · registru incomplet'})[r.verdict];$('context').textContent=source+' · Calcul criptografic în Rust / WebAssembly.';
$('signature').textContent=r.local.signature_valid&&r.local.signer_trusted?'Validă · cheie acceptată':!r.local.signature_valid?'Semnătură invalidă':'Cheie de încredere diferită';$('report-result').textContent=r.local.report_matches?'Hash identic':'Hash diferit';$('registry-result').textContent=r.registry.status==='verified'?'Potrivire completă':r.registry.status==='not_checked'?'Neverificat':'Incomplet / nepotrivire';$('registry-detail').textContent=r.registry.status==='not_checked'?'Folosește compararea live.':`Cod ${r.registry.code_matches?'✓':'✗'} · Semnatar ${r.registry.state_signer_matches?'✓':'✗'} · ID în stare ${r.registry.state_contains_id?'✓':'✗'} · Eveniment ${r.registry.event_matched?'✓':'✗'}`;
rows($('claim'),[['Repository',r.claim.repository],['Commit declarat',r.claim.commit],['SDK declarat',r.claim.report_sdk],['Rezultat declarat',r.claim.outcome==='pass'?'PASS — declarație semnată':'FAIL — declarație semnată']]);rows($('evidence'),[['ID atestare',r.attestation_id],['Semnatar',r.signer],['SHA-256 raport',r.local.computed_report_sha256],['Dimensiune raport',r.local.report_bytes+' octeți'],['Adresă registru',r.registry.address??'Neverificată'],['BLAKE3 cod observat',r.registry.observed_code_hash??'Necitit']]);$('claim-panel').hidden=false;$('evidence-panel').hidden=false;$('raw').textContent=JSON.stringify(r,null,2);}
function b64(bytes){let s='';for(let i=0;i<bytes.length;i+=8192)s+=String.fromCharCode(...bytes.subarray(i,i+8192));return btoa(s);}
function input(){if(!envelope||!report)throw Error('Încarcă atestarea și raportul original.');if(!/^[a-f0-9]{64}$/i.test($('trusted').value.trim()))throw Error('Cheia publică trebuie să aibă 64 de caractere hexazecimale.');return{envelope,trusted_signer:$('trusted').value.trim(),report_base64:report,registry};}
function runVerification(){const checkedInput=input();render(engine(checkedInput),checkedInput);}
async function action(fn){if(busy)return;busy=true;controls();try{await fn();}catch(e){clear();$('verdict').textContent='Verificarea nu a fost finalizată';status(e.message);}finally{busy=false;controls();}}
$('demo').onclick=()=>action(async()=>{const res=await fetch('/demo-bundle.json');if(!res.ok)throw Error('Exemplul nu poate fi încărcat.');const d=await res.json();importedRegistry=null;$('bundle').value='';envelope=d.envelope;report=d.report_base64;registry=d.registry;$('trusted').value=d.trusted_signer;$('address').value=d.registry.address;$('code').value=d.registry.expected_code_hash;$('envelope').value='';$('report').value='';source='Exemplu public · dovezi salvate';runVerification();status('Exemplul este încărcat. Raportul conține rezultatele istorice semnate; SDK-ul declarat este afișat mai sus.');});
$('bundle').onchange=()=>action(async()=>{
  envelope=null;report=null;registry=null;importedRegistry=null;$('trusted').value='';
  $('envelope').value='';$('report').value='';clear();
  const file=$('bundle').files[0];if(!file)return;
  if(file.size>BUNDLE_LIMIT)throw Error('Pachetul depășește 4 MiB.');
  const loaded=readBundle(await file.text());
  envelope=loaded.envelope;report=loaded.report_base64;importedRegistry=loaded.registry;
  source='Pachet importat · dovezi salvate, fără citire live';
  status('Pachet încărcat. Introdu cheia publică de încredere dintr-o sursă independentă.');
});
$('envelope').onchange=()=>action(async()=>{envelope=null;registry=null;importedRegistry=null;$('bundle').value='';clear();const file=$('envelope').files[0];if(!file)return;if(file.size>4096)throw Error('Atestarea depășește 4 KiB.');envelope=JSON.parse(await file.text());source='Fișiere locale';status('Atestare încărcată: '+file.name);});
$('report').onchange=()=>action(async()=>{report=null;registry=null;importedRegistry=null;$('bundle').value='';clear();const file=$('report').files[0];if(!file)return;if(file.size>1048576)throw Error('Raportul depășește 1 MiB.');report=b64(new Uint8Array(await file.arrayBuffer()));source='Fișiere locale';status('Raport încărcat: '+file.name);});
for(const id of ['trusted','address','code'])$(id).oninput=()=>{if(id!=='trusted'){registry=null;if(!importedRegistry&&source.startsWith('Shellnet live'))source='Fișiere locale · fără date live';}clear();status('Date modificate. Verifică din nou.');};
$('verify').onclick=()=>action(async()=>{if(importedRegistry){registry=registryForReplay(importedRegistry,$('address').value,$('code').value);source='Pachet importat · dovezi salvate, fără citire live';}runVerification();status('Verificare finalizată.');});
$('live').onclick=()=>action(async()=>{input();registry=null;clear();status('Citesc contul și evenimentele registrului din Shellnet…');const address=$('address').value.trim().toLowerCase(),code=$('code').value.trim().toLowerCase();if(!/^[a-f0-9]{64}:[a-f0-9]{64}$/.test(address)||!/^[a-f0-9]{64}$/.test(code))throw Error('Adresa sau hash-ul codului este invalid.');const res=await fetch('/api/registry?address='+encodeURIComponent(address),{cache:'no-store'});const d=await res.json();if(!res.ok)throw Error(d.error??'Citirea live a eșuat.');registry={address,expected_code_hash:code,account:d.account,events:d.events,events_complete:d.events_complete};source='Shellnet live · '+new Date(d.read_at).toLocaleString('ro-RO');runVerification();status('Citire live finalizată. Contul și evenimentele sunt citite separat.');});
$('download').onclick=()=>{if(!last)return;const blob=new Blob([JSON.stringify({verified_at:new Date().toISOString(),source,result:last},null,2)],{type:'application/json'}),url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download='avm-attestation-verification.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);};
$('include-original').onchange=controls;
$('download-bundle').onclick=()=>{
  if(!lastInput||!$('include-original').checked)return;
  try {
    const blob=new Blob([exportBundle(lastInput)],{type:'application/json'});
    const url=URL.createObjectURL(blob),a=document.createElement('a');
    a.href=url;a.download='avm-attestation-evidence-bundle.json';a.click();
    setTimeout(()=>URL.revokeObjectURL(url),1000);
  } catch(e) {status(e.message);}
};
try{const res=await fetch('/verifier.wasm');if(!res.ok)throw Error('Motorul Rust nu poate fi încărcat.');engine=await createEngine(await res.arrayBuffer());status('Motorul Rust este pregătit. Alege exemplul public sau fișierele tale.');}catch(e){status(e.message);}controls();
