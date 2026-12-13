import fs from 'node:fs';import{execFileSync}from'node:child_process';
if(!process.argv.includes('--skip-rust'))execFileSync(process.env.CARGO||process.env.HOME+'/.cargo/bin/cargo',['build','--release','--locked','--target','wasm32-unknown-unknown','-p','avm-build-attestation-dashboard','--lib'],{stdio:'inherit'});
const assets={};for(const[name,type]of[['index.html','text/html; charset=utf-8'],['style.css','text/css; charset=utf-8'],['app.js','text/javascript; charset=utf-8'],['engine.js','text/javascript; charset=utf-8'],['bundle.js','text/javascript; charset=utf-8']])assets['/'+name]={body:fs.readFileSync('web/'+name,'utf8'),type};
assets['/demo-bundle.json']={body:fs.readFileSync('examples/demo-bundle.json','utf8'),type:'application/json'};
assets['/verifier.wasm']={body:fs.readFileSync('target/wasm32-unknown-unknown/release/avm_build_attestation_dashboard.wasm').toString('base64'),type:'application/wasm',base64:true};
fs.mkdirSync('build/public',{recursive:true});for(const[path,a]of Object.entries(assets))fs.writeFileSync('build/public'+path,a.base64?Buffer.from(a.body,'base64'):a.body);
fs.mkdirSync('dist/server',{recursive:true});fs.writeFileSync('dist/server/index.js',fs.readFileSync('worker/api.js','utf8').replace(/^export /gm,'')+'\nconst assets='+JSON.stringify(assets)+';\n'+fs.readFileSync('worker/handler.js','utf8'));
console.log('Built Rust WASM dashboard');
