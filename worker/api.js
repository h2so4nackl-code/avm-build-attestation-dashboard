export const READER='https://shellnet.ackinacki.org';
const ADDRESS=/^[a-f0-9]{64}:[a-f0-9]{64}$/;
async function upstream(path,body,fetcher,signal){const response=await fetcher(READER+path,{signal,headers:body?{'Content-Type':'application/json'}:{},...(body?{method:'POST',body:JSON.stringify(body)}:{})});if(!response.ok)throw Error('Block Manager HTTP '+response.status);const text=await response.text();if(text.length>16777216)throw Error('Răspuns prea mare');return JSON.parse(text);}
export async function registryApi(address,fetcher=fetch){if(!ADDRESS.test(address??''))throw Error('Adresă invalidă');const[d,a]=address.split(':'),controller=new AbortController(),timer=setTimeout(()=>controller.abort(),25000);try{
 const account=await upstream(`/v2/account?dapp_id=${d}&account_id=${a}`,null,fetcher,controller.signal);
 const events=[];let after=null,complete=false;
 for(let page=0;page<6;page++){
 const query='query($d:String,$a:String,$after:String){blockchain{avm_events(src_dapp_id:$d,src_account:$a,event_name:"attestation.registered",first:50,after:$after){pageInfo{hasNextPage endCursor}edges{node{chain_order time event_name src_dapp_id src_account topics fields{name type value}}}}}}';
 const response=await upstream('/graphql',{query,variables:{d,a,after}},fetcher,controller.signal);if(response.errors?.length)throw Error('Interogarea evenimentelor a eșuat');const p=response.data?.blockchain?.avm_events;if(!Array.isArray(p?.edges)||p.edges.length>50||typeof p.pageInfo?.hasNextPage!=='boolean')throw Error('Paginare invalidă');let last=after;
 for(const edge of p.edges){const n=edge.node;if(n?.src_dapp_id!==d||n.src_account!==a||n.event_name!=='attestation.registered'||typeof n.chain_order!=='string'||(last!==null&&n.chain_order<=last))throw Error('Eveniment invalid sau cursor repetat');last=n.chain_order;events.push(n);if(events.length>256)throw Error('Limita de 256 de evenimente a fost depășită');}
 if(!p.pageInfo.hasNextPage){complete=true;break;}if(!p.edges.length||p.pageInfo.endCursor!==last)throw Error('Cursorul nu avansează');after=last;
 }
 return{account,events,events_complete:complete,read_at:new Date().toISOString()};
 }finally{clearTimeout(timer);}}
