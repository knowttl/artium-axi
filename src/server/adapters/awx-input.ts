import type { RunnerInput } from '../runner/input.js'
import { protectedResultLimits } from '../config.js'
import { privateOutput, protocolEnvelopeFields } from '../runner/scan.js'

const inputFields = { variables: 'variables', 'extra-vars': 'extra_vars', 'source-vars': 'source_vars', 'module-args': 'module_args', args: 'module_args', 'inputs-file': 'inputs', 'password-file': 'password', 'credential-passwords-file': 'credential_passwords', 'hosts-file': 'hosts', 'configuration-file': 'notification_configuration', 'config-file': 'notification_configuration', 'messages-file': 'messages', 'scm-url': 'scm_url' }

export const awxInputBridge = `const{readFileSync,writeFileSync}=await import('node:fs'),{pathToFileURL}=await import('node:url'),{createRequire}=await import('node:module');
const executable=process.argv[1],argv=process.argv.slice(2),ri=argv.indexOf('--artium-result'),resultFile=ri<0?undefined:argv.splice(ri,2)[1],di=argv.findIndex(a=>a.startsWith('--download=')),download=di<0?undefined:argv.splice(di,1)[0].slice(11);
const req=createRequire(executable),awxMod=req.resolve('@knowttl/awx-axi'),awxUrl=pathToFileURL(awxMod),load=p=>import(new URL(p,awxUrl).href);
const{decode,encode}=await import(pathToFileURL(req.resolve('@toon-format/toon')).href),{parse}=await import(pathToFileURL(createRequire(awxMod).resolve('yaml')).href),{redactValue}=await load('./core/redact.js');
const{values,output:{fields,patterns}}=JSON.parse(readFileSync('awx-input.json','utf8'));
for(const[i,val]of values){const flag=argv[i].split('=',1)[0];let c=val;if(flag==='--extra-vars'){try{const p=parse(val);if(p&&typeof p==='object'&&!Array.isArray(p))c=JSON.stringify(p);}catch{}}argv[i]=flag+'='+c;}
const tokens=patterns.map(([p,m])=>[new RegExp(p,'u'),m]),masks=new Set([...Object.values(fields),...patterns.map(([,m])=>m)]),pf=${JSON.stringify(protocolEnvelopeFields)};
const redact=(v,k='',d=0,p='')=>{if(d===2&&p==='api_response'&&k!=='body'||d===2&&p==='dry_run'&&k!=='payload'&&Object.hasOwn(fields,'raw_body')||(d===1||d===2&&p==='dry_run')&&pf[p]?.includes(k))return v;if((d>1||k==='payload')&&!(d===2&&p==='api_response'&&k==='body')&&Object.hasOwn(fields,k))return fields[k];if(d>1&&k==='changes'&&typeof v==='string'){try{return JSON.stringify(redact(JSON.parse(v),'',d+1));}catch{return '[activity changes redacted]';}}if(['string','number'].includes(typeof v)&&!masks.has(v)){const m=tokens.find(([re])=>re.test(String(v)));if(m)return m[1];}if(d>1&&['variables','source_vars'].includes(k)&&typeof v==='string'){try{return redactValue(parse(v));}catch{return '***';}}if(Array.isArray(v))return v.map(c=>redact(c,'',d+1,k));if(v&&typeof v==='object')return Object.fromEntries(Object.entries(v).map(([n,c])=>[n,redact(c,n,d+1,k)]));return v;};
let downloaded,exceeded=false;const limit=${protectedResultLimits.bytes};
const output=s=>({write(chunk){if(downloaded)return;if(exceeded&&s===process.stdout){s.write(encode({error:'Job output exceeds the managed download limit of '+limit+' bytes',code:'OUTPUT_TOO_LARGE',help:['Run awx-axi job stdout <id> --lines 1-200 to read a range','Run awx-axi job events <id> --failed for the failing tasks only']})+'\\n');return;}s.write(encode({...redact(decode(String(chunk))),input:fields})+'\\n');}});
const{main}=await import(awxUrl.href),bulkDelete=argv[0]==='inventory'&&argv[1]==='host-bulk-delete';let guardedTransport;
const statusOnly=sent=>sent.catch(e=>{const status={AUTH_REQUIRED:401,FORBIDDEN:403}[e?.code];if(!status)throw e;return{status};});
if(download!==undefined){
  const[{resolveController,requireCredential},{HttpTransport,isReadOnly,interpretText},{errorForResponse},{createTlsFetch},{redact:redactLog},http,https]=await Promise.all([load('./core/auth.js'),load('./core/transport.js'),load('./core/errors.js'),load('./core/tls-fetch.js'),load('./core/redact.js'),import('node:http'),import('node:https')]);
  guardedTransport=(env,signal,diagnostics)=>{const cfg=resolveController(env,{}),cred=requireCredential(env,{});const send=(u,init,cb)=>(new URL(u).protocol==='http:'?http:https).request(u,init,inc=>{let seen=0;inc.on('data',c=>{seen+=c.length;if(seen>limit&&!exceeded){exceeded=true;inc.destroy(new Error('download limit'));}});cb(inc);});const baseFetch=createTlsFetch(cfg.verifySsl,send);const fetch=async(u,init)=>{const t=new URL(u);if(!/\\/stdout\\/$/.test(t.pathname))return baseFetch(u,init);t.searchParams.set('format','txt_download');const res=await baseFetch(t.toString(),{...init,headers:{...init.headers,Accept:'text/plain'}});if(res.status!==200)return res;const text=redactLog(await res.text());writeFileSync(resultFile,text,{mode:0o600,flag:'wx'});const lines=text===''?0:text.split('\\n').length-(text.endsWith('\\n')?1:0);downloaded={bytes:Buffer.byteLength(text),lines};return new Response(JSON.stringify({content:'',range:{start:0,end:lines,absolute_end:lines}}),{status:200,headers:{'content-type':'application/json'}});};const tr=new HttpTransport({baseUrl:cfg.baseUrl,apiBasePath:cfg.apiBasePath,verifySsl:cfg.verifySsl,authorization:'Bearer '+cred.token,readOnly:isReadOnly(env),env,signal,diagnostics,fetch});tr.getText=async(r,q)=>{const res=await tr.get(r,q);if(res.status!==200)throw errorForResponse(res,{subject:'Job stdout download'});return interpretText(res);};return tr;};
}else if(resultFile||bulkDelete){
  const[{createTransport},{AwxAxiError}]=await Promise.all([load('./core/auth.js'),load('./core/errors.js')]);
  guardedTransport=(env,signal,diagnostics)=>{const tr=createTransport(env,{},undefined,signal,diagnostics),post=tr.post.bind(tr);tr.post=async(route,payload,tag)=>{if(bulkDelete){if(route!=='bulk/host_delete/')throw new AwxAxiError('Unexpected bulk route.','INVALID_RESPONSE');const res=await post(route,payload,tag),out=res.body?.hosts;if(res.status<200||res.status>=300)return res;const unc=payload.hosts.filter(id=>{const m=out&&typeof out==='object'&&!Array.isArray(out)?out[id]:undefined;return typeof m!=='string'||!/^The host [\\s\\S]+ was deleted$/.test(m);});if(unc.length)throw new AwxAxiError('Bulk host delete confirmed '+(payload.hosts.length-unc.length)+' of '+payload.hosts.length+' hosts.','PARTIAL_OUTCOME',['Hosts not listed as unconfirmed were deleted. Inspect current hosts, including additional pages, before retrying; do not replay the request unchanged.'],{requested:payload.hosts.length,unconfirmed_hosts:unc});return res;}if(!/^users\\/\\d+\\/personal_tokens\\/$/.test(route))throw new AwxAxiError('Unexpected token creation route.','INVALID_RESPONSE');const res=await statusOnly(post(route,payload,tag));if(![200,201].includes(res.status))return{...res,body:{detail:'Controller refused token creation.'}};const b=res.body;if(!b||!Number.isSafeInteger(b.id)||b.id<=0||typeof b.token!=='string'||!b.token.trim()||!['read','write'].includes(b.scope))throw new AwxAxiError('Controller returned no usable token metadata. Inspect existing tokens before retrying.','INVALID_RESPONSE');writeFileSync(resultFile,b.token,{mode:0o600,flag:'wx'});return{...res,body:{id:b.id,scope:b.scope}};};return tr;};
}else if(argv[0]==='schedule'){
  const{createTransport}=await load('./core/auth.js');
  guardedTransport=(env,signal,diagnostics)=>{const tr=createTransport(env,{},undefined,signal,diagnostics);for(const method of['post','patch']){const send=tr[method].bind(tr);tr[method]=(route,payload,tag)=>payload?.extra_data===undefined?send(route,payload,tag):statusOnly(send(route,payload,tag));}return tr;};
}
await main({argv,env:process.env,stdout:output(process.stdout),stderr:output(process.stderr),...(guardedTransport?{createTransport:guardedTransport}:{})});
if(downloaded)process.stdout.write(encode({job_stdout_download:{id:argv[2],name:download,...downloaded},help:['The redacted log is available once through the protected result path below']})+'\\n');`

export function awxPrivateOutput(input: RunnerInput, structured: readonly (readonly [number, string])[], args: readonly string[]) {
  const inline = new Map(structured.map(([i, c]) => [args[i].slice(2).split('=', 1)[0], c]))
  const inputs = Object.entries(inputFields).flatMap(([flag, def]) => {
    const field = flag === 'extra-vars' && (args[0] === 'schedule' || args[0] === 'workflow' && ['node-create', 'node-edit'].includes(args[1])) ? 'extra_data' : def
    let content = inline.get(flag)
    if (content === undefined) { const i = args.indexOf(`--${flag}`); if (i === -1) return []; const n = args[i + 1], f = input.files?.find(x => x.name === n); content = n === '-' ? input.stdin : f && Buffer.from(f.contentBase64, 'base64').toString('utf8') }
    return content === undefined ? [] : [{ field, content }]
  })
  const bi = args[0] === 'api' ? args.indexOf('--body-file') : -1, bf = bi < 0 ? undefined : input.files?.find(f => f.name === args[bi + 1]), rawValues: string[] = []
  if (bf) {
    const content = Buffer.from(bf.contentBase64, 'base64').toString('utf8'); inputs.push({ field: 'raw_body', content })
    const collect = (v: unknown): void => { if (typeof v === 'string' && v) rawValues.push(v); else if (typeof v === 'number' && Math.abs(v) >= 1000) rawValues.push(String(v)); else if (v && typeof v === 'object') Object.values(v).forEach(collect) }
    try { collect(JSON.parse(content)) } catch {}
  }
  const out = privateOutput(inputs)
  for (const v of rawValues) out.patterns.push(...privateOutput([{ field: 'raw_body', content: v }]).patterns.map(([p]) => [p, out.fields.raw_body] as [string, string]))
  out.fields.scm_url = '[SCM URL redacted]'; if (inline.has('scm-url')) delete out.fields.payload
  return out
}
