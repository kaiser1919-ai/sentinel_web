// Web-only composition: no executor, local conversation store or AI fallback.
import http from 'node:http';
import {readSync,mkdirSync,openSync,closeSync,fstatSync,constants as C} from 'node:fs';
import {join,extname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {Auth} from './auth.mjs';
import {GrantedFiles} from './granted-files.mjs';
import {Files} from './files.mjs';
import {createAttachmentStore} from './attachment-store.mjs';
import {uid,hash,fail} from './util.mjs';
import {compareStableVersions} from './update-version.mjs';
import {createUpdateMonitor} from './update-monitor.mjs';
const PUBLIC=fileURLToPath(new URL('../public/',import.meta.url));
const ID=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const SAFE_CODE=/^[A-Z][A-Z0-9_]{1,80}$/;
const xml=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&apos;'}[c]));
const FEATURES=['conversations','turns','approvals','files','attachments','controls','models','voice','steering','oauth','restart','reserve'];
function privateDirectory(path,keepOpen=false){
 if(typeof path!=='string'||!path.startsWith('/')||path==='/'||path.split('/').includes('..'))fail('DATA_DIRECTORY_INVALID');
 let fd=openSync('/',C.O_RDONLY|C.O_DIRECTORY|C.O_NOFOLLOW);
 try{for(const part of path.split('/').filter(Boolean)){const ref=`/proc/self/fd/${fd}/${part}`;try{mkdirSync(ref,{mode:0o700});}catch(e){if(e.code!=='EEXIST')throw e;}const next=openSync(ref,C.O_RDONLY|C.O_DIRECTORY|C.O_NOFOLLOW);closeSync(fd);fd=next;}const s=fstatSync(fd);if(s.uid!==process.getuid()||(s.mode&0o077))fail('DATA_DIRECTORY_UNSAFE');if(keepOpen){const out=fd;fd=null;return out;}}finally{if(fd!==null)closeSync(fd);}
}
function regular(path,limit,releaseOwner=null){let fd;try{if(!Number.isSafeInteger(limit)||limit<0||limit>25*1024*1024)fail('UNSAFE_FILE');fd=openSync(path,C.O_RDONLY|C.O_NOFOLLOW|C.O_NONBLOCK);const s=fstatSync(fd,{bigint:true});if(!s.isFile()||s.nlink!==1n||s.uid!==(releaseOwner??BigInt(process.getuid()))||(releaseOwner!==null&&(s.mode&0o22n)!==0n)||s.size>BigInt(limit))fail('UNSAFE_FILE');const chunks=[];let total=0;while(total<=limit){const chunk=Buffer.allocUnsafe(Math.min(65536,limit+1-total)),n=readSync(fd,chunk,0,chunk.length,null);if(!n)break;chunks.push(chunk.subarray(0,n));total+=n;}if(total>limit)fail('FILE_CHANGED',409);const b=Buffer.concat(chunks,total),t=fstatSync(fd,{bigint:true});if(BigInt(b.length)!==s.size||['dev','ino','mode','uid','nlink','size','mtimeNs','ctimeNs'].some(k=>s[k]!==t[k]))fail('FILE_CHANGED',409);return b;}finally{if(fd!==undefined)closeSync(fd);}}
function publicAsset(file){let fd=openSync('/',C.O_RDONLY|C.O_DIRECTORY|C.O_NOFOLLOW),releaseOwner=null;try{const parts=[...PUBLIC.split('/').filter(Boolean),...file.split('/')],name=parts.pop();
 // Under the managed worker this module is imported through the pinned
 // release descriptor, so PUBLIC starts with the kernel-generated fd link.
 // Follow that one trusted link directly (its identity was fstat-verified at
 // worker startup); every remaining component keeps the no-follow walk.
 if(parts.length>3&&parts[0]==='proc'&&parts[1]==='self'&&parts[2]==='fd'&&/^[0-9]+$/.test(parts[3])){
  const pinned=openSync('/proc/self/fd/'+parts[3],C.O_RDONLY|C.O_DIRECTORY);closeSync(fd);fd=pinned;
  const root=fstatSync(fd,{bigint:true});
  // Split worker: only public assets may use the owner of the pinned release.
  if(root.uid!==BigInt(process.getuid())){if((root.mode&0o22n)!==0n)fail('UNSAFE_FILE');releaseOwner=root.uid;}
  parts.splice(0,4);}
 for(const part of parts){const next=openSync(`/proc/self/fd/${fd}/${part}`,C.O_RDONLY|C.O_DIRECTORY|C.O_NOFOLLOW);closeSync(fd);fd=next;
  if(releaseOwner!==null){const dir=fstatSync(fd,{bigint:true});if(dir.uid!==releaseOwner||(dir.mode&0o22n)!==0n)fail('UNSAFE_FILE');}}
 return regular(`/proc/self/fd/${fd}/${name}`,4*1024*1024,releaseOwner);}finally{closeSync(fd);}}
function safeName(name){
 if(typeof name!=='string'||!name||name.length>200||name.startsWith('.')||/[\\/\x00-\x1f\x7f]/.test(name)||/(credential|password|secret|access_token|refresh_token)|\.(pem|key|p12|pfx|kdbx)$/i.test(name)||/^(auth|bots|gateway-token)\.(json|txt)$/i.test(name))fail('PROTECTED_PATH');return name;
}
function secretContent(bytes){const s=bytes.toString('utf8');return /-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----|\bgh[pousr]_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b|\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b/.test(s);}
function cleanBranding(branding){
 const out={};
 for(const [key,max]of [['agentName',80],['ownerName',80],['emblem',256]]){
  const v=branding?.[key];
  if(typeof v!=='string'||!v.trim()||v!==v.trim()||Array.from(v).length>max||Array.from(v).some(c=>/\p{C}/u.test(c)&&!(key==='emblem'&&c==='\u200d')))fail('BRANDING_INVALID');
  out[key]=v;
 }
 if(branding.fontFamily!==undefined){if(!['Manrope','Gilroy','system'].includes(branding.fontFamily))fail('BRANDING_INVALID');out.fontFamily=branding.fontFamily;}
 return out;
}
export async function createApp(config){
 const {dataDir,origin,authRecord,sharedConversations,sharedControls}=config;
 const updateChecker=config.updateChecker;if(updateChecker!==undefined&&typeof updateChecker!=='function')fail('UPDATE_CONFIG_INVALID');
 const updateMonitor=updateChecker?createUpdateMonitor({check:updateChecker}):null;
 let parsedOrigin;try{parsedOrigin=new URL(origin);}catch{fail('ORIGIN_INVALID');}
 const development=config.development===true;
 const insecureHttp=Object.hasOwn(config,'allowInsecureHttp');
 if(insecureHttp&&(config.allowInsecureHttp!==true||config.development!==false||parsedOrigin.protocol!=='http:'))fail('INSECURE_HTTP_CHOICE_INVALID');
 if(parsedOrigin.origin!==origin||parsedOrigin.username||parsedOrigin.password||!['http:','https:'].includes(parsedOrigin.protocol)||(!development&&!insecureHttp&&parsedOrigin.protocol!=='https:')||(development&&!['127.0.0.1','localhost','[::1]'].includes(parsedOrigin.hostname)))fail('ORIGIN_INVALID');
 const fileLimit=config.fileLimit??25*1024*1024;if(!Number.isSafeInteger(fileLimit)||fileLimit<1||fileLimit>25*1024*1024)fail('INVALID_FILE_LIMIT');
 if(!sharedConversations||typeof sharedConversations.handle!=='function')fail('GATEWAY_ADAPTER_REQUIRED',503);
 const healthIdentity=config.healthIdentity;if(healthIdentity&&(!/^[a-f0-9]{64}$/.test(healthIdentity.release||'')||!/^[a-f0-9]{64}$/.test(healthIdentity.nonce||'')||Object.keys(healthIdentity).some(k=>!['release','nonce'].includes(k))))fail('HEALTH_IDENTITY_INVALID');
 const branding=cleanBranding(config.branding);
 const emblemPng=Buffer.isBuffer(config.emblemPng)?Buffer.from(config.emblemPng):null;
 if(emblemPng&&(emblemPng.length>256*1024||emblemPng.length<33||!emblemPng.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10]))))fail('EMBLEM_IMAGE_INVALID');
 if(branding.emblem==='@image'&&!emblemPng)fail('EMBLEM_IMAGE_REQUIRED');
 if(emblemPng)branding.emblemImageUrl='/emblem.png';
 const capabilities=Object.fromEntries(FEATURES.map(k=>[k,config.capabilities?.[k]===true]));
 capabilities.files=Array.isArray(config.fileAccess)&&config.fileAccess.length>0;
 if(['conversations','turns','approvals'].some(k=>!capabilities[k]))fail('GATEWAY_CAPABILITY_MISSING',503);
 privateDirectory(dataDir);const inputDir=join(dataDir,'attachments');privateDirectory(inputDir);
 const auth=new Auth(authRecord,{secure:!development&&!insecureHttp,insecureHttp});
 const registryPath=join(dataDir,'uploads-registry.json');
 function legacyRegistry(){
  let registry;try{registry=JSON.parse(regular(registryPath,2*1024*1024).toString('utf8'));}
  catch(e){if(e.code==='ENOENT')return null;fail('UPLOAD_REGISTRY_INVALID');}
  if(registry?.version!==1||!Array.isArray(registry.files)||registry.files.length>1000||registry.files.some(f=>!f||typeof f.id!=='string'||!ID.test(f.id)||typeof f.name!=='string'||!Number.isSafeInteger(f.size)||f.size<0||f.size>fileLimit||typeof f.sha256!=='string'||!/^[a-f0-9]{64}$/.test(f.sha256)||f.extension!==extension(f.name))||new Set(registry.files.map(f=>f.id)).size!==registry.files.length)fail('UPLOAD_REGISTRY_INVALID');
  return registry;
 }
 legacyRegistry();
 const files=new GrantedFiles(config.fileAccess??[],dataDir,{limit:fileLimit});
 let attachmentFd=null,attachmentStore=null,attachmentWorker=null,plainFd=null,plainWorker=null;const attachmentOps=new Set();
 function getAttachmentStore(){
  if(attachmentStore)return attachmentStore;
  const path=join(dataDir,'attachments-v2'),fd=privateDirectory(path,true);
  try{const worker=new Files(path,dataDir,{limit:fileLimit+16384,rootFd:fd});const store=createAttachmentStore({rootFd:fd,worker});attachmentFd=fd;attachmentWorker=worker;attachmentStore=store;return store;}
  catch(e){closeSync(fd);throw e;}
 }
 function getPlainAttachments(){
  if(plainWorker)return {fd:plainFd,worker:plainWorker};
  const fd=privateDirectory(inputDir,true);
  try{const worker=new Files(inputDir,dataDir,{limit:fileLimit,rootFd:fd});plainFd=fd;plainWorker=worker;return {fd,worker};}
  catch(e){closeSync(fd);throw e;}
 }
 const streams=new Set(),streamOwners=new Map(),activeRequests=new Set();
 let closed=false,closing=null,listening=null;
 const publicFile=f=>({id:f.id,name:f.name,size:f.size});
 function extension(name){const e=extname(name);return /^\.[a-zA-Z0-9]{1,12}$/.test(e)?e:'';}
 function readAttachment(id){
  if(typeof id!=='string'||!ID.test(id))fail('ATTACHMENT_NOT_FOUND',404);
  const legacy=legacyRegistry()?.files.find(f=>f.id===id),store=getAttachmentStore();let entries;
  try{entries=store.list();}catch{fail('UPLOAD_REGISTRY_INVALID',409);}
  const current=entries.find(f=>f.id===id);if(legacy&&current)fail('UPLOAD_REGISTRY_INVALID',409);
  let f,bytes;
  if(legacy){f=legacy;safeName(f.name);bytes=regular(`/proc/self/fd/${getPlainAttachments().fd}/${f.id+f.extension}`,fileLimit);}
  else if(current){try{const result=store.read(id);f=result.item;bytes=result.bytes;const plain=regular(`/proc/self/fd/${getPlainAttachments().fd}/${f.id+extension(f.name)}`,fileLimit);if(!plain.equals(bytes))fail('FILE_CHANGED',409);}catch{fail('FILE_CHANGED',409);}}
  else fail('ATTACHMENT_NOT_FOUND',404);
  if(bytes.length!==f.size||hash(bytes)!==f.sha256)fail('FILE_CHANGED',409);if(secretContent(bytes))fail('PROTECTED_CONTENT',403);return {f,bytes};
 }
 function resolveAttachment(id){const {f,bytes}=readAttachment(id);return {id:f.id,name:f.name,size:bytes.length,sha256:f.sha256};}
 function registerFile(name,bytes){
  safeName(name);if(secretContent(bytes))fail('PROTECTED_CONTENT',403);
  if(bytes.length>fileLimit)fail('FILE_TOO_LARGE',413);
  if(legacyRegistry()!==null)fail('ATTACHMENT_LEGACY_REVIEW_REQUIRED',409);
  const item={id:uid(),name,size:bytes.length,sha256:hash(bytes)};
  const op=(async()=>{
   try{await getAttachmentStore().append(item,bytes);}
   catch(e){if(e.code==='ATTACHMENT_STORE_QUOTA')fail('FILE_QUOTA',413);if(e.code==='ATTACHMENT_OUTCOME_UNKNOWN'||e.code==='FILE_RECOVERY_REQUIRED')fail('ATTACHMENT_OUTCOME_UNKNOWN',409);throw e;}
   try{
    const plain=getPlainAttachments(),physical=item.id+extension(item.name);
    await plain.worker.call({op:'upload',path:physical,base64:bytes.toString('base64')});
    if(!regular(`/proc/self/fd/${plain.fd}/${physical}`,fileLimit).equals(bytes)||legacyRegistry()!==null)fail('ATTACHMENT_OUTCOME_UNKNOWN',409);
   }catch{fail('ATTACHMENT_OUTCOME_UNKNOWN',409);}
   return item;
  })();
  attachmentOps.add(op);op.finally(()=>attachmentOps.delete(op)).catch(()=>{});return op;
 }
 const json=(res,status,value,headers={})=>{res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store',...headers});res.end(JSON.stringify(value));};
 async function body(req,max=2*1024*1024){let size=0;const chunks=[];for await(const c of req){size+=c.length;if(size>max)fail('REQUEST_TOO_LARGE',413);chunks.push(c);}return Buffer.concat(chunks);}
 async function payload(req,max){let value;try{value=JSON.parse((await body(req,max)).toString('utf8'));}catch(e){if(e.code)throw e;fail('INVALID_JSON');}if(!value||typeof value!=='object'||Array.isArray(value))fail('INVALID_JSON');return value;}
 const sameOrigin=req=>{if(req.headers.origin!==origin)fail('ORIGIN_REJECTED',403);};
 const closeStreams=id=>{for(const stream of streams)if(streamOwners.get(stream)===id)stream.end();};
 function guardCapability(path){
  let needed;
  if(path.startsWith('/api/control/')){needed='controls';if(path.includes('/reauth/'))needed='oauth';else if(path.includes('/restart'))needed='restart';else if(path.includes('/reserve'))needed='reserve';}
  else if(/\/voice(?:-status)?$/.test(path))needed='voice';
  else if(/\/model$/.test(path))needed='models';
  else if(path.startsWith('/api/attachments'))needed='attachments';
  if(needed&&(!capabilities[needed]||(path.startsWith('/api/control/')&&!sharedControls)))fail('CAPABILITY_UNAVAILABLE',503);
 }
 const handleRequest=async(req,res,admitted)=>{
  try{
   res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','no-referrer');res.setHeader('X-Frame-Options','DENY');res.setHeader('X-Robots-Tag','noindex, nofollow, noarchive');
   res.setHeader('Permissions-Policy',capabilities.voice?'microphone=(self), camera=()':'microphone=(), camera=()');
   res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
   const url=new URL(req.url,'http://local'),path=url.pathname,method=req.method;
   if(!admitted)fail('SERVER_CLOSING',503);
   if(method==='GET'&&path==='/api/branding')return json(res,200,branding);
   if(method==='GET'&&path==='/emblem.png'){if(!emblemPng)fail('NOT_FOUND',404);res.writeHead(200,{'Content-Type':'image/png','Cache-Control':'no-cache'});return res.end(emblemPng);}
   if(method==='GET'&&path==='/health')return json(res,200,{ok:true,...(healthIdentity||{})});
   if(method==='GET'&&path==='/favicon.svg'){if(branding.emblem==='@image'&&emblemPng){res.writeHead(200,{'Content-Type':'image/png','Cache-Control':'no-cache'});return res.end(emblemPng);}res.writeHead(200,{'Content-Type':'image/svg+xml; charset=utf-8','Cache-Control':'no-cache','Content-Security-Policy':"default-src 'none'; style-src 'none'; sandbox"});return res.end(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 80 80"><text x="40" y="60" text-anchor="middle" font-size="60">${xml(branding.emblem)}</text></svg>`);}
   if(method==='POST'&&path==='/api/login'){sameOrigin(req);const p=await payload(req,8192),r=auth.login(p.username,p.password);return json(res,200,{csrf:r.session.csrf,username:r.session.username},{'Set-Cookie':r.cookie});}
   if(path.startsWith('/api/')){
    const session=auth.get(req);if(!['GET','HEAD'].includes(method)){sameOrigin(req);auth.verify(req,session);}
    if(method==='GET'&&path==='/api/me')return json(res,200,{username:session.username,csrf:session.csrf,fileLimit,rootDisplay:'Файлы',capabilities,branding});
    // Advisory only; this endpoint neither downloads nor applies releases.
    if(method==='GET'&&path==='/api/update/status'){
     if(!updateMonitor)return json(res,200,{state:'not_configured'});
     try{
      const r=await updateMonitor.checkOnOpen();
      if(!r||!['newer','same','older'].includes(r.status)||compareStableVersions(r.tag,r.tag)!=='same')throw Error('INVALID');
      return json(res,200,{state:r.status,tag:r.tag});
     }catch{return json(res,200,{state:'unavailable'});}
    }
    if(method==='POST'&&path==='/api/update/plan'){
     const wanted=await payload(req,1024);
     if(Object.keys(wanted).length!==1||typeof wanted.tag!=='string')fail('UPDATE_PLAN_INPUT_INVALID',400);
     try{compareStableVersions(wanted.tag,wanted.tag);}catch{fail('UPDATE_PLAN_INPUT_INVALID',400);}
     if(!updateMonitor||typeof config.releaseVersion!=='string')fail('UPDATE_PLAN_UNAVAILABLE',503);
     let observed;
     try{observed=await updateMonitor.checkOnOpen();}catch{fail('UPDATE_PLAN_UNAVAILABLE',503);}
     if(observed?.status!=='newer'||observed.tag!==wanted.tag)fail('UPDATE_PLAN_STALE',409);
     let ordering;
     try{ordering=compareStableVersions(config.releaseVersion,observed.tag);}catch{fail('UPDATE_PLAN_UNAVAILABLE',503);}
     if(ordering!=='newer')fail('UPDATE_PLAN_STALE',409);
     return json(res,200,{kind:'update-preflight',installedVersion:config.releaseVersion,tag:observed.tag,executable:false,
      steps:[
       'Сопоставить подпись, состав и совместимость выбранного релиза с установленной версией.',
       'Показать точные изменения веб-модуля и запросить отдельное согласие. Изменения агента требуют отдельного плана.',
       'Дождаться завершения задач без остановки Telegram и создать приватную копию затрагиваемых данных.',
       'Проверить запуск новой версии; при сбое восстановить предыдущую без потери настроек, файлов и переписки.',
       'Сохранить резервную копию до подтверждения владельца, что всё работает.'
      ],
      blockers:['Подпись и содержимое релиза не проверены.','Безопасное ожидание задач, резервное копирование и откат не подтверждены.','Разрешение на скачивание и установку не запрошено.']});
    }
    if(method==='POST'&&path==='/api/logout-others'){const revoked=auth.logoutOthers(session);for(const s of revoked)closeStreams(s.id);await Promise.all(revoked.map(s=>sharedControls?.closeSession(s.id).catch(()=>{})));return json(res,200,{ok:true,revoked:revoked.filter(s=>s.active).length});}
    if(method==='POST'&&path==='/api/logout'){closeStreams(session.id);try{await sharedControls?.closeSession(session.id);}catch{}return json(res,200,{ok:true},{'Set-Cookie':auth.logout(session)});}
    guardCapability(path);
    // Old tabs do not implement the versioned pending store. Reject their new
    // message submissions before reading attachments or contacting the Gateway.
    if(method==='POST'&&/^\/api\/topics\/[\w-]+\/messages$/.test(path)&&req.headers['x-agent-pending-version']!=='2')fail('WEB_CLIENT_UPDATE_REQUIRED',409);
    if(method==='POST'&&path==='/api/attachments'){let name;try{name=decodeURIComponent(req.headers['x-file-name']||'file');}catch{fail('INVALID_FILENAME');}return json(res,201,publicFile(await registerFile(name,await body(req,fileLimit))));}
    if(method==='POST'&&path==='/api/attachments/from-file'){const p=await payload(req),f=await files.call({op:'download',path:p.path});return json(res,201,publicFile(await registerFile(f.name,Buffer.from(f.base64,'base64'))));}
    if(sharedControls&&await sharedControls.handle({method,path,session,readBody:()=>payload(req,16384),json,res,req}))return;
    if(await sharedConversations.handle({method,path,session,readBody:async()=>{const p=await payload(req);if(Array.isArray(p.attachments)&&p.attachments.length&&!capabilities.attachments)fail('CAPABILITY_UNAVAILABLE',503);return p;},json,res,req,auth,streams,streamOwners,resolveAttachment}))return;
    if(method==='GET'&&path==='/api/files')return json(res,200,await files.execute(session.id,{op:'list',path:url.searchParams.get('path')||''}));
    if(method==='GET'&&path==='/api/files/read')return json(res,200,await files.execute(session.id,{op:'read',path:url.searchParams.get('path')}));
    if(method==='GET'&&path==='/api/files/version')return json(res,200,await files.sourceVersion(url.searchParams.get('path')));
    if(method==='GET'&&path==='/api/files/export')return json(res,200,await files.execute(session.id,{op:'export',path:url.searchParams.get('path')}));
    if(method==='GET'&&path==='/api/files/download'){const f=await files.execute(session.id,{op:'download',path:url.searchParams.get('path'),expected:url.searchParams.get('expected')});res.writeHead(200,{'Content-Type':'application/octet-stream','Content-Disposition':`attachment; filename*=UTF-8''${encodeURIComponent(f.name)}`,'Cache-Control':'no-store'});return res.end(Buffer.from(f.base64,'base64'));}
    if(method==='POST'&&path==='/api/files/confirm')return json(res,200,await files.prepare(session.id,await payload(req,fileLimit*1.5+1048576)));
    if(method==='POST'&&path==='/api/files/action')return json(res,200,await files.execute(session.id,await payload(req,fileLimit*1.5+1048576)));
    fail('NOT_FOUND',404);
   }
   if(method!=='GET')fail('NOT_FOUND',404);
   if(path==='/robots.txt'){res.writeHead(200,{'Content-Type':'text/plain; charset=utf-8'});return res.end('User-agent: *\nDisallow: /\n');}
   const allowed=new Set(['index.html','app.mjs','branding.mjs','capabilities.mjs','voice-recorder.mjs','chat-features.mjs','pending-turn.mjs','update-notice.mjs','editor-tabs.mjs','folder-download.mjs','message-format.mjs','reserve-status.mjs','style.css','vendor/marked-18.1.1.mjs','fonts/Manrope-Variable.ttf','licenses.html','fonts/OFL.txt','vendor/marked-LICENSE.md']);
   const file=path==='/'?'index.html':path.slice(1);if(!allowed.has(file))fail('NOT_FOUND',404);
   let bytes;try{bytes=publicAsset(file);}catch{fail('NOT_FOUND',404);}
   const types={'.html':'text/html; charset=utf-8','.mjs':'text/javascript; charset=utf-8','.css':'text/css; charset=utf-8','.ttf':'font/ttf','.txt':'text/plain; charset=utf-8','.md':'text/plain; charset=utf-8'};res.writeHead(200,{'Content-Type':types[extname(file)],'Cache-Control':'no-cache'});return res.end(bytes);
  }catch(e){if(!res.headersSent)json(res,Number.isInteger(e.status)&&e.status>=400&&e.status<=599?e.status:500,{error:SAFE_CODE.test(e.code||'')?e.code:'SERVER_ERROR'});else res.end();}
 };
 async function handler(req,res){
  if(closed)return handleRequest(req,res,false);
  let done;
  const completion=new Promise(resolve=>{done=resolve;});
  activeRequests.add(completion);
  try{return await handleRequest(req,res,true);}
  finally{activeRequests.delete(completion);done();}
 }
 const server=http.createServer(handler);server.requestTimeout=60000;server.headersTimeout=15000;
 async function startListener(start){
  if(closed)fail('SERVER_CLOSING',503);
  if(listening||server.listening)fail('SERVER_ALREADY_LISTENING');
  listening=new Promise((resolve,reject)=>{
   const cleanup=()=>{server.off('error',onError);server.off('listening',onListening);};
   const onError=error=>{cleanup();reject(error);};
   const onListening=()=>{cleanup();resolve();};
   server.once('error',onError);
   server.once('listening',onListening);
   try{start();}
   catch(error){onError(error);}
  });
  try{await listening;}finally{listening=null;}
  if(closed)fail('SERVER_CLOSING',503);
  updateMonitor?.start();return server.address();
 }
 async function listen({port=0,host='127.0.0.1'}={}){
  if(host!=='127.0.0.1'&&host!=='::1')fail('LOOPBACK_REQUIRED');
  return startListener(()=>server.listen(port,host));
 }
 // Internal only: the trusted supervisor validates the Unix socket before
 // spawn. This layer checks a live descriptor but does not infer its domain.
 async function listenInherited(fd){
  if(!Number.isInteger(fd)||fd<3||fd>0x7fffffff)fail('MANAGED_LISTENER_FD_INVALID');
  let socket=false;
  try{socket=fstatSync(fd).isSocket();}catch{/* missing descriptor */}
  if(!socket)fail('MANAGED_LISTENER_FD_INVALID');
  return startListener(()=>server.listen({fd,exclusive:true}));
 }
 function close(){
  if(closing)return closing;
  closed=true;
  closing=Promise.resolve().then(async()=>{
   updateMonitor?.stop();
   for(const stream of streams)if(!stream.writableEnded)stream.end();
   if(listening)await listening.catch(()=>{}); // do not leave a late-started listener behind
   const listenerClosed=new Promise((resolve,reject)=>{
    if(!server.listening)return resolve();
    server.close(error=>error&&error.code!=='ERR_SERVER_NOT_RUNNING'?reject(error):resolve());
   });
   // This is local HTTP/attachment completion only, not host idle. A 202
   // message receipt can still represent work in the agent after close().
   await Promise.all([listenerClosed,(async()=>{
    await Promise.all([...activeRequests]);
    // A handler admitted before close may have registered a stream while waiting.
    for(const stream of streams)if(!stream.writableEnded)stream.end();
    await Promise.allSettled([...attachmentOps]);
    // A worker can report a timeout before the child and its inherited
    // descriptors are actually closed. Do not release local roots until then.
    await Promise.all([files.sealAndWaitForWorkers(),attachmentWorker?.sealAndWaitForWorkers(),plainWorker?.sealAndWaitForWorkers()]);
   })()]);
   if(attachmentFd!==null){closeSync(attachmentFd);attachmentFd=null;}
   if(plainFd!==null){closeSync(plainFd);plainFd=null;}
   files.close();
  });
  return closing;
 }
 return {server,handler,auth,files,capabilities,inputDir,listen,listenInherited,close};
}
