// Linux fd-relative bounded file registry. No caller-supplied paths, no network,
// no model executor. Only host-configured directories and opaque UUID filenames.
import {openSync,closeSync,fstatSync,readSync,mkdirSync,constants as C} from 'node:fs';
import {spawn} from 'node:child_process';import {fileURLToPath} from 'node:url';
import {resolve,extname} from 'node:path';import {createHash,randomUUID} from 'node:crypto';
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SHA=/^[0-9a-f]{64}$/;const hash=b=>createHash('sha256').update(b).digest('hex');
function fail(code,status=400){throw Object.assign(new Error(code),{code,status});}
export function safeWebFilename(name){if(typeof name!=='string'||!name||name.length>200||name.startsWith('.')||/[\\/\x00-\x1f\x7f]/.test(name)||/(credential|password|secret|access_token|refresh_token)|\.(pem|key|p12|pfx|kdbx)$/i.test(name)||/^(auth|bots|gateway-token)\.(json|txt)$/i.test(name))fail('WEB_FILE_NAME_INVALID');return name;}
function suffix(name){const e=extname(name);return /^\.[a-z0-9]{1,12}$/i.test(e)?e:'';}
function directory(path,create=false){let fd=openSync('/',C.O_RDONLY|C.O_DIRECTORY);try{for(const part of resolve(path).split('/').filter(Boolean)){const ref=`/proc/self/fd/${fd}/${part}`;let next;try{next=openSync(ref,C.O_RDONLY|C.O_DIRECTORY|C.O_NOFOLLOW);}catch(e){if(!create||e.code!=='ENOENT')throw e;mkdirSync(ref,{mode:0o700});next=openSync(ref,C.O_RDONLY|C.O_DIRECTORY|C.O_NOFOLLOW);}closeSync(fd);fd=next;}return fd;}catch(e){closeSync(fd);throw e;}}
function read(dir,name,limit){let fd;try{if(!Number.isSafeInteger(limit)||limit<0||limit>25*1024*1024)fail('WEB_FILE_UNSAFE');fd=openSync(`/proc/self/fd/${dir}/${name}`,C.O_RDONLY|C.O_NOFOLLOW|C.O_NONBLOCK);const a=fstatSync(fd,{bigint:true});if(!a.isFile()||a.nlink!==1n||a.uid!==BigInt(process.getuid())||a.size>BigInt(limit))fail('WEB_FILE_UNSAFE');const chunks=[];let total=0;while(total<=limit){const chunk=Buffer.allocUnsafe(Math.min(65536,limit+1-total)),n=readSync(fd,chunk,0,chunk.length,null);if(!n)break;chunks.push(chunk.subarray(0,n));total+=n;}if(total>limit)fail('WEB_FILE_CHANGED',409);const bytes=Buffer.concat(chunks,total),b=fstatSync(fd,{bigint:true});if(BigInt(bytes.length)!==a.size||['dev','ino','mode','uid','nlink','size','mtimeNs','ctimeNs'].some(k=>a[k]!==b[k]))fail('WEB_FILE_CHANGED',409);return bytes;}finally{if(fd!==undefined)closeSync(fd);}}
const atomicPublisher=fileURLToPath(new URL('./atomic-publish.py',import.meta.url));
async function publish(dir,name,bytes){
 const result=await new Promise((resolve,reject)=>{
  let child,done=false,output='',size=0,timer,uncertain=false;
  const finish=(error,value)=>{if(done)return;done=true;clearTimeout(timer);if(error)reject(error);else resolve(value);};
  const unknown=()=>Object.assign(Error('WEB_FILE_OUTCOME_UNKNOWN'),{code:'WEB_FILE_OUTCOME_UNKNOWN',status:409});
  try{child=spawn('python3',['-I',atomicPublisher,name,String(bytes.length)],{stdio:['pipe','pipe','pipe',dir],env:{PATH:process.env.PATH||'/usr/bin:/bin',LANG:'C.UTF-8',LC_ALL:'C.UTF-8'}});}catch{finish(unknown());return;}
  const stop=()=>{uncertain=true;child.kill('SIGKILL');};
  timer=setTimeout(stop,60000);
  child.stdout.on('data',chunk=>{size+=chunk.length;if(size>4096)stop();else output+=chunk.toString('utf8');});
  child.stderr.resume();child.stdin.on('error',stop);
  child.on('error',()=>{uncertain=true;});
  child.on('close',(code,signal)=>{if(uncertain||code!==0||signal)finish(unknown());else finish(null,output.trim());});
  child.stdin.end(bytes);
 });
 if(result==='EXISTS'){const old=read(dir,name,bytes.length);if(!old.equals(bytes))fail('WEB_FILE_CONFLICT',409);return false;}
 if(result==='UNAVAILABLE')fail('WEB_FILE_ATOMIC_CREATE_UNAVAILABLE',503);
 if(result!=='CREATED')fail('WEB_FILE_OUTCOME_UNKNOWN',409);
 try{const current=read(dir,name,bytes.length);if(!current.equals(bytes))fail('WEB_FILE_OUTCOME_UNKNOWN',409);}catch{fail('WEB_FILE_OUTCOME_UNKNOWN',409);}return true;
}
export function initialWebFiles(){return {version:1,files:[]};}
export function validateWebFiles(s){return s?.version===1&&Array.isArray(s.files)&&s.files.every(f=>UUID.test(f.id)&&typeof f.ownerScope==='string'&&['input','output'].includes(f.direction)&&typeof f.name==='string'&&Number.isSafeInteger(f.size)&&f.size>=0&&SHA.test(f.sha256))&&new Set(s.files.map(f=>f.id)).size===s.files.length;}
export class GatewayWebFiles {
 constructor({sourceRoot,inputRoot,outputRoot,artifactRoot,store,executions,limit=25*1024*1024,totalLimit=512*1024*1024,contentGuard=()=>false}){if(![sourceRoot,inputRoot,outputRoot,artifactRoot].every(p=>typeof p==='string'&&p.startsWith('/'))||!store)throw Error('WEB_FILES_HOST_CONFIG_REQUIRED');Object.assign(this,{sourceRoot,inputRoot,outputRoot,artifactRoot,store,executions,limit,totalLimit,contentGuard});this.queue=Promise.resolve();}
 capacityIn(s,size){if(s.files.length>=1000||s.files.reduce((n,f)=>n+f.size,0)+size>this.totalLimit)fail('WEB_FILE_QUOTA',413);}
 capacity(size){this.capacityIn(this.store.read(),size);}
 enqueue(fn){const task=this.queue.then(fn);this.queue=task.catch(()=>{});return task;}
 registerInput(owner,descriptor){return this.enqueue(()=>this.registerInputOnce(owner,descriptor));}
 async registerInputOnce(owner,descriptor){if(!descriptor||Object.keys(descriptor).some(k=>!['id','name','size','sha256'].includes(k))||!UUID.test(descriptor.id||'')||!SHA.test(descriptor.sha256||'')||!Number.isSafeInteger(descriptor.size)||descriptor.size<0||descriptor.size>this.limit)fail('WEB_FILE_INVALID');const name=safeWebFilename(descriptor.name),old=this.store.read().files.find(f=>f.id===descriptor.id);
  if(old){if(old.ownerScope!==owner||old.direction!=='input'||old.name!==name||old.sha256!==descriptor.sha256||old.size!==descriptor.size)fail('WEB_FILE_CONFLICT',409);this.readObject(owner,old.id);return this.dto(old);}
  this.capacity(descriptor.size);let source,dest,created=false,transactionStarted=false;const physical=descriptor.id+suffix(name);
  try{source=directory(this.sourceRoot);const bytes=read(source,physical,this.limit);if(bytes.length!==descriptor.size||hash(bytes)!==descriptor.sha256)fail('WEB_FILE_CHANGED',409);dest=directory(this.inputRoot,true);created=await publish(dest,physical,bytes);const row={...descriptor,name,ownerScope:owner,direction:'input'};transactionStarted=true;this.store.transaction(s=>{if(s.files.some(f=>f.id===row.id))fail('WEB_FILE_CONFLICT',409);this.capacityIn(s,row.size);s.files.push(row);});this.readObject(owner,row.id);return this.dto(row);}
  catch(e){if(created||transactionStarted)fail('WEB_FILE_OUTCOME_UNKNOWN',409);throw e;}
  finally{if(source!==undefined)closeSync(source);if(dest!==undefined)closeSync(dest);}
 }
 dto(row){return {id:row.id,name:row.name,size:row.size};}
 row(owner,id){const row=this.store.read().files.find(f=>f.id===id&&f.ownerScope===owner);if(!row)fail('WEB_FILE_NOT_FOUND',404);return row;}
 readObject(owner,id){const row=this.row(owner,id);const root=row.direction==='input'?this.inputRoot:this.outputRoot;let fd;try{fd=directory(root);const bytes=read(fd,row.id+suffix(row.name),this.limit);if(hash(bytes)!==row.sha256||bytes.length!==row.size)fail('WEB_FILE_CHANGED',409);return {row,bytes};}finally{if(fd!==undefined)closeSync(fd);}}
 inputs(owner,ids){if(!Array.isArray(ids)||ids.length>20||new Set(ids).size!==ids.length)fail('WEB_FILES_INVALID');return ids.map(id=>{const {row}=this.readObject(owner,id);if(row.direction!=='input')fail('WEB_FILE_SCOPE_INVALID',403);return {...this.dto(row),path:resolve(this.inputRoot,row.id+suffix(row.name))};});}
 nativeScope(turnId){if(!UUID.test(turnId))fail('WEB_ARTIFACT_SCOPE_INVALID');const path=resolve(this.artifactRoot,turnId),fd=directory(path,true);closeSync(fd);return path;}
 freezeNative(owner,turnId,text){return this.enqueue(()=>this.freezeNativeOnce(owner,turnId,text));}
 async freezeNativeOnce(owner,turnId,text){
  if(!UUID.test(turnId))fail('WEB_ARTIFACT_SCOPE_INVALID');let items;try{items=JSON.parse(text).artifacts;}catch{return;}
  if(!Array.isArray(items)||items.length>100)return;
  for(const item of items){let source,dest,created=false,transactionStarted=false,id,physical;try{
    const name=safeWebFilename(item.file);if(this.store.read().files.some(f=>f.ownerScope===owner&&f.direction==='output'&&f.turnId===turnId&&f.name===name))continue;
    source=directory(resolve(this.artifactRoot,turnId));const bytes=read(source,name,this.limit);
    if(this.contentGuard(bytes.toString('utf8'))!==true)continue;
    this.capacity(bytes.length);id=randomUUID();physical=id+suffix(name);dest=directory(this.outputRoot,true);created=await publish(dest,physical,bytes);
    transactionStarted=true;this.store.transaction(s=>{if(s.files.some(f=>f.ownerScope===owner&&f.direction==='output'&&f.turnId===turnId&&f.name===name))fail('WEB_FILE_CONFLICT',409);this.capacityIn(s,bytes.length);s.files.push({id,name,size:bytes.length,sha256:hash(bytes),ownerScope:owner,direction:'output',turnId,provenance:'native-scoped'});});this.readObject(owner,id);
   }catch(e){if(created||transactionStarted||e?.code==='WEB_FILE_OUTCOME_UNKNOWN')fail('WEB_FILE_OUTCOME_UNKNOWN',409);/* Reject invalid/unreadable artifacts without exposing paths. */}
   finally{if(source!==undefined)closeSync(source);if(dest!==undefined)closeSync(dest);}
  }
 }
 exportArtifacts(owner,turn){return this.enqueue(()=>this.exportArtifactsOnce(owner,turn));}
 async exportArtifactsOnce(owner,turn){const completed=turn.events.find(e=>e.type==='completed');if(!completed||typeof completed.data.text!=='string')return [];let declarations;try{declarations=JSON.parse(completed.data.text).artifacts;}catch{return [];}if(!Array.isArray(declarations))return [];if(declarations.length>100)fail('WEB_ARTIFACT_COUNT_INVALID');const records=this.executions?.store.read().executions||[];const result=[];
  for(const item of declarations){const name=safeWebFilename(item.file);
   const frozen=this.store.read().files.find(f=>f.ownerScope===owner&&f.direction==='output'&&f.turnId===turn.turnId&&f.name===name&&f.provenance==='native-scoped');
   if(frozen){const object=this.readObject(owner,frozen.id);if(this.contentGuard(object.bytes.toString('utf8'))!==true)continue;result.push(this.dto(frozen));continue;}
   const evidence=records.filter(e=>e.ownerScope===owner&&e.logicalTurnId===turn.turnId&&e.toolName==='create_artifact'&&e.status==='completed').map(e=>{try{return JSON.parse(e.resultJson);}catch{return null;}}).find(e=>e?.file===name&&SHA.test(e.sha256||'')&&Number.isSafeInteger(e.bytes)&&e.bytes>=0&&e.bytes<=this.limit);
   // A native/global pending file is never assigned by filename coincidence.
   if(!evidence)continue;
   const old=this.store.read().files.find(f=>f.ownerScope===owner&&f.direction==='output'&&f.turnId===turn.turnId&&f.name===name&&f.sha256===evidence.sha256);if(old){const object=this.readObject(owner,old.id);if(this.contentGuard(object.bytes.toString('utf8'))!==true)continue;result.push(this.dto(old));continue;}
   this.capacity(evidence.bytes);if(!UUID.test(turn.turnId))fail('WEB_ARTIFACT_SCOPE_INVALID');let source,dest,created=false,transactionStarted=false;const id=randomUUID(),physical=id+suffix(name);
   try{source=directory(resolve(this.artifactRoot,turn.turnId));const bytes=read(source,name,this.limit);if(bytes.length!==evidence.bytes||hash(bytes)!==evidence.sha256)fail('WEB_ARTIFACT_CHANGED',409);if(this.contentGuard(bytes.toString('utf8'))!==true)continue;dest=directory(this.outputRoot,true);created=await publish(dest,physical,bytes);const row={id,name,size:bytes.length,sha256:evidence.sha256,ownerScope:owner,direction:'output',turnId:turn.turnId};transactionStarted=true;this.store.transaction(s=>{if(s.files.some(f=>f.id===row.id||(f.ownerScope===owner&&f.direction==='output'&&f.turnId===turn.turnId&&f.name===name)))fail('WEB_FILE_CONFLICT',409);this.capacityIn(s,row.size);s.files.push(row);});this.readObject(owner,row.id);result.push(this.dto(row));}
   catch(e){if(created||transactionStarted)fail('WEB_FILE_OUTCOME_UNKNOWN',409);throw e;}
   finally{if(source!==undefined)closeSync(source);if(dest!==undefined)closeSync(dest);}
  }return result;
 }
}

// Fixed host-only primitives reused by the credential stager; never HTTP routes.
export {directory as openWebDirectory,read as readWebFile};
