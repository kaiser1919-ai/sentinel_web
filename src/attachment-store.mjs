// Experimental append-only attachment store. Not wired into server or bundle.
// Legacy registry coexistence, multi-process quotas, crash recovery and installed
// acceptance remain open. Never claim release readiness from these primitives.
import {openSync,closeSync,fstatSync,readSync,readdirSync,constants as C} from 'node:fs';
import {createHash} from 'node:crypto';

const MAGIC=Buffer.from('AWBLOB1\n'),MAX_HEADER=8192,MAX_FILE=25*1024*1024;
const ID=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const fail=code=>{throw Object.assign(Error(code),{code});};
const hash=b=>createHash('sha256').update(b).digest('hex');
function validItem(v){
 if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).sort().join(',')!=='id,name,sha256,size'||
  typeof v.id!=='string'||!ID.test(v.id)||typeof v.name!=='string'||!v.name||v.name.length>200||v.name.startsWith('.')||
  /[\\/\x00-\x1f\x7f]/.test(v.name)||/(credential|password|secret|access_token|refresh_token)|\.(pem|key|p12|pfx|kdbx)$/i.test(v.name)||
  Array.from(v.name).some(c=>c.length===1&&c.charCodeAt(0)>=0xd800&&c.charCodeAt(0)<=0xdfff)||
  /^(auth|bots|gateway-token)\.(json|txt)$/i.test(v.name)||!Number.isSafeInteger(v.size)||v.size<0||v.size>MAX_FILE||
  typeof v.sha256!=='string'||!/^[a-f0-9]{64}$/.test(v.sha256))fail('ATTACHMENT_STORE_INVALID');
 return {id:v.id,name:v.name,size:v.size,sha256:v.sha256};
}
function readExact(fd,length){
 const out=Buffer.alloc(length);let count=0;
 while(count<length){const n=readSync(fd,out,count,length-count,null);if(!n)fail('ATTACHMENT_STORE_INVALID');count+=n;}
 return out;
}
export function createAttachmentStore({rootFd,worker,maxEntries=1000,maxBytes=512*1024*1024}={}){
 if(!Number.isInteger(rootFd)||!worker||typeof worker.call!=='function'||!Number.isSafeInteger(maxEntries)||maxEntries<1||maxEntries>1000||!Number.isSafeInteger(maxBytes)||maxBytes<1||maxBytes>512*1024*1024)fail('ATTACHMENT_STORE_INVALID');
 const root=fstatSync(rootFd,{bigint:true});
 if(!root.isDirectory()||root.uid!==BigInt(process.getuid())||(root.mode&0o077n)!==0n)fail('ATTACHMENT_STORE_INVALID');
 const ref='/proc/self/fd/'+rootFd;let queue=Promise.resolve();
 function readOne(id,withBytes){
  if(typeof id!=='string'||!ID.test(id))fail('ATTACHMENT_STORE_INVALID');
  let fd;
  try{
   fd=openSync(ref+'/'+id+'.awblob',C.O_RDONLY|C.O_NOFOLLOW|C.O_NONBLOCK);
   const a=fstatSync(fd,{bigint:true});
   if(!a.isFile()||a.nlink!==1n||a.uid!==BigInt(process.getuid())||(a.mode&0o077n)!==0n||a.size<12n||a.size>BigInt(MAX_FILE+MAX_HEADER+12))fail('ATTACHMENT_STORE_INVALID');
   const prefix=readExact(fd,12);if(!prefix.subarray(0,8).equals(MAGIC))fail('ATTACHMENT_STORE_INVALID');
   const size=prefix.readUInt32BE(8);if(size<1||size>MAX_HEADER)fail('ATTACHMENT_STORE_INVALID');
   const raw=readExact(fd,size);let value;
   try{value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));}catch{fail('ATTACHMENT_STORE_INVALID');}
   if(!value||value.schema!==1||Object.keys(value).sort().join(',')!=='id,name,schema,sha256,size')fail('ATTACHMENT_STORE_INVALID');
   const item=validItem({id:value.id,name:value.name,size:value.size,sha256:value.sha256});
   if(item.id!==id||raw.toString('utf8')!==JSON.stringify({schema:1,...item})||a.size!==BigInt(12+size+item.size))fail('ATTACHMENT_STORE_INVALID');
   const bytes=withBytes?readExact(fd,item.size):undefined;
   const b=fstatSync(fd,{bigint:true});
   if(['dev','ino','mode','uid','nlink','size','mtimeNs','ctimeNs'].some(k=>a[k]!==b[k]))fail('ATTACHMENT_STORE_INVALID');
   if(bytes&&hash(bytes)!==item.sha256)fail('ATTACHMENT_STORE_INVALID');
   return {item,bytes};
  }catch(e){if(e?.code==='ATTACHMENT_STORE_INVALID')throw e;fail('ATTACHMENT_STORE_INVALID');}
  finally{if(fd!==undefined)closeSync(fd);}
 }
 function list(){
  let entries;try{entries=readdirSync(ref,{withFileTypes:true});}catch{fail('ATTACHMENT_STORE_INVALID');}
  if(entries.length>1000)fail('ATTACHMENT_STORE_INVALID');
  return entries.map(e=>{const m=/^([a-f0-9-]{36})\.awblob$/.exec(e.name);if(!m||!e.isFile()||!ID.test(m[1]))fail('ATTACHMENT_STORE_INVALID');return readOne(m[1],false).item;});
 }
 function read(id){return readOne(id,true);}
 async function doAppend(input,bytes){
  const item=validItem(input);
  if(!Buffer.isBuffer(bytes)||bytes.length!==item.size||hash(bytes)!==item.sha256)fail('ATTACHMENT_STORE_INVALID');
  const old=list();if(old.some(x=>x.id===item.id))fail('ATTACHMENT_STORE_EXISTS');
  if(old.length>=maxEntries||old.reduce((sum,x)=>sum+x.size,0)+item.size>maxBytes)fail('ATTACHMENT_STORE_QUOTA');
  const header=Buffer.from(JSON.stringify({schema:1,...item}),'utf8');if(header.length>MAX_HEADER)fail('ATTACHMENT_STORE_INVALID');
  const prefix=Buffer.alloc(12);MAGIC.copy(prefix);prefix.writeUInt32BE(header.length,8);
  const payload=Buffer.concat([prefix,header,bytes]);
  try{await worker.call({op:'append_attachment',path:item.id+'.awblob',base64:payload.toString('base64'),maxEntries,maxBytes});}
  catch(e){if(['FILE_TIMEOUT','FILE_RECOVERY_REQUIRED','FILE_OPERATION_FAILED'].includes(e?.code)||!e?.code)fail('ATTACHMENT_OUTCOME_UNKNOWN');throw e;}
  try{const actual=read(item.id);if(!actual.bytes.equals(bytes))fail('ATTACHMENT_OUTCOME_UNKNOWN');}
  catch{fail('ATTACHMENT_OUTCOME_UNKNOWN');}
  return item;
 }
 function append(item,bytes){const next=queue.then(()=>doAppend(item,bytes));queue=next.catch(()=>{});return next;}
 return Object.freeze({append,list,read});
}
