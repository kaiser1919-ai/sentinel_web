// Browser export assumes no other program modifies the selected destination
// during the operation. File System Access does not provide exclusive create;
// a concurrent writer can cause overwrites despite the checks below.
const bad=(code,detail)=>{const e=new Error(code);e.code=code;if(detail)e.detail=detail;throw e;};
function validName(name){return typeof name==='string'&&name.length>0&&name.length<=255&&!/[\\/:*?"<>|\x00-\x1f\x7f]/.test(name)&&!/[ .]$/.test(name)&&!['.','..'].includes(name)&&!/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(name);}
export function validateManifest(m){
  if(!m||!validName(m.name)||!Array.isArray(m.entries)||!m.entries.length||m.entries.length>2000)bad('INVALID_EXPORT');
  const seen=new Map();let bytes=0;
  for(const e of m.entries){
    if(typeof e.path!=='string')bad('INVALID_EXPORT');const p=e.path.split('/');
    if(p[0]!==m.name||p.length>65||!p.every(validName)||!['file','directory'].includes(e.kind))bad('INVALID_EXPORT');
    const key=e.path.normalize('NFC').toLocaleLowerCase('en-US');if(seen.has(key))bad('EXPORT_NAME_CONFLICT');
    if(p.length>1&&seen.get(p.slice(0,-1).join('/').normalize('NFC').toLocaleLowerCase('en-US'))!=='directory')bad('INVALID_EXPORT');
    seen.set(key,e.kind);
    if(e.kind==='file'){if(!Number.isSafeInteger(e.size)||e.size<0||e.size>25*1024*1024||! /^[a-f0-9]{64}$/.test(e.version)||!/^[a-f0-9]{64}$/.test(e.sha256))bad('INVALID_EXPORT');bytes+=e.size;}
  }
  if(m.entries[0].path!==m.name||m.entries[0].kind!=='directory'||bytes>2*1024**3||m.bytes!==bytes)bad('INVALID_EXPORT');
  return m;
}
export const FOLDER_EXPORT_ENABLED=true;
const notFound=e=>e&&(e.name==='NotFoundError'||e.code==='NotFoundError');
async function entryKind(dir,name){
  try{await dir.getDirectoryHandle(name);return 'directory';}
  catch(e){
    if(e?.name==='TypeMismatchError')return 'file';
    if(!notFound(e))throw e;
  }
  try{await dir.getFileHandle(name);return 'file';}
  catch(e){
    if(e?.name==='TypeMismatchError')return 'directory';
    if(!notFound(e))throw e;
  }
  return null;
}
async function verifyEmpty(dir){
  const entries=[];for await(const k of dir.values())entries.push(k);
  if(entries.length)throw bad('EXPORT_DESTINATION_CONFLICT');
}
// Re-resolve the parent chain on every entry: a concurrent actor that swapped a
// created directory for a file is caught by the handle chain instead of writing
// into an unexpected place.
async function resolveParent(root,segments){
  let dir=root;
  for(const s of segments){dir=await dir.getDirectoryHandle(s);}
  return dir;
}
async function writeFile(entry,fileEntry,read,signal){
  const res=await read(entry,signal);
  if(!res||typeof res.body?.getReader!=='function')throw bad('EXPORT_READ_FAILED');
  if(res.ok===false)throw bad('EXPORT_READ_FAILED');
  const reader=res.body.getReader();
  let writer,drained=false;
  try{
    writer=await fileEntry.createWritable();
    const chunks=[];let size=0;
    for(;;){
      signal?.throwIfAborted();
      const {done,value}=await reader.read();
      if(done){drained=true;break;}
      size+=value.byteLength;if(size>entry.size)throw bad('EXPORT_SIZE_MISMATCH');
      chunks.push(value);
      await writer.write(value);
    }
    if(size!==entry.size)throw bad('EXPORT_SIZE_MISMATCH');
    const buf=new Uint8Array(size);let off=0;for(const c of chunks){buf.set(c,off);off+=c.byteLength;}
    const digest=await crypto.subtle.digest('SHA-256',buf);
    const hex=[...new Uint8Array(digest)].map(b=>b.toString(16).padStart(2,'0')).join('');
    if(hex!==entry.sha256)throw bad('EXPORT_DIGEST_MISMATCH');
    await writer.close();
    const onDisk=await fileEntry.getFile();
    if(onDisk.size!==entry.size)throw bad('EXPORT_SIZE_MISMATCH');
    return;
  }catch(e){
    if(writer)try{await writer.abort();}catch{}
    throw e;
  }finally{if(!drained)try{await reader.cancel();}catch{}}
}
async function writeTree(manifest,temp,read,signal,onProgress){
  const total=manifest.entries.length-1;
  for(let i=1;i<manifest.entries.length;i++){
    signal?.throwIfAborted();
    const e=manifest.entries[i];
    const rel=e.path.slice(manifest.name.length+1).split('/');
    const parent=await resolveParent(temp,rel.slice(0,-1));
    const name=rel[rel.length-1];
    if(await entryKind(parent,name))throw bad('EXPORT_DESTINATION_CONFLICT');
    if(e.kind==='directory'){
      const dir=await parent.getDirectoryHandle(name,{create:true});
      await verifyEmpty(dir);
    }else{
      const file=await parent.getFileHandle(name,{create:true});
      const initial=await file.getFile();
      if(initial.size!==0)throw bad('EXPORT_DESTINATION_CONFLICT');
      await writeFile(e,file,read,signal);
    }
    onProgress?.(i,total);
  }
}
async function collectStructure(dir,prefix,out){
  for await(const handle of dir.values()){
    const path=prefix?prefix+'/'+handle.name:handle.name;
    if(handle.kind==='directory'){out.set(path.normalize('NFC'),{kind:'directory'});await collectStructure(handle,path,out);}
    else{const f=await handle.getFile();out.set(path.normalize('NFC'),{kind:'file',size:f.size});}
  }
}
function expectedStructure(manifest){
  const map=new Map();
  for(const e of manifest.entries.slice(1)){
    const rel=e.path.slice(manifest.name.length+1);
    map.set(rel.normalize('NFC'),e.kind==='directory'?{kind:'directory'}:{kind:'file',size:e.size});
  }
  return map;
}
function sameStructure(actual,expected){
  if(actual.size!==expected.size)return false;
  for(const [k,v] of expected){const a=actual.get(k);if(!a||a.kind!==v.kind||(v.kind==='file'&&a.size!==v.size))return false;}
  return true;
}
async function verifyTree(root,manifest){
  const actual=new Map();await collectStructure(root,'',actual);
  if(!sameStructure(actual,expectedStructure(manifest)))throw bad('EXPORT_DESTINATION_CHANGED');
}
async function withExportLock(signal,fn){
  if(typeof navigator==='undefined'||!navigator.locks?.request)return fn();
  let entered=false;
  try{return await navigator.locks.request('agent-web-folder-export',{mode:'exclusive',signal},()=>{entered=true;return fn();});}
  catch(e){if(entered||e?.name==='AbortError')throw e;signal?.throwIfAborted();return fn();}
}
export async function saveFolder(manifest,destination,{signal,onProgress,read}={}){
  if(!FOLDER_EXPORT_ENABLED)bad('FOLDER_EXPORT_NOT_SAFE');
  validateManifest(manifest);
  signal?.throwIfAborted();
  return withExportLock(signal,()=>exportUnlocked(manifest,destination,signal,onProgress,read));
}
async function exportUnlocked(manifest,destination,signal,onProgress,read){
  const name=manifest.name;
  if(await entryKind(destination,name))throw bad('DIRECTORY_EXISTS');
  // Creation may have succeeded even if the browser reports an error. Never
  // remove a possibly partial destination: it might contain the owner's data.
  try{
    const root=await destination.getDirectoryHandle(name,{create:true});
    await verifyEmpty(root);
    await writeTree(manifest,root,read,signal,onProgress);
    await verifyTree(root,manifest);
    return {name};
  }catch(error){
    const e=error instanceof Error?error:new Error('EXPORT_READ_FAILED');
    e.partial=true;e.tempName=name;
    throw e;
  }
}
