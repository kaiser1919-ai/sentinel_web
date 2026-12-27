// Explicit filesystem mounts. Paths exposed to the browser are opaque mount IDs.
import {openSync,closeSync,fstatSync,constants as C} from 'node:fs';
import {isAbsolute,relative,sep} from 'node:path';
import {Files} from './files.mjs';
import {fail} from './util.mjs';
const restricted=new Set(['.ssh','.aws','.gnupg','.azure','.kube','.agent-web','.runtime','.agent','.codex','.claude','.maintenance','logs','keyrings']);
function sensitiveRoot(path){
 return path.split('/').filter(Boolean).some(part=>{
  const name=part.toLowerCase();
  return restricted.has(name)||['.env','.netrc','.npmrc','.pypirc','.claude.json','auth.json','credentials.json','bots.json','gateway-token','web-auth.json'].includes(name)||name.startsWith('.env.')||name.startsWith('.agent-web-')||/(credential|password|secret|access_token|refresh_token)/.test(name)||/\.(pem|key|p12|pfx|kdbx)$/.test(name);
 });
}
function validIdentity(v){
 return !!v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).sort().join(',')==='birthNs,device,inode'&&
  ['device','inode','birthNs'].every(k=>typeof v[k]==='string'&&/^(0|[1-9][0-9]{0,29})$/.test(v[k]))&&v.inode!=='0'&&v.birthNs!=='0';
}
function checkedRoot(path,identity){
 if(typeof path!=='string'||!isAbsolute(path)||path==='/'||path.split('/').includes('..')||/[\x00-\x1f\x7f]/.test(path)||sensitiveRoot(path))fail('FILE_GRANT_INVALID');
 let fd=openSync('/',C.O_RDONLY|C.O_DIRECTORY|C.O_NOFOLLOW);
 try{for(const part of path.split('/').filter(Boolean)){const next=openSync(`/proc/self/fd/${fd}/${part}`,C.O_RDONLY|C.O_DIRECTORY|C.O_NOFOLLOW);closeSync(fd);fd=next;}const current=fstatSync(fd,{bigint:true});if(!current.isDirectory())fail('FILE_GRANT_INVALID');if(identity!==undefined&&(!validIdentity(identity)||String(current.dev)!==identity.device||String(current.ino)!==identity.inode||String(current.birthtimeNs)!==identity.birthNs))fail('FILE_GRANT_ROOT_CHANGED');return fd;}
 catch(error){closeSync(fd);throw error;}
}
// Resolve the data directory component by component without following symlinks.
// The descriptor protects this comparison only; later operations still re-open.
function dataDirectoryIdentity(path){
 if(typeof path!=='string'||!isAbsolute(path)||path==='/'||path.includes('\\')||path.split('/').some(p=>p==='..'||/[\x00-\x1f\x7f]/.test(p)))fail('FILE_GRANT_INVALID');
 let fd;
 try{
  fd=openSync('/',C.O_RDONLY|C.O_DIRECTORY|C.O_NOFOLLOW);
  for(const part of path.split('/').filter(Boolean)){const next=openSync(`/proc/self/fd/${fd}/${part}`,C.O_RDONLY|C.O_DIRECTORY|C.O_NOFOLLOW);closeSync(fd);fd=next;}
  return fstatSync(fd,{bigint:true});
 }catch{fail('FILE_GRANT_INVALID');}finally{if(fd!==undefined)closeSync(fd);}
}
export class GrantedFiles {
 constructor(grants,dir,{limit=25*1024*1024}={}){
  if(!Array.isArray(grants)||grants.length>100)fail('FILE_GRANTS_INVALID');
  this.limit=limit;this.mounts=[];
  try{for(const [index,g] of grants.entries()){
   if(!g||Object.keys(g).some(k=>!['root','mode','identity'].includes(k))||!['read','write'].includes(g.mode))fail('FILE_GRANT_INVALID');
   if(g.identity===undefined){
    if(typeof g.root!=='string'||!isAbsolute(g.root)||g.root==='/'||g.root.split('/').includes('..'))fail('FILE_GRANT_INVALID');
    fail('FILE_GRANT_REAUTH_REQUIRED');
   }
   // A grant inside the application's own private data directory would
   // bypass the descendant protection used when a parent directory is granted.
   if(typeof dir!=='string'||!isAbsolute(dir))fail('FILE_GRANT_INVALID');
   if(typeof g.root==='string'&&isAbsolute(g.root)){
    const fromData=relative(dir,g.root);
    if(fromData===''||(fromData!=='..'&&!fromData.startsWith('..'+sep)&&!isAbsolute(fromData)))fail('FILE_GRANT_INVALID');
   }
   const dataIdentity=dataDirectoryIdentity(dir);
   const rootFd=checkedRoot(g.root,g.identity);
   try{const rootIdentity=fstatSync(rootFd,{bigint:true});if(rootIdentity.dev===dataIdentity.dev&&rootIdentity.ino===dataIdentity.ino)fail('FILE_GRANT_INVALID');this.mounts.push({id:`mount-${index+1}`,mode:g.mode,rootFd,files:new Files(g.root,dir,{limit,rootFd,writablePaths:g.mode==='write'?null:[]})});}
   catch(error){closeSync(rootFd);throw error;}
  }}catch(error){this.close();throw error;}
 }
 close(){for(const mount of this.mounts){if(mount.rootFd!==null){closeSync(mount.rootFd);mount.rootFd=null;mount.files.rootFd=null;}}
 }
 sealAndWaitForWorkers(){return Promise.all(this.mounts.map(mount=>mount.files.sealAndWaitForWorkers()));}
 resolve(path,{root=false}={}){
  if(typeof path!=='string'||path.includes('\\')||path.split('/').some(p=>p==='.'||p==='..'||/[\x00-\x1f\x7f]/.test(p)))fail('INVALID_PATH');
  const [id,...parts]=path.split('/'),mount=this.mounts.find(m=>m.id===id);
  if(!mount||(!root&&!parts.length)||parts.some(p=>!p))fail(this.mounts.length?'INVALID_PATH':'FILES_DISABLED',403);
  return {mount,path:parts.join('/')};
 }
 translate(action,{root=false}={}){
  const source=this.resolve(action.path,{root}),out={...action,path:source.path};
  if(action.target!==undefined){const target=this.resolve(action.target);if(target.mount!==source.mount)fail('CROSS_MOUNT_OPERATION_FORBIDDEN',403);out.target=target.path;}
  if(source.mount.mode==='read'&&['mkdir','write','upload','copy','move','delete'].includes(action.op))fail('WRITE_SCOPE_FORBIDDEN',403);
  return {mount:source.mount,action:out};
 }
 async call(action){
  if(action.op==='list'&&action.path==='')return {entries:this.mounts.map(m=>({name:m.id,path:m.id,kind:'directory',size:0,protected:false,readOnly:m.mode==='read'}))};
  const {mount,action:translated}=this.translate(action,{root:action.op==='list'}),r=await mount.files.call(translated);
  if(action.op==='list')return {...r,entries:r.entries.map(e=>({...e,path:mount.id+'/'+e.path,readOnly:mount.mode==='read'}))};
  return r;
 }
 async prepare(owner,action){
  const {mount,action:translated}=this.translate(action),r=await mount.files.prepare(owner,translated);
  return {...r,path:action.op==='delete'?action.path:action.target??action.path};
 }
 async sourceVersion(path){
  const resolved=this.resolve(path);
  if(resolved.mount.mode!=='write')fail('WRITE_SCOPE_FORBIDDEN',403);
  const {version}=await resolved.mount.files.call({op:'fingerprint',path:resolved.path});
  return {version};
 }
 async execute(owner,action){
  if(action.op==='list')return this.call(action);
  const {mount,action:translated}=this.translate(action),r=await mount.files.execute(owner,translated);
  return r;
 }
}
