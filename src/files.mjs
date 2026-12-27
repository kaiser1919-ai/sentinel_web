import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { join, relative } from 'node:path';
import { mkdirSync, openSync, constants as C } from 'node:fs';
import { uid, fail, hash } from './util.mjs';
const workerPath=fileURLToPath(new URL('./files.py',import.meta.url));
// Under the managed worker this module lives behind the pinned release
// descriptor (/proc/self/fd/<n>/...), which spawned children do not inherit.
// Open the script once and hand it to the child as a stable descriptor.
let workerFd=null;
function workerScript(){if(workerFd===null)workerFd=openSync(workerPath,C.O_RDONLY);return workerFd;}
const mutating=new Set(['mkdir','write','upload','copy','move','delete','append_attachment']);
const errorCode=/^[A-Z][A-Z0-9_]{1,80}$/;
const validVersion=value=>typeof value==='string'&&value.length===64&&/^[a-f0-9]{64}$/.test(value);
const workerError=(code,status)=>Object.assign(new Error(code),{code,status});
export class Files {
  #workers=new Set();
  #sealed=false;
  constructor(root,dir,{limit=25*1024*1024,protectedPaths=[],writablePaths=null,ownerFull=false,rootFd}={}){
    this.ownerFull=false;this.rootFd=rootFd;this.root=root;this.dir=dir;this.limit=limit;this.writablePaths=writablePaths;this.confirmations=new Map();
    mkdirSync(dir,{recursive:true,mode:0o700});
    const rel=relative(root,dir);this.protectedPaths=this.ownerFull?[]:[...protectedPaths,...(!rel.startsWith('..')&&!rel.startsWith('/')?[rel]:[])];
  }
  // The HTTP result may already be a timeout while the process still owns an
  // inherited root descriptor. This barrier is only for local child reaping.
  sealAndWaitForWorkers(){this.#sealed=true;return Promise.all([...this.#workers]);}
  call(args){
    if(this.#sealed||!Number.isInteger(this.rootFd))return Promise.reject(workerError('FILE_GRANT_CLOSED',503));
    return new Promise((resolve,reject)=>{
      const input=JSON.stringify({...args,_protected:this.protectedPaths,_writable:this.ownerFull?null:this.writablePaths,_ownerFull:this.ownerFull});
      const child=spawn('python3',['/proc/self/fd/4',this.root,join(this.dir,'files.lock')],{env:{PATH:process.env.PATH||'/usr/bin:/bin',LANG:'C.UTF-8',LC_ALL:'C.UTF-8',AGENT_WEB_FILE_LIMIT:String(this.limit)},stdio:['pipe','pipe','pipe',this.rootFd,workerScript()]});
      let done;
      const completion=new Promise(resolveDone=>{done=resolveDone;});
      this.#workers.add(completion);
      let out='',bytes=0,failure=null;const cap=this.limit*1.5+1024*1024;
      const unknown=(readCode,status)=>mutating.has(args.op)?workerError('FILE_RECOVERY_REQUIRED',409):workerError(readCode,status);
      function stop(error){
        if(failure)return;
        failure=error;clearTimeout(timer);
        try{child.kill('SIGKILL');}catch{/* only close proves that the worker is gone */}
        reject(error);
      }
      const timer=setTimeout(()=>stop(workerError('FILE_TIMEOUT',504)),60000);
      child.stdout.on('data',d=>{if(failure)return;bytes+=d.length;if(bytes>cap)stop(unknown('FILE_WORKER_OUTPUT_LIMIT',503));else out+=d;});
      child.stderr.resume();child.stdin.on('error',()=>{});
      child.on('error',e=>{if(!failure){failure=e;clearTimeout(timer);reject(e);}});
      child.once('close',(code,signal)=>{
        clearTimeout(timer);this.#workers.delete(completion);done();
        if(failure)return;
        if(code!==0||signal){reject(unknown('FILE_WORKER_EXIT_UNCONFIRMED',503));return;}
        let r;try{r=JSON.parse(out);}catch{reject(unknown('FILE_WORKER_REPLY_INVALID',503));return;}
        if(!r||Array.isArray(r)||typeof r!=='object'||Object.keys(r).length!==2||
           (r.ok===true?!Object.hasOwn(r,'value'):r.ok!==false||!Object.hasOwn(r,'error')||typeof r.error!=='string'||!errorCode.test(r.error))){
          reject(unknown('FILE_WORKER_REPLY_INVALID',503));return;
        }
        try{if(!r.ok)fail(r.error,r.error==='FILE_MOUNT_BOUNDARY'?403:r.error==='FILE_MOUNT_ID_UNAVAILABLE'?503:['FILE_CONFLICT','FILE_EXISTS','DIRECTORY_EXISTS','FILE_MUTATION_NOT_SAFE','FILE_RECOVERY_REQUIRED','FILE_DIRECTORY_COPY_NOT_READY','FILE_GRANT_ROOT_CHANGED','FILE_SOURCE_VERSION_REQUIRED'].includes(r.error)?409:400);resolve(r.value);}catch(e){reject(e);}
      });
      child.stdin.end(input);
    });
  }
  async prepare(owner,action){
    if(!['delete','copy','move','upload'].includes(action.op))fail('INVALID_CONFIRMATION');
    for(const [id,c]of this.confirmations)if(c.expires<Date.now())this.confirmations.delete(id);
    if(this.confirmations.size>100)fail('TOO_MANY_CONFIRMATIONS',429);
    const path=action.op==='delete'?action.path:action.op==='upload'?action.path:action.target;
    const source=['copy','move'].includes(action.op)?await this.call({op:'fingerprint',path:action.path}):null;
    let destination={version:null,directory:false};
    if(action.op==='delete')destination=await this.call({op:'fingerprint',path});
    else try{destination=await this.call({op:'fingerprint',path});}catch(e){if(e.code!=='FILE_NOT_FOUND')throw e;}
    const token=uid();const value={op:action.op,path:action.path,target:action.target,...(source?{expected:source.version}:{}),[source?'targetVersion':'expected']:destination.version,payloadHash:action.op==='upload'?hash(String(action.base64)):null};
    this.confirmations.set(token,{owner,action:value,expires:Date.now()+120000});
    return {token,path,directory:destination.directory,expiresIn:120,operation:action.op};
  }
  consume(owner,token,action){
    const c=this.confirmations.get(token);this.confirmations.delete(token);
    if(!c||c.owner!==owner||c.expires<Date.now())fail('CONFIRMATION_EXPIRED',409);
    if(JSON.stringify(c.action.op)!==JSON.stringify(action.op)||c.action.path!==action.path||c.action.target!==action.target)fail('CONFIRMATION_MISMATCH',409);
    if(c.action.payloadHash&&c.action.payloadHash!==hash(String(action.base64)))fail('CONFIRMATION_MISMATCH',409);
    return {...action,expected:c.action.expected,targetVersion:c.action.targetVersion};
  }
  async execute(owner,action){
    if(!['list','read','download','export','mkdir','write','upload','copy','move','delete'].includes(action.op))fail('UNKNOWN_OPERATION');
    if(action.op==='delete'&&!action.confirmation)fail('CONFIRMATION_REQUIRED',409);
    if(action.confirmation)action=this.consume(owner,action.confirmation,action);
    // A copy/move version describes the source only. It never allows replacing
    // the destination. An upload overwrite still requires a server token.
    else if(action.op==='upload')action={...action,targetVersion:null,expected:null};
    else if(['copy','move'].includes(action.op))action={...action,targetVersion:null};
    if(['copy','move'].includes(action.op)&&!validVersion(action.expected))fail('FILE_SOURCE_VERSION_REQUIRED',409);
    return this.call(action);
  }
}
