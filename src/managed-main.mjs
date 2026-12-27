// Installed worker. Only the trusted supervisor supplies these descriptors.
import {createHash} from 'node:crypto';
import {fstatSync,lstatSync,readFileSync,writeSync,closeSync} from 'node:fs';
import {createInterface} from 'node:readline';
import {Readable} from 'node:stream';
import {fileURLToPath} from 'node:url';

const args=process.argv.slice(2);
const [releaseFd,homeFd,slotFd,reportFd,release,nonce,dev,ino,listenerFd,listenerIdentity,uidArg,gidArg]=args;
const digest=/^[a-f0-9]{64}$/;
const decimal=/^[0-9]+$/;
const canonicalFd=/^(0|[1-9][0-9]*)$/;
const linuxId=value=>/^[1-9][0-9]{0,9}$/.test(value)&&Number(value)<=0xfffffffe;
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
let canReport=false;
function splitProcessIdentity(uid,gid){
  // Linux reports real, effective, saved and filesystem IDs separately.
  const status=readFileSync('/proc/self/status','utf8');
  const ids=(field,wanted)=>{
    const raw=new RegExp(`^${field}:[ \\t]+([0-9]+)[ \\t]+([0-9]+)[ \\t]+([0-9]+)[ \\t]+([0-9]+)$`,'m').exec(status);
    return raw!==null&&raw.slice(1).every(value=>Number(value)===wanted);
  };
  return ids('Uid',uid)&&ids('Gid',gid)&&/^NoNewPrivs:[ \t]+1$/m.test(status)&&
    ['CapInh','CapPrm','CapEff','CapAmb'].every(field=>new RegExp(`^${field}:[ \\t]+0+$`,'m').test(status));
}
function report(kind,extra={}){
  writeSync(Number(reportFd),JSON.stringify({kind,pid:process.pid,release,nonce,...extra})+'\n');
}
async function observe(app){
  const request=Object.assign(Readable.from([]),{method:'GET',url:'/health',headers:{}});
  let status,body;
  await app.handler(request,{
    setHeader(){},writeHead(value){status=value;},end(raw){body=JSON.parse(raw);}
  });
  if(status!==200||body?.ok!==true||body.release!==release||body.nonce!==nonce||
      Object.keys(body).length!==3)throw Error('MANAGED_HEALTH_INVALID');
}
async function run(){
  const split=args.length===12;
  const inherited=args.length===10||split;
  // Split launch leaves the protected process slot with the writer. It
  // supplies no slot descriptor to the less privileged worker.
  const descriptors=split?[releaseFd,homeFd,reportFd]:[releaseFd,homeFd,slotFd,reportFd];
  if(inherited)descriptors.push(listenerFd);
  if((args.length!==8&&!inherited)||descriptors.some(value=>!decimal.test(value))||
      new Set(descriptors.map(Number)).size!==descriptors.length||
      (inherited&&descriptors.some(value=>!canonicalFd.test(value)||Number(value)<3||Number(value)>0x7fffffff))||
      (split&&(slotFd!=='-'||!linuxId(uidArg)||!linuxId(gidArg)))||
      !digest.test(release)||!digest.test(nonce)||!decimal.test(dev)||!decimal.test(ino)){
    throw Error('MANAGED_WORKER_ARGUMENTS');
  }
  const fdPath='/proc/self/fd/'+releaseFd;
  const selected=fstatSync(Number(releaseFd),{bigint:true});
  const pinnedHome=fstatSync(Number(homeFd),{bigint:true});
  const namedHome=lstatSync(process.env.AGENT_WEB_HOME,{bigint:true});
  if(fileURLToPath(import.meta.url)!==fdPath+'/src/managed-main.mjs'||
      !selected.isDirectory()||selected.dev.toString()!==dev||selected.ino.toString()!==ino||
      !pinnedHome.isDirectory()||!namedHome.isDirectory()||
      pinnedHome.dev!==namedHome.dev||pinnedHome.ino!==namedHome.ino||
      (!split&&!fstatSync(Number(slotFd)).isFile())||!fstatSync(Number(reportFd)).isFIFO()){
    throw Error('MANAGED_WORKER_SELECTION_CHANGED');
  }
  canReport=true;
  const uid=Number(uidArg);
  const gid=Number(gidArg);
  const expectedConfiguration=process.env.AGENT_WEB_CONFIGURATION_SHA;
  if(split){
    if(!digest.test(expectedConfiguration)||!splitProcessIdentity(uid,gid)||process.getuid()!==uid||process.geteuid()!==uid||
        process.getgid()!==gid||process.getegid()!==gid||
        process.getgroups().some(group=>group!==gid)||
        [pinnedHome,namedHome].some(home=>
          home.uid!==BigInt(uid)||home.gid!==BigInt(gid)||(home.mode&0o7777n)!==0o700n)){
      throw Error('MANAGED_WORKER_IDENTITY_INVALID');
    }
  }
  if(inherited){
    const listener=fstatSync(Number(listenerFd),{bigint:true});
    if(!listener.isSocket()||listenerIdentity!==`${listener.dev}:${listener.ino}`){
      throw Error('MANAGED_LISTENER_FD_INVALID');
    }
  }
  const raw=readFileSync(fdPath+'/manifest.json');
  const manifest=JSON.parse(raw);
  const files=Object.fromEntries(Object.keys(manifest.files).sort().map(key=>[key,manifest.files[key]]));
  if(sha(JSON.stringify({files,manifest_sha256:sha(raw)}))!==release||
      manifest.version!==process.env.AGENT_WEB_RELEASE_VERSION||
      release!==process.env.AGENT_WEB_RELEASE_SHA||nonce!==process.env.AGENT_WEB_HEALTH_NONCE){
    throw Error('MANAGED_WORKER_SELECTION_CHANGED');
  }
  const {startProduction}=await import('./production.mjs');
  let app;
  try{
    try{
      const options=inherited?{signals:false,listenerFd:Number(listenerFd)}:{signals:false};
      if(split)options.expectedConfiguration=expectedConfiguration;
      ({app}=await startProduction(options));
    }catch(error){
      if(error?.code!=='GATEWAY_INCOMPATIBLE')throw error;
      report('incompatible');
      process.exitCode=42;
      return;
    }
    await observe(app);
    report('ready',split?{dev,ino,uid,gid,configurationSha:expectedConfiguration}:{dev,ino});
    const input=createInterface({input:process.stdin,crlfDelay:Infinity});
    try{
      for await(const command of input){
        if(command!=='{"op":"stop"}')throw Error('MANAGED_WORKER_PROTOCOL');
        await app.close();
        app=undefined;
        report('stopped');
        break;
      }
    }finally{input.close();}
  }finally{await app?.close();}
}
try{await run();}
catch{process.exitCode=43;if(canReport){try{report('unknown');}catch{}}}
finally{if(canReport)closeSync(Number(reportFd));}
