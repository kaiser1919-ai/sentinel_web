// Offline check of an already-local update. No download, unpack, trust-state
// changes or execution. Trust arguments MUST come from a separate owner source.
import {openSync,closeSync,fstatSync,readSync,constants as C} from 'node:fs';
import {privateBytes,absolutePath} from '../src/config.mjs';
import {draftLocalAssetPlan,verifiedDescriptorIdentity,verifySignedRelease} from '../src/update-verify.mjs';

const HEX=/^[a-f0-9]{64}$/;
const OPTIONS=['--asset','--signature-envelope','--public-key-file','--key-fingerprint','--installed-version',
 '--current-release-sha256','--highest-trusted-version','--tag'];
const fail=()=>{throw Error('UPDATE_LOCAL_CHECK_REFUSED');};
const text=bytes=>new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);

function decodeEnvelope(raw){
 const value=JSON.parse(raw);
 if(!value||value.schema!==1||typeof value.manifestBase64!=='string'||typeof value.signatureBase64!=='string')fail();
 const canonical=JSON.stringify({schema:1,manifestBase64:value.manifestBase64,signatureBase64:value.signatureBase64});
 if(raw!==canonical&&raw!==canonical+'\n')fail();
 const manifest=Buffer.from(value.manifestBase64,'base64'),signature=Buffer.from(value.signatureBase64,'base64');
 if(manifest.toString('base64')!==value.manifestBase64||signature.toString('base64')!==value.signatureBase64)fail();
 return {manifest,signature};
}

function* readAsset(path,expectedBytes){
 absolutePath(path);
 const parts=path.split('/').filter(Boolean);
 if(parts.some(part=>part==='.'))fail();
 let dir=openSync('/',C.O_RDONLY|C.O_DIRECTORY|C.O_NOFOLLOW),fd;
 try{
  for(const name of parts.slice(0,-1)){
   const next=openSync(`/proc/self/fd/${dir}/${name}`,C.O_RDONLY|C.O_DIRECTORY|C.O_NOFOLLOW);
   closeSync(dir);dir=next;
  }
  fd=openSync(`/proc/self/fd/${dir}/${parts.at(-1)}`,C.O_RDONLY|C.O_NOFOLLOW|C.O_NONBLOCK);
  const before=fstatSync(fd,{bigint:true});
  if(!before.isFile()||before.nlink!==1n||before.size!==BigInt(expectedBytes))fail();
  const buffer=Buffer.alloc(64*1024);let seen=0;
  for(;;){
   const count=readSync(fd,buffer,0,Math.min(buffer.length,expectedBytes-seen+1),null);
   if(count===0)break;
   seen+=count;if(seen>expectedBytes)fail();
   yield buffer.subarray(0,count);
  }
  const after=fstatSync(fd,{bigint:true});
  if(seen!==expectedBytes||['dev','ino','mode','uid','nlink','size','mtimeNs','ctimeNs'].some(k=>before[k]!==after[k]))fail();
 }finally{if(fd!==undefined)closeSync(fd);closeSync(dir);}
}

function main(args){
 if(args.length===1&&args[0]==='--help'){
  console.log(`Read-only local package check: ${OPTIONS.map(flag=>flag+' VALUE').join(' ')}`);
  return;
 }
 if(args.length!==OPTIONS.length*2)fail();
 const values=new Map();
 for(let i=0;i<args.length;i+=2){if(!OPTIONS.includes(args[i])||values.has(args[i]))fail();values.set(args[i],args[i+1]);}
 const value=name=>values.get('--'+name);
 if(!HEX.test(value('key-fingerprint'))||!HEX.test(value('current-release-sha256')))fail();
 const publicKeyPem=text(privateBytes(value('public-key-file'),4096));
 if(!/^-----BEGIN PUBLIC KEY-----\n[A-Za-z0-9+/=]+\n-----END PUBLIC KEY-----\n$/.test(publicKeyPem))fail();
 const {manifest,signature}=decodeEnvelope(text(privateBytes(value('signature-envelope'),8192)));
 const installedVersion=value('installed-version'),currentReleaseSha256=value('current-release-sha256');
 const descriptor=verifySignedRelease({manifest,signature,publicKeyPem,installedVersion,
  expectedTag:value('tag'),highestTrustedVersion:value('highest-trusted-version')});
 if(verifiedDescriptorIdentity(descriptor).keyFingerprint!==value('key-fingerprint'))fail();
 const plan=draftLocalAssetPlan({descriptor,installedVersion,currentReleaseSha256,
  assetChunks:readAsset(value('asset'),descriptor.assetBytes)});
 console.log(JSON.stringify(plan));
}
try{main(process.argv.slice(2));}
catch{process.stderr.write('UPDATE_LOCAL_CHECK_REFUSED\n');process.exitCode=1;}
