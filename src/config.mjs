// Local, owner-selected configuration. Never load a bot env or infer server paths.
import {openSync,closeSync,fstatSync,readSync,constants as C} from 'node:fs';
import {isAbsolute,join,relative,sep} from 'node:path';
import {inflateSync} from 'node:zlib';
import {createHash} from 'node:crypto';

export class ConfigurationError extends Error {
  constructor(code){super(code);this.code=code;}
}
const deny=code=>{throw new ConfigurationError(code);};
const object=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const keys=(v,allowed)=>object(v)&&Object.keys(v).every(k=>allowed.includes(k));
export function absolutePath(path){
  if(typeof path!=='string'||!isAbsolute(path)||path==='/'||path.includes('\\')||path.split('/').some(p=>p==='..')||/[\x00-\x1f\x7f]/.test(path))deny('CONFIG_PATH_INVALID');
  return path;
}
function readPrivateFd(fd,limit){
  const a=fstatSync(fd,{bigint:true});
  if(!a.isFile()||a.nlink!==1n||a.uid!==BigInt(process.getuid())||(a.mode&0o077n)!==0n||a.size>BigInt(limit))deny('PRIVATE_CONFIG_UNSAFE');
  const chunks=[];let total=0;
  while(total<=limit){const chunk=Buffer.allocUnsafe(Math.min(65536,limit+1-total));const count=readSync(fd,chunk,0,chunk.length,null);if(count===0)break;chunks.push(chunk.subarray(0,count));total+=count;}
  if(total>limit)deny('PRIVATE_CONFIG_CHANGED');
  const data=Buffer.concat(chunks,total),b=fstatSync(fd,{bigint:true});
  if(data.length>limit||BigInt(data.length)!==a.size||['dev','ino','mode','uid','nlink','size','mtimeNs','ctimeNs'].some(k=>a[k]!==b[k]))deny('PRIVATE_CONFIG_CHANGED');
  return data;
}
export function privateBytes(path,limit=1048576){
  if(!Number.isSafeInteger(limit)||limit<0||limit>1048576)deny('PRIVATE_CONFIG_UNSAFE');
  absolutePath(path);let dir,fd;
  try{
    dir=openSync('/',C.O_RDONLY|C.O_DIRECTORY|C.O_NOFOLLOW);
    const parts=path.split('/').filter(Boolean),name=parts.pop();
    for(const part of parts){const next=openSync(`/proc/self/fd/${dir}/${part}`,C.O_RDONLY|C.O_DIRECTORY|C.O_NOFOLLOW);closeSync(dir);dir=next;}
    fd=openSync(`/proc/self/fd/${dir}/${name}`,C.O_RDONLY|C.O_NOFOLLOW|C.O_NONBLOCK);
    return readPrivateFd(fd,limit);
  }catch(error){if(error instanceof ConfigurationError)throw error;deny('PRIVATE_CONFIG_UNAVAILABLE');}
  finally{if(fd!==undefined)closeSync(fd);if(dir!==undefined)closeSync(dir);}
}
function pinnedConfigBytes(configFd,name,limit=1048576,missing=false){
  const parts=name.split('/');
  if(!parts.length||parts.some(p=>!p||p==='.'||p==='..'||p.includes('\\')))deny('PRIVATE_CONFIG_UNSAFE');
  let fd,dir;
  try{
    let parent=configFd;
    for(const part of parts.slice(0,-1)){
      const next=openSync(`/proc/self/fd/${parent}/${part}`,C.O_RDONLY|C.O_DIRECTORY|C.O_NOFOLLOW);
      if(dir!==undefined)closeSync(dir);dir=next;parent=dir;
    }
    fd=openSync(`/proc/self/fd/${parent}/${parts.at(-1)}`,C.O_RDONLY|C.O_NOFOLLOW|C.O_NONBLOCK);
    return readPrivateFd(fd,limit);
  }catch(error){if(missing&&error?.code==='ENOENT')return null;if(error instanceof ConfigurationError)throw error;deny('PRIVATE_CONFIG_UNAVAILABLE');}
  finally{if(fd!==undefined)closeSync(fd);if(dir!==undefined)closeSync(dir);}
}
// JSON.parse alone silently accepts duplicate object keys, Buffer.toString
// replaces malformed UTF-8 and TextDecoder silently strips a leading UTF-8
// BOM. Validate all three so runtime agrees with the Python config reader,
// which decodes strict UTF-8 text and rejects a BOM. The grammar is first
// checked by JSON.parse; the bounded walk then checks decoded object keys in
// each individual scope.
function parseStrictJson(bytes){
 try{
  if(bytes.length>=3&&bytes[0]===0xef&&bytes[1]===0xbb&&bytes[2]===0xbf)throw Error('bom');
  const text=new TextDecoder('utf-8',{fatal:true}).decode(bytes),parsed=JSON.parse(text);let i=0;
  const whitespace=()=>{while(i<text.length&&/[ \t\r\n]/.test(text[i]))i++;};
  function string(){
   const start=i++;while(i<text.length){const c=text[i++];if(c==='\\'){i++;continue;}if(c==='"')return JSON.parse(text.slice(start,i));}
   throw Error('invalid string');
  }
  function value(depth){
   if(depth>128)throw Error('depth exceeded');whitespace();
   if(text[i]==='{'){
    i++;whitespace();const seen=new Set();if(text[i]==='}'){i++;return;}
    for(;;){whitespace();const key=string();if(seen.has(key))throw Error('duplicate key');seen.add(key);
     whitespace();i++;value(depth+1);whitespace();if(text[i]==='}'){i++;return;}i++;}
   }
   if(text[i]==='['){i++;whitespace();if(text[i]===']'){i++;return;}
    for(;;){value(depth+1);whitespace();if(text[i]===']'){i++;return;}i++;}}
   if(text[i]==='"'){string();return;}
   while(i<text.length&&!/[\s,\]}]/.test(text[i]))i++;
  }
  value(0);whitespace();if(i!==text.length)throw Error('trailing content');return parsed;
 }catch{deny('PRIVATE_JSON_INVALID');}
}
export function privateJson(path){return parseStrictJson(privateBytes(path));}
export function validateSettings(s){
  if(!keys(s,['schema','agentName','ownerName','emblem','fileAccess'])||s.schema!==1||!Array.isArray(s.fileAccess)||s.fileAccess.length>100)deny('SETTINGS_SCHEMA_INVALID');
  for(const k of ['agentName','ownerName','emblem']){
    const max=k==='emblem'?256:80,v=s[k];
    const invalid=typeof v!=='string'||!v.trim()||v!==v.trim()||Array.from(v).length>max||Array.from(v).some(c=>/\p{C}/u.test(c)&&!(k==='emblem'&&c==='\u200d'));
    if(invalid)deny('PERSONALIZATION_INVALID');
  }
  for(const g of s.fileAccess){
    if(!keys(g,['root','mode','identity'])||!['read','write'].includes(g.mode)||!Object.hasOwn(g,'root')||!Object.hasOwn(g,'mode'))deny('FILE_GRANT_INVALID');absolutePath(g.root);
    if(g.identity!==undefined){const v=g.identity;
      if(!keys(v,['device','inode','birthNs'])||Object.keys(v).length!==3||!['device','inode','birthNs'].every(k=>typeof v[k]==='string'&&/^(0|[1-9][0-9]{0,29})$/.test(v[k]))||v.inode==='0'||v.birthNs==='0')deny('FILE_GRANT_INVALID');
    }
  }
  return structuredClone(s);
}
const MAX_BRANDING_RECORD=384*1024;
function readBrandingOverlay(bytes){
  if(bytes===null)return null;
  const record=parseStrictJson(bytes);
  const names=['schema','agentName','ownerName','emblem','emblemPng'];
  if(!keys(record,names)||Object.keys(record).length!==names.length||record.schema!==1)deny('BRANDING_OVERLAY_INVALID');
  const {agentName,ownerName,emblem,emblemPng:encoded}=record;
  validateSettings({schema:1,agentName,ownerName,emblem,fileAccess:[]});
  let emblemPng;
  if(emblem==='@image'){
    if(typeof encoded!=='string'||!encoded||encoded.length>4*Math.ceil(256*1024/3))deny('BRANDING_OVERLAY_INVALID');
    const png=Buffer.from(encoded,'base64');
    if(encoded!==png.toString('base64'))deny('BRANDING_OVERLAY_INVALID');
    emblemPng=validatePng(png);
  }else if(encoded!==null)deny('BRANDING_OVERLAY_INVALID');
  return {agentName,ownerName,emblem,emblemPng};
}
export function validateConnection(c){
  if(!keys(c,['schema','origin','listenPort','gatewayBase','gatewayTokenPath','development','fontFamily','allowInsecureHttp'])||c.schema!==1||typeof c.development!=='boolean'||!Number.isSafeInteger(c.listenPort)||c.listenPort<1024||c.listenPort>65535)deny('CONNECTION_SCHEMA_INVALID');
  let origin,gateway;
  try{origin=new URL(c.origin);gateway=new URL(c.gatewayBase);}catch{deny('CONNECTION_URL_INVALID');}
  if(origin.origin!==c.origin||origin.username||origin.password||origin.search||origin.hash||origin.pathname!=='/')deny('ORIGIN_INVALID');
  const insecureHttp=Object.hasOwn(c,'allowInsecureHttp');
  if(insecureHttp&&(c.allowInsecureHttp!==true||c.development||origin.protocol!=='http:'))deny('INSECURE_HTTP_CHOICE_INVALID');
  if(c.development){if(origin.protocol!=='http:'||origin.hostname!=='127.0.0.1'||Number(origin.port||80)!==c.listenPort)deny('DEVELOPMENT_LOOPBACK_REQUIRED');}
  else if(origin.protocol!=='https:'&&!insecureHttp)deny('HTTPS_ORIGIN_REQUIRED');
  if(gateway.origin!==c.gatewayBase||gateway.port==='0'||gateway.protocol!=='http:'||gateway.hostname!=='127.0.0.1'||gateway.username||gateway.password||gateway.pathname!=='/'||gateway.search||gateway.hash)deny('GATEWAY_LOOPBACK_REQUIRED');
  absolutePath(c.gatewayTokenPath);
  if(c.fontFamily!==undefined&&(!['Manrope','Gilroy','system'].includes(c.fontFamily)))deny('FONT_CHOICE_INVALID');
  return structuredClone(c);
}
export function validateAuthRecord(a){
  if(!keys(a,['username','salt','hash'])||Object.keys(a).length!==3||typeof a.username!=='string'||!a.username.trim()||a.username.length>100||/[\p{C}]/u.test(a.username)||!/^[a-f0-9]{48}$/.test(a.salt||'')||!/^[a-f0-9]{128}$/.test(a.hash||''))deny('AUTH_RECORD_INVALID');
  return structuredClone(a);
}
export function crc32(bytes){
  let crc=0xffffffff;for(const byte of bytes){crc^=byte;for(let bit=0;bit<8;bit++)crc=(crc>>>1)^((crc&1)?0xedb88320:0);}return (crc^0xffffffff)>>>0;
}
export function validatePng(bytes){
  if(!Buffer.isBuffer(bytes)||bytes.length<45||bytes.length>256*1024||!bytes.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10])))deny('EMBLEM_PNG_INVALID');
  let cursor=8,ihdr=false,iend=false,idat=false,width=0,height=0,channels=0;const compressed=[];
  while(cursor+12<=bytes.length){
    const n=bytes.readUInt32BE(cursor),kindBytes=bytes.subarray(cursor+4,cursor+8);
    if(n>256*1024||cursor+n+12>bytes.length||kindBytes.some(c=>!(c>=65&&c<=90||c>=97&&c<=122))||crc32(bytes.subarray(cursor+4,cursor+8+n))!==bytes.readUInt32BE(cursor+8+n))deny('EMBLEM_PNG_INVALID');
    const kind=kindBytes.toString('ascii');
    if(!ihdr){if(kind!=='IHDR'||n!==13)deny('EMBLEM_PNG_INVALID');width=bytes.readUInt32BE(cursor+8);height=bytes.readUInt32BE(cursor+12);channels=({0:1,2:3,4:2,6:4})[bytes[cursor+17]];if(!width||!height||width>1024||height>1024||bytes[cursor+16]!==8||!channels||bytes[cursor+18]!==0||bytes[cursor+19]!==0||bytes[cursor+20]!==0)deny('EMBLEM_PNG_FORMAT_UNSUPPORTED');ihdr=true;}
    else if(kind==='IHDR')deny('EMBLEM_PNG_INVALID');
    if(kind==='IDAT'&&n>0){idat=true;compressed.push(bytes.subarray(cursor+8,cursor+8+n));}
    cursor+=n+12;
    if(kind==='IEND'){if(n!==0||cursor!==bytes.length)deny('EMBLEM_PNG_INVALID');iend=true;break;}
  }
  if(!ihdr||!iend||!idat)deny('EMBLEM_PNG_INVALID');
  const stride=width*channels+1,expected=stride*height,input=Buffer.concat(compressed);let raw;
  try{const decoded=inflateSync(input,{maxOutputLength:expected,info:true});if(decoded.engine.bytesWritten!==input.length)deny('EMBLEM_PNG_INVALID');raw=decoded.buffer;}catch{deny('EMBLEM_PNG_INVALID');}
  if(raw.length!==expected)deny('EMBLEM_PNG_INVALID');for(let row=0;row<height;row++)if(raw[row*stride]>4)deny('EMBLEM_PNG_INVALID');
  return bytes;
}
// Pin and check only the owner-selected installation and its config directory;
// ancestors such as /home or /tmp need not themselves be private. Descriptor
// checks narrow races but do not lock the filesystem or guarantee atomic reads.
function openPrivateConfigDirs(home){
  let fd,config;
  try{
    fd=openSync('/',C.O_RDONLY|C.O_DIRECTORY|C.O_NOFOLLOW);
    for(const part of home.split('/').filter(Boolean)){
      const next=openSync(`/proc/self/fd/${fd}/${part}`,C.O_RDONLY|C.O_DIRECTORY|C.O_NOFOLLOW);
      closeSync(fd);fd=next;
    }
    config=openSync(`/proc/self/fd/${fd}/config`,C.O_RDONLY|C.O_DIRECTORY|C.O_NOFOLLOW);
    for(const item of [fd,config]){const st=fstatSync(item,{bigint:true});
      if(!st.isDirectory()||st.uid!==BigInt(process.getuid())||(st.mode&0o077n)!==0n)deny('PRIVATE_CONFIG_UNSAFE');}
    return [fd,config];
  }catch(error){if(config!==undefined)closeSync(config);if(fd!==undefined)closeSync(fd);
    if(error instanceof ConfigurationError)throw error;deny('PRIVATE_CONFIG_UNAVAILABLE');}
}
function samePrivateDirs(left,right){
  return left.every((fd,i)=>{const a=fstatSync(fd,{bigint:true}),b=fstatSync(right[i],{bigint:true});
    return a.isDirectory()&&b.isDirectory()&&a.uid===BigInt(process.getuid())&&b.uid===a.uid&&
      (a.mode&0o077n)===0n&&(b.mode&0o077n)===0n&&a.dev===b.dev&&a.ino===b.ino;});
}
export function loadConfiguration(home){
  absolutePath(home);
  const pinned=openPrivateConfigDirs(home);
  try{
    const pending=pinnedConfigBytes(pinned[1],'.configure-pending.json',2048,true);
    const complete=pinnedConfigBytes(pinned[1],'.configure-complete.json',2048,true);
    if((pending===null)!==(complete===null)||(pending!==null&&!pending.equals(complete)))deny('CONFIG_RECOVERY_REQUIRED');
    const settingsBytes=pinnedConfigBytes(pinned[1],'settings.json');
    const connectionBytes=pinnedConfigBytes(pinned[1],'connection.json');
    const authBytes=pinnedConfigBytes(pinned[1],'auth.json');
    let settings,connection,authRecord;
    try{settings=validateSettings(parseStrictJson(settingsBytes));connection=validateConnection(parseStrictJson(connectionBytes));authRecord=validateAuthRecord(parseStrictJson(authBytes));}
    catch(error){if(error instanceof ConfigurationError)throw error;deny('PRIVATE_JSON_INVALID');}
    const tokenRelative=relative(join(home,'config'),connection.gatewayTokenPath);
    const tokenInConfig=tokenRelative!==''&&tokenRelative!=='..'&&!tokenRelative.startsWith('..'+sep)&&!isAbsolute(tokenRelative);
    const token=(tokenInConfig?pinnedConfigBytes(pinned[1],tokenRelative,256):privateBytes(connection.gatewayTokenPath,256)).toString('utf8').trim();
    if(!/^[a-f0-9]{64}$/.test(token))deny('GATEWAY_TOKEN_INVALID');
    const emblemBytes=pinnedConfigBytes(pinned[1],'emblem.png',256*1024,true);
    const initialEmblem=settings.emblem==='@image'?validatePng(emblemBytes):undefined;
    if(pending!==null){
      let journal;try{journal=parseStrictJson(pending);}catch{deny('CONFIG_RECOVERY_REQUIRED');}
      const names=['schema','kind','planSha256','settingsSha256','authSha256','connectionSha256','emblemSha256','tokenSha256'];
      const hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v),hash=v=>createHash('sha256').update(v).digest('hex');
      if(!keys(journal,names)||Object.keys(journal).length!==names.length||journal.schema!==1||journal.kind!=='configuration-commit-v1'||
         !['planSha256','settingsSha256','authSha256','connectionSha256','tokenSha256'].every(k=>hex(journal[k]))||
         !(journal.emblemSha256===null||hex(journal.emblemSha256))||
         !pending.equals(Buffer.from(JSON.stringify(Object.fromEntries(Object.entries(journal).sort(([a],[b])=>a<b?-1:a>b?1:0)))))||
         journal.settingsSha256!==hash(settingsBytes)||journal.authSha256!==hash(authBytes)||journal.connectionSha256!==hash(connectionBytes)||journal.tokenSha256!==hash(Buffer.from(token,'utf8'))||
         journal.emblemSha256!==(emblemBytes===null?null:hash(emblemBytes)))deny('CONFIG_RECOVERY_REQUIRED');
    }
    // A first configuration can start after the initial marker reads. Do not
    // return its files under the marker-free legacy path.
    const sameMarker=(before,after)=>before===null?after===null:after!==null&&before.equals(after);
    const pendingNow=pinnedConfigBytes(pinned[1],'.configure-pending.json',2048,true);
    const completeNow=pinnedConfigBytes(pinned[1],'.configure-complete.json',2048,true);
    if(!sameMarker(pending,pendingNow)||!sameMarker(complete,completeNow))deny('CONFIG_RECOVERY_REQUIRED');
    const overlayBytes=pinnedConfigBytes(pinned[1],'branding.json',MAX_BRANDING_RECORD,true);
    const overlay=readBrandingOverlay(overlayBytes);
    const branding={agentName:overlay?.agentName??settings.agentName,ownerName:overlay?.ownerName??settings.ownerName,
      emblem:overlay?.emblem??settings.emblem,fontFamily:connection.fontFamily||'Manrope'};
    const emblemPng=overlay===null?initialEmblem:overlay.emblemPng;
    const visible=openPrivateConfigDirs(home);
    try{if(!samePrivateDirs(pinned,visible))deny('PRIVATE_CONFIG_CHANGED');}
    finally{for(const fd of visible)closeSync(fd);}
    if(!sameMarker(overlayBytes,pinnedConfigBytes(pinned[1],'branding.json',MAX_BRANDING_RECORD,true)))deny('PRIVATE_CONFIG_CHANGED');
    return {home,settings,connection,authRecord,token,branding,emblemPng,dataDir:join(home,'data'),
      configurationSha:complete===null?null:createHash('sha256').update(complete).digest('hex')};
  }finally{for(const fd of pinned)closeSync(fd);}
}
