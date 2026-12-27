// Read-only *advisory* check. No network on import, no credentials, no download,
// no installation, and no claim that metadata authenticates a release artifact.
import {assessStableRelease,compareStableVersions} from './update-version.mjs';
const OWNER=/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
const REPO=/^[A-Za-z0-9._-]{1,100}$/;
const LIMIT=128*1024;
const error=code=>Object.assign(new Error(code),{code});
export function githubLatestURL(owner,repository){
 if(typeof owner!=='string'||!OWNER.test(owner)||owner.includes('--')||
    typeof repository!=='string'||!REPO.test(repository)||['.','..'].includes(repository))throw error('UPDATE_SOURCE_INVALID');
 return `https://api.github.com/repos/${owner}/${repository}/releases/latest`;
}
async function limitedJSON(response){
 if(!/^(?:application\/json|application\/vnd\.github\+json)(?:\s*;|\s*$)/i.test(response.headers.get('content-type')||''))throw error('UPDATE_RESPONSE_INVALID');
 const reader=response.body?.getReader();if(!reader)throw error('UPDATE_RESPONSE_INVALID');
 const parts=[];let size=0;
 try{
  for(;;){const item=await reader.read();if(item.done)break;size+=item.value.byteLength;if(size>LIMIT)throw error('UPDATE_RESPONSE_TOO_LARGE');parts.push(Buffer.from(item.value));}
  try{return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(parts)));}catch{throw error('UPDATE_RESPONSE_INVALID');}
 }finally{try{void reader.cancel().catch(()=>{});}catch{}try{reader.releaseLock();}catch{}}
}
export async function checkGithubRelease({owner,repository,installedVersion,fetchImpl=globalThis.fetch,timeoutMs=10000,signal}={}){
 const url=githubLatestURL(owner,repository);
 compareStableVersions(installedVersion,installedVersion); // validate before any request
 if(typeof fetchImpl!=='function'||!Number.isInteger(timeoutMs)||timeoutMs<1||timeoutMs>30000||
    (signal!==undefined&&!(signal instanceof AbortSignal)))throw error('UPDATE_CONFIG_INVALID');
 if(signal?.aborted)throw error('UPDATE_CHECK_CANCELLED');
 const controller=new AbortController();let timer,timedOut=false,onAbort;
 const timeout=new Promise((_,reject)=>{timer=setTimeout(()=>{timedOut=true;controller.abort();reject(error('UPDATE_CHECK_TIMEOUT'));},timeoutMs);});
 const cancelled=new Promise((_,reject)=>{onAbort=()=>{controller.abort();reject(error('UPDATE_CHECK_CANCELLED'));};signal?.addEventListener('abort',onAbort,{once:true});});
 const request=(async()=>{
  let response;
  try{response=await fetchImpl(url,{method:'GET',redirect:'error',cache:'no-store',headers:{accept:'application/vnd.github+json','x-github-api-version':'2022-11-28','user-agent':'agent-web-update-check'},signal:controller.signal});}
  catch{throw error(signal?.aborted?'UPDATE_CHECK_CANCELLED':timedOut?'UPDATE_CHECK_TIMEOUT':'UPDATE_CHECK_UNAVAILABLE');}
  if(!response||typeof response.status!=='number'||!response.headers)throw error('UPDATE_RESPONSE_INVALID');
  if(response.status!==200){
   try{void response.body?.cancel().catch(()=>{});}catch{}
   if(response.status===404)throw error('UPDATE_RELEASE_NOT_FOUND');
   if(response.status===403||response.status===429)throw error('UPDATE_RATE_LIMIT_OR_DENIED');
   throw error('UPDATE_CHECK_UNAVAILABLE');
  }
  let data;
  try{data=await limitedJSON(response);}catch(e){
   if(['UPDATE_RESPONSE_INVALID','UPDATE_RESPONSE_TOO_LARGE'].includes(e?.code))throw error(e.code);
   throw error('UPDATE_RESPONSE_INVALID');
  }
  try{return assessStableRelease(installedVersion,data);}catch(e){if(e?.code==='UPDATE_VERSION_UNSUPPORTED'||e?.code==='UPDATE_RELEASE_INVALID')throw error(e.code);throw error('UPDATE_RESPONSE_INVALID');}
 })();
 try{return await Promise.race([request,timeout,cancelled]);}finally{clearTimeout(timer);signal?.removeEventListener('abort',onAbort);controller.abort();}
}
