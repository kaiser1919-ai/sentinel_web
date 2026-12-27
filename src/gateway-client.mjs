// Server-only adapter. No browser imports, executor, CLI fallback or automatic replay.
export class GatewayError extends Error {
 constructor(code,status=502){super(code);this.name='GatewayError';this.code=code;this.status=status;}
}
const ID=/^[a-zA-Z0-9_-]{1,100}$/;
const SHA=/^[a-f0-9]{64}$/;
const FEATURES=Object.freeze(['conversations','turns','approvals','files','attachments','controls','models','voice','steering','oauth','restart','reserve']);
const SAFE_ERRORS=new Set([
 'SETTINGS_CONFLICT','WEB_CONTROL_BUSY','REAUTH_IN_PROGRESS','SERVICE_RESTARTING','RESTART_NOT_CONFIGURED','REAUTH_NOT_CONFIGURED','MODEL_CATALOG_UNAVAILABLE',
 'PAID_CONFIRMATION_REQUIRED','RESERVE_CONFIRMATION_EXPIRED','REAUTH_ASSISTANT_BUSY','REAUTH_INVALID_CALLBACK','REAUTH_INVALID_STAGE','REAUTH_NOT_FOUND',
 'REAUTH_RATE_LIMIT','REAUTH_COMMIT_FAILED','REAUTH_RECOVERY_REQUIRED','REAUTH_ALREADY_APPLIED','RESTART_CONFIRMATION_INVALID','RESTART_ACTIVE_REQUESTS',
 'RESTART_IN_PROGRESS','RESTART_FAILED','WEB_TOPIC_BUSY','WEB_TOPIC_CONFLICT','WEB_TOPIC_SELECTION_REQUIRED','WEB_DELIVERY_GUARD_NOT_READY',
 'WEB_FILE_QUOTA','WEB_FILE_CHANGED','WEB_FILE_ATOMIC_CREATE_UNAVAILABLE','WEB_FILE_OUTCOME_UNKNOWN','WEB_MESSAGE_CONFLICT','INVALID_MODEL','VOICE_INPUT_INVALID','VOICE_AUDIO_INVALID','VOICE_UNAVAILABLE','VOICE_BUSY',
 'VOICE_CAPACITY','VOICE_REQUEST_CONFLICT','VOICE_NOT_FOUND','WEB_CAPABILITY_UNAVAILABLE','WEB_FILES_NOT_READY','WEB_CONTROL_NOT_READY',
]);
const CONTROL_METHODS=Object.freeze({
 'session/close':['POST'],settings:['GET','PATCH'],'catalog/refresh':['POST'],status:['GET'],reserve:['POST'],'reserve/models':['GET'],
 'reserve/model/prepare':['POST'],'reserve/model/apply':['POST'],'reserve/model/cancel':['POST'],restart:['GET','POST'],
 'restart/prepare':['POST'],'restart/execute':['POST'],'reauth/start':['POST'],'reauth/current':['POST'],'reauth/status':['POST'],
 'reauth/submit':['POST'],'reauth/cancel':['POST'],'reauth/apply':['POST'],
});
const TOPIC_METHODS=Object.freeze({'':['GET','PATCH','DELETE'],messages:['POST'],'delete-confirm':['POST'],model:['GET','PATCH'],voice:['POST'],'voice-status':['GET']});
async function readJson(response,max){
 if(!/^application\/json(?:\s*;|\s*$)/i.test(response.headers.get('content-type')||''))throw new GatewayError('GATEWAY_RESPONSE_INVALID');
 const reader=response.body?.getReader();if(!reader)throw new GatewayError('GATEWAY_RESPONSE_INVALID');
 let size=0;const parts=[];
 try{
  while(true){const item=await reader.read();if(item.done)break;size+=item.value.byteLength;if(size>max)throw new GatewayError('GATEWAY_RESPONSE_TOO_LARGE');parts.push(Buffer.from(item.value));}
  try{return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(parts)));}catch{throw new GatewayError('GATEWAY_RESPONSE_INVALID');}
 }finally{await reader.cancel().catch(()=>{});reader.releaseLock();}
}
async function safeError(response){try{const data=await readJson(response,512);return SAFE_ERRORS.has(data?.error)?data.error:null;}catch{return null;}finally{await response.body?.cancel().catch(()=>{});}}
export function validateCapabilities(value){
 if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).some(k=>!['profile','features'].includes(k))||value.profile!=='agent-web/1')throw new GatewayError('GATEWAY_INCOMPATIBLE',503);
 const f=value.features;
 if(!f||typeof f!=='object'||Array.isArray(f)||Object.keys(f).length!==FEATURES.length||FEATURES.some(k=>typeof f[k]!=='boolean')||Object.keys(f).some(k=>!FEATURES.includes(k))||!f.conversations||!f.turns||!f.approvals||f.attachments!==f.files||f.oauth&&!f.controls||f.restart&&!f.controls||f.reserve&&!f.controls)throw new GatewayError('GATEWAY_INCOMPATIBLE',503);
 return Object.freeze({profile:'agent-web/1',features:Object.freeze(Object.fromEntries(FEATURES.map(k=>[k,f[k]])))});
}
export class GatewayClient {
 #token;#fetch;#base;#timeout;
 constructor({base='http://127.0.0.1:18791',token,fetchImpl=fetch,timeoutMs=15000}={}){
  let url;try{url=new URL(base);}catch{throw new GatewayError('GATEWAY_CONFIG_INVALID',400);}
  if(typeof base!=='string'||url.origin!==base||url.port==='0'||url.protocol!=='http:'||url.hostname!=='127.0.0.1'||url.username||url.password||url.pathname!=='/'||url.search||url.hash||!SHA.test(token||'')||typeof fetchImpl!=='function'||!Number.isInteger(timeoutMs)||timeoutMs<1||timeoutMs>60000)throw new GatewayError('GATEWAY_CONFIG_INVALID',400);
  this.#base=url.origin;this.#token=token;this.#fetch=fetchImpl;this.#timeout=timeoutMs;
 }
 #id(value){if(typeof value!=='string'||!ID.test(value))throw new GatewayError('INVALID_ID',400);return value;}
 async #request(method,path,body,maxResponse=2*1024*1024,extraHeaders={}){
  const write=!['GET','HEAD'].includes(method);let response,serialized;
  if(body!==undefined){try{serialized=JSON.stringify(body);}catch{throw new GatewayError('GATEWAY_REQUEST_INVALID',400);}if(typeof serialized!=='string'||Buffer.byteLength(serialized)>35*1024*1024)throw new GatewayError('GATEWAY_REQUEST_TOO_LARGE',413);}
  const controller=new AbortController();let timer;
  const timeout=new Promise((_,reject)=>{timer=setTimeout(()=>{controller.abort();reject(new GatewayError(write?'GATEWAY_WRITE_OUTCOME_UNKNOWN':'GATEWAY_UNAVAILABLE',503));},this.#timeout);});
  const operation=async()=>{
  try{response=await this.#fetch(this.#base+path,{method,redirect:'error',headers:{...extraHeaders,authorization:`Bearer ${this.#token}`,...(body===undefined?{}:{'content-type':'application/json'})},...(body===undefined?{}:{body:serialized}),signal:controller.signal});}
  catch{throw new GatewayError(write?'GATEWAY_WRITE_OUTCOME_UNKNOWN':'GATEWAY_UNAVAILABLE',503);}
  if(controller.signal.aborted){try{void response.body?.cancel().catch(()=>{});}catch{}throw new GatewayError(write?'GATEWAY_WRITE_OUTCOME_UNKNOWN':'GATEWAY_UNAVAILABLE',503);}
  if(!response.ok){
   const code=await safeError(response);
   // An unrecognised response cannot establish whether a mutation took place,
   // even when its HTTP status looks like a client-side rejection.
   if(write&&!code)throw new GatewayError('GATEWAY_WRITE_OUTCOME_UNKNOWN',503);
   if(response.status===401)throw new GatewayError('GATEWAY_AUTH_FAILED',503);
   throw new GatewayError(code||(response.status===409?'GATEWAY_CONFLICT':response.status===429?'GATEWAY_RATE_LIMIT':'GATEWAY_REJECTED'),response.status);
  }
  try{return await readJson(response,maxResponse);}
  catch(e){await response.body?.cancel().catch(()=>{});if(write)throw new GatewayError('GATEWAY_WRITE_OUTCOME_UNKNOWN',503);if(e instanceof GatewayError)throw e;throw new GatewayError('GATEWAY_RESPONSE_INVALID');}
  };
  try{return await Promise.race([operation(),timeout]);}finally{clearTimeout(timer);controller.abort();}
 }
 async capabilities(){return validateCapabilities(await this.#request('GET','/v1/web/capabilities',undefined,16384));}
 async probeCompatibility(){try{return await this.capabilities();}catch(e){if(e?.status===404)throw new GatewayError('GATEWAY_INCOMPATIBLE',503);throw e;}}
 webControl(action,{method='GET',body,session,query=''}={}){
  if(!Object.hasOwn(CONTROL_METHODS,action)||!CONTROL_METHODS[action].includes(method)||typeof session!=='string'||!SHA.test(session)||typeof query!=='string'||query.length>1000||query&&(!query.startsWith('?')||action!=='reserve/models'))throw new GatewayError('INVALID_CONTROL',400);
  if(query){const q=new URLSearchParams(query.slice(1));if([...q.keys()].some(k=>!['page','q'].includes(k))||q.getAll('page').length>1||q.getAll('q').length>1)throw new GatewayError('INVALID_CONTROL',400);}
  // Kept solely as wire compatibility with the supported private Gateway profile.
  return this.#request(method,`/v1/web/control/${action}${query}`,body,2*1024*1024,{'x-sentinel-web-session':session});
 }
 webRegisterInput(descriptor){return this.#request('POST','/v1/web/files',descriptor);}
 webDownload(id){return this.#request('GET',`/v1/web/files/${this.#id(id)}`,undefined,35*1024*1024);}
 webApproval(id,approved){if(typeof approved!=='boolean')throw new GatewayError('INVALID_APPROVAL',400);return this.#request('POST',`/v1/web/approvals/${this.#id(id)}`,{approved});}
 webTopics(method='GET',body){if(!['GET','POST'].includes(method))throw new GatewayError('INVALID_METHOD',400);return this.#request(method,'/v1/web/topics',body);}
 webTopic(id,{method='GET',action='',body,requestId}={}){
  if(!Object.hasOwn(TOPIC_METHODS,action)||!TOPIC_METHODS[action].includes(method))throw new GatewayError('INVALID_METHOD',400);
  const query=action==='voice-status'?'?requestId='+encodeURIComponent(this.#id(requestId)):'';
  return this.#request(method,`/v1/web/topics/${this.#id(id)}${action?'/'+action:''}${query}`,body);
 }
 webTurn(id,stop=false){if(typeof stop!=='boolean')throw new GatewayError('INVALID_METHOD',400);return this.#request(stop?'POST':'GET',`/v1/web/turns/${this.#id(id)}${stop?'/stop':''}`,stop?{}:undefined);}
 status(){return this.#request('GET','/v1/status');}
 settings(){return this.#request('GET','/v1/settings');}
 submit({requestId,conversationId,prompt}){
  this.#id(requestId);this.#id(conversationId);
  if(typeof prompt!=='string'||!prompt.trim()||Buffer.byteLength(prompt)>64000)throw new GatewayError('INVALID_PROMPT',400);
  const body={requestId,conversationId,workspaceScope:'workspace',prompt,interface:'web',clientId:'agent-web'};
  if(Buffer.byteLength(JSON.stringify(body))>66000)throw new GatewayError('REQUEST_TOO_LARGE',400);
  return this.#request('POST','/v1/turns',body);
 }
 turn(id){return this.#request('GET',`/v1/turns/${this.#id(id)}`);}
 events(id,after=0){if(!Number.isInteger(after)||after<0||after>9999999999)throw new GatewayError('INVALID_CURSOR',400);return this.#request('GET',`/v1/turns/${this.#id(id)}/events?after=${after}`);}
 cancel(id){return this.#request('POST',`/v1/turns/${this.#id(id)}/cancel`,{});}
 approval(id){return this.#request('GET',`/v1/approvals/${this.#id(id)}`);}
 decide(id,approved){if(typeof approved!=='boolean')throw new GatewayError('INVALID_APPROVAL',400);return this.#request('POST',`/v1/approvals/${this.#id(id)}`,{approved});}
}
