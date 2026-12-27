// Composition-only extension: the host owns execution, credentials and history.
import {GatewayWebConversations,initialWebMetadata,validateWebMetadata} from './gateway-web.mjs';
import {GatewayWebFiles,initialWebFiles,validateWebFiles} from './gateway-web-files.mjs';
import {GatewayWebControls} from './gateway-web-controls.mjs';
export {initialWebMetadata,validateWebMetadata,initialWebFiles,validateWebFiles};
export const WEB_PROFILE='agent-web/1';
export const WEB_FEATURES=Object.freeze(['conversations','turns','approvals','files','attachments','controls','models','voice','steering','oauth','restart','reserve']);
const required=(object,names,code)=>{
 if(!object||names.some(name=>typeof object[name]!=='function'))throw Object.assign(Error(code),{code,status:503});
};
const fail=(code,status=503)=>{throw Object.assign(Error(code),{code,status});};
function validateCore(host){
 if(!host||typeof host!=='object'||Array.isArray(host))fail('WEB_HOST_CONFIGURATION_REQUIRED');
 required(host.core,['submit','cancel'],'WEB_CORE_INCOMPATIBLE');
 required(host.core?.turns?.store,['read'],'WEB_CORE_INCOMPATIBLE');
 if(!(host.core.active instanceof Map))fail('WEB_CORE_INCOMPATIBLE');
 const snapshot=host.core.turns.store.read();
 if(!snapshot||!Array.isArray(snapshot.conversations)||!Array.isArray(snapshot.turns))fail('WEB_CORE_INCOMPATIBLE');
 required(host.bindings,['peek','select','retireConversation'],'WEB_BINDINGS_INCOMPATIBLE');
 required(host.metadataStore,['read','transaction'],'WEB_METADATA_STORE_INCOMPATIBLE');
 if(!validateWebMetadata(host.metadataStore.read()))fail('WEB_METADATA_STORE_INCOMPATIBLE');
 if(typeof host.getIdentity!=='function'||typeof host.assertDeleteSafe!=='function')fail('WEB_IDENTITY_OR_DELIVERY_GUARD_REQUIRED');
 required(host.approvalStore,['getApproval','decide'],'WEB_APPROVAL_STORE_INCOMPATIBLE');
 if(host.models)required(host.models,['ensure','view','update'],'WEB_MODELS_INCOMPATIBLE');
 if(host.voice){required(host.voice,['start','status'],'WEB_VOICE_INCOMPATIBLE');required(host.voice.store,['read'],'WEB_VOICE_INCOMPATIBLE');}
 if(host.steering){required(host.steering,['accept','list','register'],'WEB_STEERING_INCOMPATIBLE');if(host.steering.finishCanonical)required(host.core,['subscribe'],'WEB_STEERING_INCOMPATIBLE');}
 if(host.fileStore)required(host.fileStore,['registerInput','readObject','dto','inputs','exportArtifacts'],'WEB_FILES_INCOMPATIBLE');
 if(host.controls)required(host.controls,['handle','view','update','status','closeSession','close'],'WEB_CONTROLS_INCOMPATIBLE');
}
function featureSnapshot(host){
 const controls=host.controls;
 const has=(o,names)=>!!o&&names.every(n=>typeof o[n]==='function');
 const restart=controls?.restart?.available===true&&has(controls.restart,['prepare','accept','execute','status']);
 return Object.freeze({conversations:true,turns:true,approvals:true,
  files:!!host.fileStore,attachments:!!host.fileStore,controls:!!controls,
  models:!!host.models,voice:!!host.voice,steering:!!host.steering,
  oauth:has(controls?.reauth,['start','current','status','submit','cancel','apply','closeSession','close','releaseApplied'])&&restart,
  restart,
  reserve:has(controls,['setReserve','reserveModels','prepareModel','applyModel','cancelModel']),
 });
}
export function createWebExtension(host){
 validateCore(host);
 const conversations=new GatewayWebConversations(host);
 const features=featureSnapshot(host);
 const capabilities=Object.freeze({profile:WEB_PROFILE,features});
 return Object.freeze({
  capabilities,
  async handle(request){
   if(!request||typeof request.owner!=='string'||!(request.url instanceof URL))fail('WEB_REQUEST_INVALID',400);
   // Authorize even the read-only handshake using the same trusted host identity.
   conversations.identity(request.owner);
   conversations.metadataState();
   const {pathname}=request.url;
   if(pathname==='/v1/web/capabilities'){
    if(request.method!=='GET')fail('WEB_METHOD_NOT_ALLOWED',405);
    return {status:200,body:capabilities};
   }
   if(pathname.startsWith('/v1/web/control/')){
    const action=pathname.slice('/v1/web/control/'.length);
    if(!features.controls||action.startsWith('reauth/')&&!features.oauth||action.startsWith('restart')&&!features.restart||action.startsWith('reserve')&&!features.reserve)fail('WEB_CAPABILITY_UNAVAILABLE');
   }
   return conversations.handle(request);
  },
  // All injected dependencies are owned by the host; never stop shared services.
  async close(){},
 });
}
export function createWebFiles(options){
 if(!options||typeof options.contentGuard!=='function')fail('WEB_FILE_CONTENT_GUARD_REQUIRED');
 required(options.store,['read','transaction'],'WEB_FILE_STORE_INCOMPATIBLE');
 if(!validateWebFiles(options.store.read()))fail('WEB_FILE_STORE_INCOMPATIBLE');
 if(options.executions)required(options.executions.store,['read'],'WEB_EXECUTIONS_INCOMPATIBLE');
 return new GatewayWebFiles(options);
}
export function createWebControls(options){
 if(!options||typeof options.getIdentity!=='function'||typeof options.getActivity!=='function'||typeof options.getApiKeyPresent!=='function')fail('WEB_CONTROLS_HOST_INCOMPATIBLE');
 const {runtime,nativeHost}=options;
 required(nativeHost,['read','write','catalog'],'WEB_CONTROLS_HOST_INCOMPATIBLE');
 required(runtime,['getSelectedProvider'],'WEB_CONTROLS_HOST_INCOMPATIBLE');
 required(runtime?.core?.turns?.store,['read'],'WEB_CONTROLS_HOST_INCOMPATIBLE');
 if(!(runtime?.core?.active instanceof Map))fail('WEB_CONTROLS_HOST_INCOMPATIBLE');
 required(runtime?.settings,['get','update'],'WEB_CONTROLS_HOST_INCOMPATIBLE');
 required(runtime?.accounts,['resolve'],'WEB_CONTROLS_HOST_INCOMPATIBLE');
 required(runtime?.quotas,['get'],'WEB_CONTROLS_HOST_INCOMPATIBLE');
 required(runtime?.ledger,['status'],'WEB_CONTROLS_HOST_INCOMPATIBLE');
 required(runtime?.ledger?.store,['read'],'WEB_CONTROLS_HOST_INCOMPATIBLE');
 required(runtime?.catalog,['resolve','list'],'WEB_CONTROLS_HOST_INCOMPATIBLE');
 return new GatewayWebControls(options);
}
