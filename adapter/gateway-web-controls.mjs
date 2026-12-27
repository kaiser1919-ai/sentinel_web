// Runs in the existing bot. Native settings are read/written through host callbacks
// against the SAME live state used by Telegram. No second settings cache/writer.
import {createHash,randomUUID} from 'node:crypto';
function fail(code,status=400){throw Object.assign(new Error(code),{code,status});}
function fields(o,allowed){if(!o||typeof o!=='object'||Array.isArray(o)||Object.keys(o).some(k=>!allowed.includes(k)))fail('WEB_CONTROL_FIELDS_INVALID');}
export function nativeControlsRevision(state){return createHash('sha256').update(JSON.stringify(['aiProvider','model','codexFamily','codexReasoningEffort','claudeEffort'].map(k=>state[k]??null))).digest('hex');}
export function usageTerminalFingerprint(rows){return createHash('sha256').update(JSON.stringify(rows.filter(t=>!['running','accepted'].includes(t.status)).map(t=>[t.turnId,t.status,t.updatedAtUtc]))).digest('hex');}
export function usageWindowText(w,now=Date.now(),timeZone='UTC'){
 if(!w)return 'нет данных';
 let label=Number.isFinite(w.usedPercent)?Math.round(w.usedPercent)+'% использовано':({allowed:'в пределах лимита',allowed_warning:'близко к лимиту',rejected:'исчерпан'}[w.status]||'нет данных');
 if(Number.isFinite(w.resetAtUtc)&&w.resetAtUtc>0)label+=' · сброс '+new Date(w.resetAtUtc).toLocaleString('ru-RU',{timeZone,day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'});
 return label;
}
export class GatewayWebControls {
 constructor({runtime,getIdentity,nativeHost,getActivity,getApiKeyPresent,now=Date.now,busy=()=>false,timeZone='UTC',agentName='Ассистент'}){new Intl.DateTimeFormat('ru-RU',{timeZone}).format();if(typeof agentName!=='string'||!agentName.trim()||agentName.length>80)throw Error('WEB_AGENT_NAME_INVALID');Object.assign(this,{runtime,getIdentity,nativeHost,getActivity,getApiKeyPresent,now,busy,timeZone,agentName});this.tokens=new Map();this.metadataBusy=0;this.reauth=null;this.restart=null;}
 identity(owner){const i=this.getIdentity(owner);if(i?.ownerScope!==owner)fail('WEB_OWNER_FORBIDDEN',403);return i;}
 guard(){if(this.nativeHost?.authBusy?.())fail('REAUTH_IN_PROGRESS',409);if(this.reauth?.busy)fail('REAUTH_IN_PROGRESS',409);if(this.restart?.busy)fail('SERVICE_RESTARTING',409);}
 get nativeBusy(){return this.busy()||this.runtime.core.active.size>0;}
 async catalog(refresh=false){this.guard();if(!this.nativeHost?.catalog)fail('MODEL_CATALOG_UNAVAILABLE',503);this.metadataBusy++;try{const value=await this.nativeHost.catalog(refresh);this.lastCatalog=value;return value;}finally{this.metadataBusy--;}}
 reserve(owner){const s=this.runtime.settings.get(owner),mode=this.getActivity(owner),selected=this.runtime.getSelectedProvider();let q=null;try{const a=this.runtime.accounts.resolve(selected);q=this.runtime.quotas.get(selected,a.accountScope);}catch{}return {enabled:s.enabled,active:mode.active,model:s.modelId,keyConfigured:this.getApiKeyPresent(),limitMicroRub:s.dailyBudgetRub*1000000,revision:s.configRevision,quotaState:q?.status||'unknown',resetAtUtc:q?.blockedUntilUtc??null};}
 async subscriptionUsage(owner,provider,rows){
  // Saved metadata only: never probe a model as part of browser polling.
  if(provider==='claude'){
   let q=null;try{q=this.runtime.quotas.get(provider,this.runtime.accounts.resolve(provider).accountScope);}catch{}
   const fromRecord=type=>{const w=q?.windows?.find(w=>w.type===type);return w?{status:w.status,resetAtUtc:w.resetAtUtc,observedAtUtc:w.observedAtUtc}:null;};
   const fiveHour=fromRecord('five_hour'),weekly=fromRecord('seven_day');
   const observedAtUtc=Math.max(fiveHour?.observedAtUtc||0,weekly?.observedAtUtc||0)||null;
   return {provider,probeDisabled:true,source:'saved',observedAtUtc,fiveHour,weekly};
  }
  let identity;try{identity=this.runtime.accounts.resolve('codex').accountScope;}catch{return {provider,state:'unavailable'};}
  // Every terminal transition invalidates, even when chats finish out of creation order.
  const terminalRevision=usageTerminalFingerprint(rows);
  const key=JSON.stringify([owner,identity,terminalRevision]);
  const now=this.now(),cache=this.usageCache;
  if(cache?.key===key&&now-cache.checkedAtUtc<(cache.value.state==='unavailable'?15000:300000))return cache.value;
  if(this.usagePending)return this.usagePending.key===key?this.usagePending.promise:{provider,state:'updating'};
  if(this.reauth?.busy||this.restart?.busy||this.nativeHost?.authBusy?.())return {provider,state:'unavailable'};
  const promise=(async()=>{
   let value;
   try{
    if(typeof this.nativeHost?.readCodexUsage!=='function')throw Error('UNAVAILABLE');
    const raw=await this.nativeHost.readCodexUsage();
    // Ensure credentials/account/last terminal did not rotate while reading.
    const latestRevision=usageTerminalFingerprint(this.runtime.core.turns.store.read().turns.filter(t=>t.ownerScope===owner));
    if(this.runtime.accounts.resolve('codex').accountScope!==identity||latestRevision!==terminalRevision)throw Error('CHANGED');
    const window=(w,mins)=>{
     if(!w||w.windowDurationMins!==mins||!Number.isFinite(w.usedPercent)||w.usedPercent<0)return null;
     return {usedPercent:w.usedPercent,resetAtUtc:Number.isFinite(w.resetsAt)&&w.resetsAt>0?w.resetsAt*1000:null};
    };
    value={provider,state:'observed',source:'metadata',observedAtUtc:this.now(),fiveHour:window(raw?.primary,300),weekly:window(raw?.secondary,10080)};
   }catch{value={provider,state:'unavailable',observedAtUtc:null,fiveHour:null,weekly:null};}
   this.usageCache={key,checkedAtUtc:this.now(),value};return value;
  })();
  this.usagePending={key,promise};
  try{return await promise;}finally{if(this.usagePending?.promise===promise)this.usagePending=null;}
 }
 reserveUsage(model,budget,rows){
  const canonical=String(model||'').replace(/^~/,'');
  const entries=(this.runtime.ledger.store?.read()?.entries||[]).filter(e=>String(e.modelId).replace(/^~/,'')===canonical);
  const sum=list=>list.reduce((n,e)=>n+(Number.isSafeInteger(e.actualMicroRub)&&e.actualMicroRub>=0?e.actualMicroRub:0),0);
  const known=entries.filter(e=>e.status==='settled');
  const ownerTurns=new Set(rows.map(t=>t.turnId));
  const visible=entries.filter(e=>ownerTurns.has(e.logicalTurnId));
  const last=visible.at(-1);
  const lastEntries=last?visible.filter(e=>e.logicalTurnId===last.logicalTurnId):[];
  const uncertain=lastEntries.some(e=>['reserved','submitted','unknown'].includes(e.status));
  return {model,day:budget.day,lastMicroRub:lastEntries.length&&!uncertain?sum(lastEntries.filter(e=>e.status==='settled')):null,
   lastState:uncertain?'pending':lastEntries.length?'settled':'none',
   todayMicroRub:sum(known.filter(e=>e.day===budget.day)),availableMicroRub:budget.availableMicroRub,reservedMicroRub:budget.reservedMicroRub};
 }
 async usage(owner,view){
  const rows=this.runtime.core.turns.store.read().turns.filter(t=>t.ownerScope===owner);
  const [claude,codex]=await Promise.all(['claude','codex'].map(p=>this.subscriptionUsage(owner,p,rows)));
  const budget=this.runtime.ledger.status(),reserve=this.reserveUsage(view.reserve.model,budget,rows);
  let active=view.reserve.active===true?'reserve':view.reserve.active===false?view.aiProvider:'unknown';
  const latest=rows.at(-1),completion=latest?.events?.findLast(e=>e.type==='completed')?.data;
  const routed=latest?.events?.findLast(e=>e.type==='route_changed'&&['subscription_selected','fallback_selected'].includes(e.data?.event))?.data;
  const actual=completion||(['running','accepted'].includes(latest?.status)?routed:null);
  if(actual&&(!actual.selectedProvider||actual.selectedProvider===view.aiProvider)){
   if(actual.provider===view.aiProvider)active=view.aiProvider;
   if(actual.provider==='routerai'&&String(actual.modelId||'').replace(/^~/,'')===String(view.reserve.model||'').replace(/^~/,''))active='reserve';
  }
  return {active,subscriptions:{claude,codex},reserve,observedAtUtc:this.now()};
 }
 async view(owner,{refresh=false}={}){this.identity(owner);const catalog=(this.reauth?.busy||this.restart?.busy||this.nativeHost?.authBusy?.())?this.lastCatalog||{claude:[],codex:[],stale:true}:await this.catalog(refresh),native=this.nativeHost.read(),selected=catalog.codex.find(m=>m.family===native.codexFamily)||catalog.codex[0];const result={...native,revision:nativeControlsRevision(native),codexModel:selected?.id||'',codexReasoningEffort:native.codexReasoningEffort||selected?.defaultEffort||'',catalog,reserve:this.reserve(owner),canRestart:this.restart?.available===true,canReauth:!!this.reauth,reauthBusy:!!this.reauth?.busy||!!this.nativeHost?.authBusy?.()};result.usage=await this.usage(owner,result);return result;}
 async update(owner,input){this.identity(owner);fields(input,['revision','aiProvider','model','codexModel','codexReasoningEffort','claudeEffort']);this.guard();if(this.nativeBusy)fail('WEB_CONTROL_BUSY',409);const before=this.nativeHost.read();if(input.revision!==nativeControlsRevision(before))fail('SETTINGS_CONFLICT',409);const catalog=await this.catalog(),patch={};
  if(input.aiProvider!==undefined){if(!['claude','codex'].includes(input.aiProvider))fail('INVALID_PROVIDER');patch.aiProvider=input.aiProvider;}
  if(input.model!==undefined){if(!catalog.claude.some(m=>m.id===input.model))fail('INVALID_MODEL');patch.model=input.model;}
  const chosen=input.codexModel!==undefined?catalog.codex.find(m=>m.id===input.codexModel):catalog.codex.find(m=>m.family===before.codexFamily)||catalog.codex[0];
  if(input.codexModel!==undefined||input.codexReasoningEffort!==undefined||patch.aiProvider==='codex'){if(catalog.stale||!chosen)fail('MODEL_CATALOG_UNAVAILABLE',503);}
  if(input.codexModel!==undefined){patch.codexFamily=chosen.family;patch.codexReasoningEffort=null;}
  if(input.codexReasoningEffort!==undefined){if(!chosen?.efforts.includes(input.codexReasoningEffort))fail('INVALID_REASONING');patch.codexReasoningEffort=input.codexReasoningEffort;}
  if(input.claudeEffort!==undefined){if(input.claudeEffort!=='default'&&!catalog.claudeEfforts?.includes(input.claudeEffort))fail('INVALID_REASONING');patch.claudeEffort=input.claudeEffort==='default'?null:input.claudeEffort;}
  this.guard();if(this.nativeBusy)fail('WEB_CONTROL_BUSY',409);
  this.nativeHost.write(input.revision,patch);return this.view(owner);
 }
 async setReserve(owner,input){this.identity(owner);fields(input,['enabled','revision','confirmedPaid']);if(typeof input.enabled!=='boolean')fail('INVALID_RESERVE_SETTINGS');if(input.enabled){this.guard();if(input.confirmedPaid!==true)fail('PAID_CONFIRMATION_REQUIRED',409);}await this.runtime.settings.update(owner,input.revision,{enabled:input.enabled},{assertCurrent:()=>{if(input.enabled)this.guard();}});return this.view(owner);}
 async reserveModels(owner,page=0,query=''){this.identity(owner);this.guard();if(!Number.isInteger(page)||page<0||page>1000||typeof query!=='string'||query.length>100)fail('INVALID_CATALOG_PAGE');const r=await this.runtime.catalog.list({page,search:query,pageSize:8});return {items:r.models.map(m=>({id:m.id,name:m.name||m.id})),total:r.total,page,pageSize:8,query,authors:r.authors,fetchedAt:r.fetchedAtUtc};}
 async prepareModel(owner,session,input){this.identity(owner);fields(input,['model','revision']);this.guard();if(typeof input.model!=='string'||input.model.length>200)fail('INVALID_RESERVE_MODEL');const before=this.runtime.settings.get(owner);if(input.revision!==before.configRevision)fail('SETTINGS_CONFLICT',409);const resolved=await this.runtime.catalog.resolve(input.model),model=resolved.model;if(!model?.pricing||!model.context_length)fail('ROUTERAI_PRICING_UNKNOWN',503);
  for(const[k,t]of this.tokens)if(t.expires<=this.now())this.tokens.delete(k);if(this.tokens.size>=50)fail('TOO_MANY_CONFIRMATIONS',429);
  const quote={model:input.model,canonical:resolved.modelId,inputMicroPerToken:Number(model.pricing.prompt)*1000000,outputMicroPerToken:Number(model.pricing.completion)*1000000,maxInput:model.context_length,maxOutput:Math.min(2048,model.context_length),limitMicroRub:before.dailyBudgetRub*1000000,enabled:before.enabled,revision:before.configRevision};
  if(!Number.isFinite(quote.inputMicroPerToken)||!Number.isFinite(quote.outputMicroPerToken))fail('ROUTERAI_PRICING_UNKNOWN',503);
  const token=randomUUID(),expires=this.now()+120000;this.tokens.set(token,{owner,session,quote,before,expires});return {token,...quote,expiresAt:expires};
 }
 cancelModel(owner,session,input){fields(input,['token']);const r=this.tokens.get(input.token);if(r?.owner===owner&&r.session===session)this.tokens.delete(input.token);return {ok:true};}
 async applyModel(owner,session,input){this.identity(owner);fields(input,['token','confirmedPaid']);this.guard();const t=this.tokens.get(input.token);if(!t||t.owner!==owner||t.session!==session||t.expires<=this.now())fail('RESERVE_CONFIRMATION_EXPIRED',409);this.tokens.delete(input.token);if(t.before.enabled&&input.confirmedPaid!==true)fail('PAID_CONFIRMATION_REQUIRED',409);
  // Re-resolve aliases and quote immediately before commit; never spend inference.
  const resolved=await this.runtime.catalog.resolve(t.quote.model),m=resolved.model;
  if(resolved.modelId!==t.quote.canonical||Number(m.pricing.prompt)*1000000!==t.quote.inputMicroPerToken||Number(m.pricing.completion)*1000000!==t.quote.outputMicroPerToken)fail('SETTINGS_CONFLICT',409);
  await this.runtime.settings.update(owner,t.before.configRevision,{modelId:t.quote.canonical},{assertCurrent:()=>{this.guard();if(this.now()>=t.expires)fail('RESERVE_CONFIRMATION_EXPIRED',409);}});return this.view(owner);
 }
 async status(owner){const view=await this.view(owner),budget=this.runtime.ledger.status();let quota=null;try{const a=this.runtime.accounts.resolve(view.aiProvider);quota=this.runtime.quotas.get(view.aiProvider,a.accountScope);}catch{}const queue={running:0,queued:0};for(const t of this.runtime.core.turns.store.read().turns.filter(t=>t.ownerScope===owner)){if(t.status==='accepted')queue.queued++;if(t.status==='running')queue.running++;}
  // Return only owner-visible, allowlisted quota/budget values, never account IDs.
  const windows=(quota?.windows||[]).map(w=>Object.fromEntries(['type','status','resetAtUtc','observedAtUtc','usedPercent'].filter(k=>w[k]!==undefined).map(k=>[k,w[k]])));
  const details={timezone:this.timeZone,budget,quota:{status:quota?.status||'unknown',blockedUntilUtc:quota?.blockedUntilUtc??null,windows},services:[]};
  const mode=view.reserve.active===null?'неизвестен':view.reserve.active?'API-резерв':'подписка';
  return {...view,queue,details,text:[this.agentName,'Нейросеть: '+view.aiProvider,'Модель: '+(view.aiProvider==='codex'?view.codexModel:view.model),'Текущий маршрут: '+mode,'Авторезерв: '+(view.reserve.enabled?'разрешён':'запрещён'),'Резервная модель: '+(view.reserve.model||'не выбрана'),'Списано сегодня: '+budget.settledMicroRub/1e6+' ₽','Удержано/неопределённо: '+budget.reservedMicroRub/1e6+' ₽','Доступно: '+budget.availableMicroRub/1e6+' ₽','Claude — 5ч: '+usageWindowText(view.usage.subscriptions.claude.fiveHour,this.now(),this.timeZone)+'; неделя: '+usageWindowText(view.usage.subscriptions.claude.weekly,this.now(),this.timeZone)+' · проверка отключена','Codex — 5ч: '+usageWindowText(view.usage.subscriptions.codex.fiveHour,this.now(),this.timeZone)+'; неделя: '+usageWindowText(view.usage.subscriptions.codex.weekly,this.now(),this.timeZone),'Квота: '+details.quota.status,'Ожидаемый сброс: '+(quota?.blockedUntilUtc?new Date(quota.blockedUntilUtc).toLocaleString('ru-RU',{timeZone:this.timeZone}):'неизвестен'),this.timeZone,'Квоты — сохранённые наблюдения; доступность подписки не гарантируется. Проверка не вызывает модель.'].join('\n')};
 }
 async closeSession(session){await this.reauth?.closeSession(session);for(const[k,t]of this.tokens)if(t.session===session)this.tokens.delete(k);}
 async close(){await this.reauth?.close();}
 async authAction(owner,session,action,input){
  if(!this.reauth)fail('REAUTH_NOT_CONFIGURED',503);
  if(action==='current'){fields(input,[]);return this.reauth.current(session);}
  if(action==='start'){fields(input,['provider']);this.guard();if(this.nativeBusy||this.metadataBusy)fail('REAUTH_ASSISTANT_BUSY',409);return this.reauth.start(session,input.provider);}
  if(action==='status'){fields(input,['id']);return this.reauth.status(session,input.id);}
  if(action==='submit'){fields(input,['id','callback']);return this.reauth.submit(session,input.id,input.callback);}
  if(action==='cancel'){fields(input,['id']);return this.reauth.cancel(session,input.id);}
  if(action==='apply'){
   fields(input,['id']);if(!this.restart?.available)fail('RESTART_NOT_CONFIGURED',503);
   if(this.restart.busy||this.nativeHost?.authBusy?.()||this.nativeBusy||this.metadataBusy)fail('REAUTH_ASSISTANT_BUSY',409);
   await this.reauth.apply(session,input.id);
   try{const prepared=this.restart.prepare(owner,session),accepted=this.restart.accept(owner,session,{token:prepared.token,force:false});return {...accepted,restart:accepted,credentialsApplied:true};}
   catch{this.reauth.releaseApplied();return {accepted:false,credentialsApplied:true,error:'REAUTH_RESTART_REQUIRED'};}
  }
  fail('NOT_FOUND',404);
 }
 async handle({owner,method,url,body,session}){this.identity(owner);const action=url.pathname.slice('/v1/web/control/'.length);
  if(typeof session!=='string'||session.length<1||session.length>200)fail('WEB_SESSION_REQUIRED',403);
  if(action==='session/close'&&method==='POST'){fields(body,[]);await this.closeSession(session);return {ok:true};}
  if(action.startsWith('reauth/')&&method==='POST')return this.authAction(owner,session,action.slice(7),body);
  if(action==='restart'&&method==='GET')return this.restart?.status(owner)??null;
  if(action==='restart/prepare'&&method==='POST'){fields(body,[]);this.guard();if(!this.restart)fail('RESTART_NOT_CONFIGURED',503);return this.restart.prepare(owner,session);}
  if(action==='restart'&&method==='POST'){this.guard();if(!this.restart)fail('RESTART_NOT_CONFIGURED',503);return this.restart.accept(owner,session,body);}
  if(action==='restart/execute'&&method==='POST'){fields(body,['id']);if(!this.restart)fail('RESTART_NOT_CONFIGURED',503);try{return await this.restart.execute(owner,session,body.id);}catch(e){this.reauth?.releaseApplied();throw e;}}

  if(action==='settings'&&method==='GET')return this.view(owner);
  if(action==='settings'&&method==='PATCH')return this.update(owner,body);
  if(action==='catalog/refresh'&&method==='POST')return this.view(owner,{refresh:true});
  if(action==='status'&&method==='GET')return this.status(owner);
  if(action==='reserve'&&method==='POST')return this.setReserve(owner,body);
  if(action==='reserve/models'&&method==='GET')return this.reserveModels(owner,Number(url.searchParams.get('page')||0),url.searchParams.get('q')||'');
  if(action==='reserve/model/prepare'&&method==='POST')return this.prepareModel(owner,session,body);
  if(action==='reserve/model/apply'&&method==='POST')return this.applyModel(owner,session,body);
  if(action==='reserve/model/cancel'&&method==='POST')return this.cancelModel(owner,session,body);
  fail('WEB_CONTROL_NOT_READY',503);
 }
}
