import {VoiceRecorder} from './voice-recorder.mjs';
const voiceErrors={VOICE_UNSUPPORTED:'Браузер не поддерживает запись. Используй текст или прикрепи аудиофайл.',VOICE_PERMISSION_DENIED:'Разреши доступ к микрофону в настройках браузера.',VOICE_RECORDING_FAILED:'Запись не получилась. Проверь микрофон.',VOICE_EMPTY:'Запись пустая. Попробуй ещё раз.',VOICE_TOO_LARGE:'Запись больше 25 МБ. Запиши короче.',VOICE_SEND_FAILED:'Отправка не подтверждена. Проверь историю чата; автоматического повтора нет.'};
export function voiceDragOffset(origin,x){return Math.min(64,Math.max(0,origin-x));}
const pendingKey='agent-web-voice-pending:', invalidPending=Object.freeze({invalid:true}), voiceId=/^[a-zA-Z0-9_-]{1,100}$/;
// Inspect the whole namespace: a malformed later record must not be hidden by
// an earlier valid record. Never delete or rewrite anything during inspection.
export function inspectVoicePending(storage){
 try{
  let first=null;
  for(let n=0;n<storage.length;n++){
   const key=storage.key(n);if(typeof key!=='string')return invalidPending;if(!key.startsWith(pendingKey))continue;
   const value=JSON.parse(storage.getItem(key));
   if(!value||typeof value!=='object'||Array.isArray(value)||typeof value.topicId!=='string'||!voiceId.test(value.topicId)||typeof value.requestId!=='string'||!voiceId.test(value.requestId)||typeof value.attachmentId!=='string'||!voiceId.test(value.attachmentId)||key!==pendingKey+value.requestId)return invalidPending;
   first??=value;
  }
  return first;
 }catch{return invalidPending;}
}
// Every cooperating current-version writer uses the same lock. Old open pages
// may not honour it; this does not establish cross-version compatibility.
// Reject an unrelated or malformed receipt before it can resolve pending state.
export function validVoiceReceipt(receipt,pending){
 return !!receipt&&typeof receipt==='object'&&!Array.isArray(receipt)&&
  receipt.topicId===pending?.topicId&&receipt.requestId===pending?.requestId&&
  ['transcribing','transcribed','dispatched','failed','unknown'].includes(receipt.phase)&&
  (receipt.phase!=='dispatched'||typeof receipt.turnId==='string'&&voiceId.test(receipt.turnId));
}
const voiceLockName='agent-web-voice-pending-lock';
const voiceFail=code=>{throw Object.assign(Error(code),{code});};
function withVoiceLock(locks,action){
 if(!locks||typeof locks.request!=='function')voiceFail('VOICE_LOCK_UNAVAILABLE');
 return locks.request(voiceLockName,action);
}
export function rememberVoicePending(storage,p,locks=globalThis.navigator?.locks,allowed=()=>true){
 return withVoiceLock(locks,()=>{
  if(!allowed())voiceFail('VOICE_CANCELLED');
  if(inspectVoicePending(storage))voiceFail('VOICE_PENDING');
  if(!p||typeof p.topicId!=='string'||!voiceId.test(p.topicId)||typeof p.requestId!=='string'||!voiceId.test(p.requestId)||typeof p.attachmentId!=='string'||!voiceId.test(p.attachmentId))voiceFail('VOICE_PENDING_INVALID');
  storage.setItem(pendingKey+p.requestId,JSON.stringify(p));
  return p;
 });
}
export function removeVoicePending(storage,p,locks=globalThis.navigator?.locks){
 return withVoiceLock(locks,()=>{
  if(!p||p===invalidPending)voiceFail('VOICE_PENDING_INVALID');
  const current=inspectVoicePending(storage);
  if(!current||current===invalidPending||JSON.stringify(current)!==JSON.stringify(p))voiceFail('VOICE_PENDING_CHANGED');
  storage.removeItem(pendingKey+p.requestId);
 });
}
const labels={idle:'',requesting:'Разреши доступ к микрофону',recording:'Записываю · сдвинь влево для фиксации',locked:'Запись зафиксирована',stopping:'Завершаю запись…',ready:'Запись готова. Отправь или отмени.',sending:'Загружаю голосовое…',error:'Запись не выполнена'};
export function mountChatFeatures({api,state,$,notify,message,onDispatched,ensureTopic,openGlobalSettings,storage=localStorage,mediaDevices=navigator.mediaDevices,Recorder=globalThis.MediaRecorder,locks=globalThis.navigator?.locks}){
 let dragOffset=0,voiceStage='checking';
 function renderGesture(phase){const visible=state.capabilities?.voice===true&&['recording','locked'].includes(phase),locked=phase==='locked',gesture=$('#voice-gesture');if(gesture){gesture.hidden=!visible;gesture.classList.toggle('locked',locked);gesture.style?.setProperty('--voice-drag',(locked?64:dragOffset)+'px');}$('#voice-mic').classList.toggle('gesture-active',visible);if(!visible)dragOffset=0;}
 let modelView=null,modelTopic=null,pointer=null,preparing=false,pollTimer,disposed=false,pollFailures=0,uncertain=false;
 function readPending(){return inspectVoicePending(storage);}
 function removePending(p){return removeVoicePending(storage,p,locks);}
 function pendingUi(){if(state.capabilities?.voice!==true){$('#voice-controls').hidden=true;return;}const pending=readPending();if(!pending)return;$('#voice-controls').hidden=false;$('#voice-status').textContent=pending===invalidPending?'Состояние голосового запроса повреждено или недоступно. Проверь историю; новая отправка заблокирована.':uncertain?'Исход отправки неизвестен. Проверь историю перед повтором.':(voiceStage==='transcribing'?'Распознаю голосовое…':voiceStage==='transcribed'?'Речь распознана · передаю в чат…':voiceStage==='submitting'?'Передаю на распознавание…':'Проверяю состояние голосового…');$('#voice-forget').hidden=pending===invalidPending||!uncertain;$('#voice-lock').disabled=true;$('#voice-send').disabled=true;$('#voice-cancel').disabled=true;}
 function uncertainVoice(){uncertain=true;clearTimeout(pollTimer);pendingUi();}
 function modelBadge(){if(state.capabilities?.models!==true){$('#model-control').textContent='Общие настройки';return;}const p=state.current?.modelSettings;$('#model-control').textContent=p?p.model+(p.effort?' · '+p.effort:'')+' ▾':'Модель чата ▾';}
 const recorder=new VoiceRecorder({mediaDevices,Recorder,onState:s=>{renderGesture(s.phase);if(state.capabilities?.voice!==true){$('#voice-controls').hidden=true;return;}$('#voice-forget').hidden=true;const active=!['idle','error'].includes(s.phase);$('#voice-controls').hidden=!active;$('#voice-status').textContent=labels[s.phase];$('#voice-lock').disabled=s.phase!=='recording';$('#voice-send').disabled=!['recording','locked','ready'].includes(s.phase);$('#voice-mic').setAttribute('aria-pressed',String(active));$('#voice-mic').classList.toggle('recording',active);$('#voice-cancel').disabled=s.phase==='sending';if(s.error)notify(voiceErrors[s.error]||labels.error);if(['idle','error'].includes(s.phase))pendingUi();},onSend:async({blob,topicId,isCurrent})=>{
  if(state.capabilities?.voice!==true||!isCurrent()||state.topic!==topicId||disposed)throw Error('VOICE_CANCELLED');if(!locks||typeof locks.request!=='function')voiceFail('VOICE_LOCK_UNAVAILABLE');if(readPending())throw Error('VOICE_PENDING');
  if(globalThis.navigator?.onLine===false){notify('Связь недоступна. Запись сохранена только в этой вкладке: после восстановления нажми «Отправить».');voiceFail('VOICE_OFFLINE');}
  const ext=blob.type.includes('mp4')?'m4a':blob.type.includes('ogg')?'ogg':'webm';
  const file=await api('/api/attachments',{method:'POST',raw:blob,headers:{'Content-Type':'application/octet-stream','X-File-Name':'voice.'+ext}});
  if(state.capabilities?.voice!==true||!isCurrent()||state.topic!==topicId||disposed)throw Error('VOICE_CANCELLED');if(readPending())throw Error('VOICE_PENDING');
  const pending={topicId,attachmentId:file.id,requestId:crypto.randomUUID()};await rememberVoicePending(storage,pending,locks,()=>state.capabilities?.voice===true&&isCurrent()&&state.topic===topicId&&!disposed);
  // The recorder can be cancelled while the lock is queued or just after it
  // is granted. No voice POST has happened yet; discard only our own record
  // under the same lock, or leave it intact if safe removal fails.
  if(state.capabilities?.voice!==true||!isCurrent()||state.topic!==topicId||disposed){await removePending(pending);throw Error('VOICE_CANCELLED');}
  uncertain=false;pollFailures=0;voiceStage='submitting';pendingUi();
  try{const accepted=await api('/api/topics/'+topicId+'/voice',{method:'POST',body:{requestId:pending.requestId,attachmentId:pending.attachmentId}});if(!validVoiceReceipt(accepted,pending))voiceFail('VOICE_RECEIPT_INVALID');if(['transcribing','transcribed'].includes(accepted.phase))voiceStage=accepted.phase;pendingUi();}catch{voiceStage='checking';notify('Подтверждение отправки не получено. Проверяю состояние без повторной отправки.');}finally{void pollVoice();}
 }});
 async function pollVoice(){clearTimeout(pollTimer);if(disposed||state.capabilities?.voice!==true)return;const p=readPending();if(!p)return;if(p===invalidPending){uncertainVoice();return;}try{const r=await api('/api/topics/'+p.topicId+'/voice-status?requestId='+encodeURIComponent(p.requestId));if(disposed)return;if(!validVoiceReceipt(r,p)){uncertainVoice();return;}if(['transcribing','transcribed'].includes(r.phase)){voiceStage=r.phase;pendingUi();}if(r.phase==='unknown'){uncertainVoice();return;}if(['dispatched','failed'].includes(r.phase)){await removePending(p);uncertain=false;recorder.emit('idle');if(r.phase==='dispatched'){notify('Голосовое распознано и передано в чат');await onDispatched(r.turnId,p.topicId);}else notify(r.phase==='unknown'?'Исход распознавания или отправки неизвестен. Проверь историю; автоматического повтора нет.':'Не удалось распознать. Попробуй ещё раз или напиши текстом.');if(readPending())pollTimer=setTimeout(pollVoice,2000);return;}}catch(e){if(['VOICE_NOT_FOUND','VOICE_LOCK_UNAVAILABLE','VOICE_PENDING_CHANGED'].includes(e.code)||++pollFailures>=30){uncertainVoice();return;}}if(!disposed)pollTimer=setTimeout(pollVoice,2000);}
 async function begin(e,keyboard=false){if(state.capabilities?.voice!==true)return;if(!locks||typeof locks.request!=='function'){notify('Голосовая отправка недоступна: браузер не поддерживает безопасную синхронизацию вкладок.');return;}if(readPending()){uncertainVoice();void pollVoice();return;}if(disposed||preparing||state.sending||state.uploading||state.restarting)return;if(!['idle','error'].includes(recorder.phase))return;dragOffset=0;preparing=true;pointer=keyboard?'keyboard':e.pointerId;const captured=pointer;try{const id=await ensureTopic();if(disposed||pointer!==captured)return;await recorder.begin(id,e.clientX||0,keyboard);}catch(error){notify(message(error));}finally{preparing=false;}}
 const mic=$('#voice-mic');mic.addEventListener('pointerdown',e=>{if(e.button!==0)return;e.preventDefault();try{mic.setPointerCapture(e.pointerId);}catch{}void begin(e);});
 mic.addEventListener('pointermove',e=>{if(e.pointerId===pointer){if(recorder.phase==='recording'){dragOffset=voiceDragOffset(recorder.x,e.clientX);renderGesture('recording');}recorder.move(e.clientX);}});
 mic.addEventListener('pointerup',e=>{if(e.pointerId!==pointer)return;pointer=null;recorder.release();});
 mic.addEventListener('pointercancel',e=>{if(e.pointerId!==pointer)return;pointer=null;recorder.cancel();});
 mic.addEventListener('lostpointercapture',()=>{if(pointer!==null&&recorder.phase!=='locked'){pointer=null;recorder.cancel();}});
 mic.addEventListener('click',e=>{if(e.detail===0)void begin(e,true);});
 $('#voice-forget').onclick=async()=>{const p=readPending();if(!p||p===invalidPending){pendingUi();if(p===invalidPending)notify('Состояние голосового запроса повреждено или недоступно. Проверь историю; новая отправка заблокирована.');return;}try{await removePending(p);uncertain=false;pollFailures=0;recorder.cancel();void pollVoice();notify('Проверка закрыта, но это не отменяет задачу на сервере. Проверь историю перед повтором.');}catch{uncertainVoice();notify('Не удалось безопасно закрыть проверку. Состояние сохранено; проверь историю.');}};
 $('#voice-lock').onclick=()=>recorder.lock();$('#voice-cancel').onclick=()=>recorder.cancel();$('#voice-send').onclick=()=>recorder.finish(true);
 function renderModel(){const {policy,catalog,busy}=modelView;$('#topic-model-provider').value=policy.provider;const models=catalog[policy.provider]||[],select=$('#topic-model-value');select.replaceChildren();for(const m of models){const o=document.createElement('option');o.value=m.id;o.textContent=m.label||m.id;select.append(o);}select.value=policy.model;const current=models.find(m=>m.id===policy.model);const efforts=policy.provider==='claude'?catalog.claudeEfforts:current?.efforts;const effort=$('#topic-model-effort');effort.replaceChildren();const def=document.createElement('option');def.value='';def.textContent='По умолчанию';effort.append(def);for(const v of efforts||[]){const o=document.createElement('option');o.value=v;o.textContent=v;effort.append(o);}effort.value=policy.effort||'';const unavailable=policy.provider==='codex'&&catalog.stale;for(const id of ['topic-model-provider','topic-model-value','topic-model-effort','topic-model-save'])$('#'+id).disabled=busy||unavailable;$('#topic-model-provider').disabled=busy;$('#topic-model-feedback').textContent=busy?'Дождись завершения ответа этой беседы.':unavailable?'Каталог Codex недоступен. Настройки не менялись.':'Меняет только эту беседу. Аккаунты, лимиты и резерв общие.';}
 async function openModel(){if(state.capabilities?.models!==true){if(state.capabilities?.controls===true)return openGlobalSettings();notify('Настройки модели не подключены');return;}const id=state.topic;if(!id){notify('Сначала создай или выбери беседу');return;}const r=await api('/api/topics/'+id+'/model');if(state.topic!==id)return;modelTopic=id;modelView=r;renderModel();$('#topic-model-dialog').showModal();}
 $('#topic-global-settings').onclick=async()=>{$('#topic-model-dialog').close();try{await openGlobalSettings();}catch(e){notify(message(e));}};
 $('#topic-model-close').onclick=()=>$('#topic-model-dialog').close();
 $('#topic-model-provider').onchange=()=>{const provider=$('#topic-model-provider').value,models=modelView.catalog[provider]||[];modelView.policy={...modelView.policy,provider,model:models[0]?.id||'',effort:null};renderModel();};
 $('#topic-model-value').onchange=()=>{modelView.policy={...modelView.policy,model:$('#topic-model-value').value,effort:null};renderModel();};
 $('#topic-model-save').onclick=async()=>{if(state.capabilities?.models!==true)return;const id=modelTopic;if(id!==state.topic)return;$('#topic-model-save').disabled=true;try{const body={revision:modelView.policy.revision,provider:$('#topic-model-provider').value,model:$('#topic-model-value').value,effort:$('#topic-model-effort').value||null};const r=await api('/api/topics/'+id+'/model',{method:'PATCH',body});if(id!==state.topic)return;modelView=r;state.current.modelSettings=r.policy;modelBadge();$('#topic-model-dialog').close();notify('Модель этой беседы сохранена');}catch(e){notify(message(e));if(id===state.topic){try{modelView=await api('/api/topics/'+id+'/model');renderModel();}catch{notify('Не удалось обновить настройки беседы. Закрой окно и попробуй снова.');}}}};
 const pagehide=()=>{pointer=null;recorder.cancel();};window.addEventListener('pagehide',pagehide);
 window.addEventListener('offline',()=>{if(!disposed&&['recording','locked'].includes(recorder.phase)){pointer=null;recorder.finish(true);}});
 return {openModel,modelBadge,isRecording:()=>['recording','locked','ready','requesting'].includes(recorder.phase),send:()=>recorder.finish(true),onTopicChange(){pointer=null;recorder.cancel();$('#topic-model-dialog').close();},resume(){disposed=false;modelBadge();void pollVoice();},logout(){disposed=true;pointer=null;clearTimeout(pollTimer);recorder.cancel();$('#topic-model-dialog').close();}};
}
