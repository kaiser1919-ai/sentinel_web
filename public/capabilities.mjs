export const FEATURE_KEYS=['conversations','turns','approvals','files','controls','reserve','attachments','models','voice','steering','oauth','restart'];
const labels={files:'Файлы сервера',controls:'Общие настройки',reserve:'Платный резерв',attachments:'Вложения',models:'Модель отдельной беседы',voice:'Голосовой ввод',steering:'Дополнения во время ответа',oauth:'Переподключение подписок',restart:'Перезапуск'};
export function normalizeCapabilities(value){
 if(!value||typeof value!=='object'||Array.isArray(value)||!['conversations','turns','approvals'].every(k=>value[k]===true))throw Object.assign(Error('GATEWAY_INCOMPATIBLE'),{code:'GATEWAY_INCOMPATIBLE'});
 const caps=Object.fromEntries(FEATURE_KEYS.map(k=>[k,value[k]===true]));
 caps.reserve=caps.reserve&&caps.controls;
 caps.voice=caps.voice&&caps.attachments;
 caps.oauth=caps.oauth&&caps.controls;
 caps.restart=caps.restart&&caps.controls;
 return caps;
}
export function requiredFeatures(path){
 const url=path.split('?')[0];
 if(url.startsWith('/api/control/reauth/'))return ['controls','oauth'];
 if(url.startsWith('/api/control/restart'))return ['controls','restart'];
 if(url.startsWith('/api/control/reserve'))return ['controls','reserve'];
 if(url.startsWith('/api/control/'))return ['controls'];
 if(url.startsWith('/api/files'))return ['files'];
 if(url.startsWith('/api/attachments'))return ['attachments'];
 if(/^\/api\/topics\/[^/]+\/model$/.test(url))return ['models'];
 if(/^\/api\/topics\/[^/]+\/voice(?:-status)?$/.test(url))return ['voice','attachments'];
 return [];
}
export function guardCapability(path,caps){
 if(requiredFeatures(path).some(k=>caps?.[k]!==true))throw Object.assign(Error('CAPABILITY_UNAVAILABLE'),{code:'CAPABILITY_UNAVAILABLE'});
}
export function applyCapabilities(doc,caps){
 const one=s=>doc.querySelector(s),all=s=>[...doc.querySelectorAll(s)];
 const toggle=(selector,enabled,preserveVisibility=false)=>{for(const node of all(selector)){if(!preserveVisibility)node.hidden=!enabled;else if(!enabled){if(node.dataset.capabilityDisabled!=='true')node.dataset.visibilityBeforeCapability=String(node.hidden);node.hidden=true;}else if(node.dataset.capabilityDisabled==='true'){node.hidden=node.dataset.visibilityBeforeCapability==='true';delete node.dataset.visibilityBeforeCapability;}node.dataset.capabilityDisabled=String(!enabled);if('disabled'in node)node.disabled=!enabled;}};
 toggle('#files-panel, #show-files',caps.files,true);
 toggle('[data-panel=files]',caps.files);
 toggle('#attach, #chat-upload',caps.attachments);
 toggle('#voice-mic, #voice-hint',caps.voice);
 if(!caps.voice)for(const node of all('#voice-controls, #voice-gesture'))node.hidden=true;
 toggle('#assistant-status, #usage-summary',caps.controls);
 toggle('#reserve-control, #reserve-dialog, #control-reserve, #reserve-search, #reserve-catalog, #reserve-model-id, #reserve-check, #reserve-prev, #reserve-next',caps.reserve);
 if(!caps.reserve&&one('#reserve-dialog')?.open)one('#reserve-dialog').close?.();
 toggle('#model-control',caps.models||caps.controls);
 toggle('#topic-global-settings',caps.controls);
 toggle('.reauth-buttons',caps.oauth);
 toggle('#restart-assistant',caps.restart);
 if(!caps.files){one('.layout')?.classList.add('files-hidden');if(one('.layout')?.dataset.mobile==='files')one('.layout').dataset.mobile='chat';}
 const attachments=one('#attachment-help');if(attachments)attachments.textContent=caps.attachments?'Текст и любые файлы':'Текстовые сообщения';
 const unavailable=Object.entries(labels).filter(([key])=>!caps[key]).map(([,name])=>name);
 const note=one('#capability-note');if(note){note.hidden=!unavailable.length;note.textContent=unavailable.length?'Не подключено: '+unavailable.join(', ')+'. Доступно после настройки совместимого Gateway.':'';}
 return caps;
}
