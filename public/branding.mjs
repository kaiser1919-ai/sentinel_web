// Public, non-secret identity only. Values are text, never markup, paths or code.
const control=/\p{C}/u;
const FONT_FAMILIES=Object.freeze({Manrope:'"Manrope"',Gilroy:'"Manrope"',system:'system-ui'});
function label(value,max,emblem=false){return typeof value==='string'&&value.trim()===value&&value.length>0&&Array.from(value).length<=max&&!Array.from(value).some(c=>control.test(c)&&!(emblem&&c==='\u200d'));}
export function normalizeBranding(value){
 if(!value||!label(value.agentName,80)||!label(value.ownerName,80))throw Object.assign(Error('BRANDING_UNAVAILABLE'),{code:'BRANDING_UNAVAILABLE'});
 const emblem=value.emblem??'🤖';
 if(!label(emblem,256,true)||emblem==='@image'&&value.emblemImageUrl!=='/emblem.png')throw Object.assign(Error('BRANDING_UNAVAILABLE'),{code:'BRANDING_UNAVAILABLE'});
 return {agentName:value.agentName,ownerName:value.ownerName,emblem,
  ...(emblem==='@image'&&value.emblemImageUrl==='/emblem.png'?{emblemImageUrl:'/emblem.png'}:{}),
  ...(typeof value.fontFamily==='string'&&Object.hasOwn(FONT_FAMILIES,value.fontFamily)?{fontFamily:value.fontFamily}:{}),
 };
}
export function applyBranding(doc,value){
 const b=normalizeBranding(value),all=s=>[...doc.querySelectorAll(s)];
 doc.title=b.agentName+' — пространство '+b.ownerName;
 for(const node of all('[data-agent-name]'))node.textContent=b.agentName;
 for(const node of all('[data-owner-caption]'))node.textContent='пространство '+b.ownerName;
 for(const node of all('[data-owner-greeting]'))node.textContent='Привет, '+b.ownerName+'.';
 for(const node of all('[data-brand-emblem]')){
  node.replaceChildren();
  if(b.emblemImageUrl){const image=doc.createElement('img');image.src='/emblem.png';image.alt='';image.setAttribute('aria-hidden','true');node.append(image);}
  else node.textContent=b.emblem;
 }
 const one=s=>doc.querySelector(s);
 one('.brand')?.setAttribute('aria-label',b.agentName+', главная');
 const prompt=one('#prompt');if(prompt)prompt.placeholder='Напиши '+b.agentName+'…';
 one('.assistant-controls')?.setAttribute('aria-label','Управление '+b.agentName);
 const restart=one('#restart-assistant');if(restart)restart.textContent='Перезапустить '+b.agentName;
 const status=one('#status-title');if(status)status.textContent='Статус '+b.agentName;
 const icon=one('link[rel=icon]');if(icon){icon.setAttribute('href',b.emblemImageUrl?'/emblem.png':'/favicon.svg');icon.setAttribute('type',b.emblemImageUrl?'image/png':'image/svg+xml');}
 // Only an explicit configured whitelist entry becomes CSS. The generic system
 // stack is opt-in, never an automatic substitution for the configured family.
 if(b.fontFamily)doc.documentElement.style?.setProperty('--app-font',FONT_FAMILIES[b.fontFamily]);
 return b;
}
