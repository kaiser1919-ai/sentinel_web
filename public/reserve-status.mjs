export function reservePresentation(reserve) {
  if(reserve.unavailable)return{label:'Резерв · ?',active:false,description:'Не удалось обновить состояние резерва. Разрешение и текущий режим неизвестны.'};
  if(!reserve.enabled)return{label:'Резерв · выкл',active:false,description:'Авторезерв запрещён. Новые платные запросы отключены.'};
  if(reserve.active===true)return{label:'Резерв · вкл',active:true,description:'Квота выбранной подписки исчерпана. Включён резервный режим.'+(reserve.resetAtUtc?' Ожидаемый сброс: '+new Date(reserve.resetAtUtc).toLocaleString('ru-RU',{})+' (время этого устройства).':' Точное время сброса не сообщено.')};
  if(reserve.active===false)return{label:'Резерв · выкл',active:false,description:reserve.quotaState==='recovery_due'?'Срок проверки подписки наступил. Следующий запрос сначала проверит подписку; при новом подтверждённом лимите авторезерв включится снова.':reserve.quotaState==='unknown'?'Авторезерв разрешён, но не используется: следующий запрос пойдёт в подписку. Её доступность ещё не проверена.':'Авторезерв разрешён, но не используется: выбран маршрут подписки.'};
  return{label:'Резерв · ?',active:false,description:'Авторезерв разрешён. Нет подтверждённых данных о текущем режиме.'};
}

function usageWindow(w,now){
 if(!w)return 'нет данных';
 let text=Number.isFinite(w.usedPercent)?Math.round(w.usedPercent)+'% исп.':({allowed:'доступен',allowed_warning:'близко к лимиту',rejected:'исчерпан'}[w.status]||'нет данных');
 if(Number.isFinite(w.resetAtUtc)&&w.resetAtUtc>0){
  const min=Math.max(0,Math.ceil((w.resetAtUtc-now)/60000));
  text+=' · сброс '+(min===0?'ожидается':min>=1440?Math.floor(min/1440)+'д '+Math.floor(min%1440/60)+'ч':min>=60?Math.floor(min/60)+'ч '+min%60+'м':min+'м');
 }
 return text;
}
const rub=value=>Number.isSafeInteger(value)&&value>=0?(value/1e6).toLocaleString('ru-RU',{maximumFractionDigits:6})+' ₽':'неизвестно';
export function usagePresentation(usage,now=Date.now()){
 if(!usage||usage.unavailable||usage.active==='unknown')return {label:'Лимиты · нет данных',description:'Не удалось подтвердить активный маршрут.'};
 if(usage.active==='reserve'){
  const r=usage.reserve||{},last=r.lastState==='pending'?'уточняется':r.lastState==='none'?'нет запросов':rub(r.lastMicroRub);
  return {label:'Резерв · '+(r.model||'модель не выбрана')+'\nЗапрос: '+last+' · сегодня модель: '+rub(r.todayMicroRub)+'\nБюджет: '+rub(r.availableMicroRub),
   description:'Фактические расходы, не тариф модели. Последний запрос выбранной модели: '+last+'. День '+(r.day||'неизвестен')+'. Удержано/неопределённо: '+rub(r.reservedMicroRub)+'.'};
 }
 const provider=usage.active==='claude'?'Claude':'Codex',q=usage.subscriptions?.[usage.active]||{};
 const stale=Number.isFinite(q.observedAtUtc)&&now-q.observedAtUtc>300000;
 return {label:provider+' · 5ч: '+usageWindow(q.fiveHour,now)+'\nНеделя: '+usageWindow(q.weekly,now)+(stale?' · устарело':'')+(q.probeDisabled?' · проверка отключена':q.state==='unavailable'?' · источник недоступен':q.state==='updating'?' · обновляется':''),
  description:'Использование квоты, не остаток. '+(q.observedAtUtc?'Наблюдение: '+new Date(q.observedAtUtc).toLocaleString('ru-RU',{})+' (время этого устройства). ':'Свежих данных нет. ')+(q.probeDisabled?'Claude не проверяется. ':'')};
}

// Presentation only: durable quota/recovery state is never changed here.
export function statusPresentation(snapshot={}) {
 const quota=snapshot?.details?.quota||{};
 const labels={available:'доступна',blocked:'заблокирована лимитом',recovery_due:'ожидает проверки после ограничения',unknown:'нет подтверждённых данных'};
 const lines=['Подписка: '+(labels[quota.status]||labels.unknown)];
 if(quota.status==='blocked'){
  const reset=quota.blockedUntilUtc;
  const valid=Number.isFinite(reset)&&reset>0&&!Number.isNaN(new Date(reset).getTime());
  lines.push('Ожидаемое снятие блокировки: '+(valid?new Date(reset).toLocaleString('ru-RU',{}):'время не сообщено'));
 }
 const old=typeof snapshot?.text==='string'?snapshot.text.split('\n'):[];
 const index=old.findIndex(line=>/^(Квота:|Подписка:|Ожидаемый сброс:|Ожидаемое снятие блокировки:)/.test(line));
 const kept=old.filter(line=>!/^(Квота:|Подписка:|Ожидаемый сброс:|Ожидаемое снятие блокировки:)/.test(line));
 kept.splice(index<0?kept.length:index,0,...lines);
 return kept.join('\n');
}
