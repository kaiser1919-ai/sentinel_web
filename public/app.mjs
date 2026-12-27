import {createUpdateNotice} from './update-notice.mjs';
import {applyBranding} from './branding.mjs';
import {normalizeCapabilities,applyCapabilities,guardCapability} from './capabilities.mjs';
import {mountChatFeatures} from './chat-features.mjs';
import {reconcilePendingSafely,clearPendingSafely,prepareMessage,assertMessageReceipt,confirmedRequestIds,draftMatchesPrepared} from './pending-turn.mjs';
import {reservePresentation,usagePresentation,statusPresentation} from './reserve-status.mjs';
import {renderMessageText,addCodeCopyButtons} from './message-format.mjs';
import {saveFolder,FOLDER_EXPORT_ENABLED} from './folder-download.mjs';
import {EditorTabs,CHAT_TAB,protectedPathDisplay} from './editor-tabs.mjs';
const $=s=>document.querySelector(s),$$=s=>[...document.querySelectorAll(s)];
const paths={logout:'M9 5H5v14h4m5-14 7 7-7 7m-5-7h12',hide:'M15 4H4v16h11m5-12-4 4 4 4',show:'M9 4H3v16h6m5-12 4 4-4 4',refresh:'M20 7v5h-5M4 17v-5h5M5 8a7 7 0 0 1 12-3l3 3M4 16l3 3a7 7 0 0 0 12-3',file:'M14 3H5v18h14V8Zm0 0v5h5M8 12h8m-8 4h6',folder:'M3 6h7l2 2h9v12H3Z',folderOpen:'M3 7h7l2 2h9l-3 11H3Zm0 2V5h7l2 2',upload:'M12 16V3m-5 5 5-5 5 5M4 16v5h16v-5',plus:'M12 4v16M4 12h16',attach:'m8 12 6-6a4 4 0 0 1 6 6L10 22a6 6 0 0 1-8-8L13 3m-7 14 10-10',send:'M12 19V5m-6 6 6-6 6 6',close:'m6 6 12 12M6 18 18 6',search:'M20 20l-5-5M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0',lock:'M6 10h12v11H6Zm3 0V6a3 3 0 0 1 6 0v4',trash:'M3 6h18M9 6V3h6v3M6 6l1 15h10l1-15M10 10v7m4-7v7',rename:'m15 4 5 5M4 20l5-1L21 7l-5-5L4 14Z',chevron:'m9 5 7 7-7 7'};
function icon(name){const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');svg.setAttribute('viewBox','0 0 24 24');svg.setAttribute('aria-hidden','true');const path=document.createElementNS(svg.namespaceURI,'path');path.setAttribute('d',paths[name]||paths.file);svg.append(path);return svg;}
for(const[id,name]of Object.entries({logout:'logout','hide-files':'hide','show-files':'show','refresh-files':'refresh','create-file':'plus','upload-file':'upload','create-folder':'folder',attach:'attach',send:'send','close-editor':'close','search-icon':'search'}))$('#'+id).append(icon(name));
const state={csrf:null,topic:null,topics:[],files:new Map(),attached:[],opened:new Map(),selected:null,cwd:'',editor:null,clipboard:null,streams:new Map(),messagesSignature:'',sending:false,requestId:null};
state.branding={agentName:'Ассистент',ownerName:'Ты',emblem:'🤖'};
state.capabilities=null;
let chatFeatures=null,updateNotice=null;
let fileRenameBusy=false,clipboardIntent=0;
const editorTabs=new EditorTabs(),openingFiles=new Map();let editorIntent=0,editorEpoch=0;
const ERRORS={WEB_CLIENT_UPDATE_REQUIRED:'Эта вкладка устарела. Обнови страницу и проверь состояние незавершённых запросов.',PENDING_LEGACY_REVIEW_REQUIRED:'Обнаружены неподтверждённые запросы прежней версии. Отправка заблокирована; проверь их с администратором, не удаляя данные браузера.',PENDING_LOCK_UNAVAILABLE:'Браузер не поддерживает безопасную синхронизацию вкладок. Отправка отключена; используй совместимый браузер.',PENDING_STORE_INVALID:'Не удалось прочитать сохранённые идентификаторы запросов. Новая отправка заблокирована: проверь состояние бесед.',PENDING_STORE_FULL:'Слишком много неподтверждённых запросов. Проверь их состояние перед новой отправкой.',BRANDING_UNAVAILABLE:'Не удалось загрузить оформление установки. Проверь конфигурацию сервера.',GATEWAY_INCOMPATIBLE:'Gateway не поддерживает обязательные возможности этого веб-интерфейса.',CAPABILITY_UNAVAILABLE:'Эта возможность не подключена в текущей установке.',INVALID_MODEL:'Выбери поддерживаемую модель и усилие.',MODEL_CATALOG_UNAVAILABLE:'Каталог моделей недоступен. Прежние настройки сохранены.',VOICE_UNAVAILABLE:'Распознавание голосовых пока недоступно.',VOICE_BUSY:'Предыдущее голосовое ещё распознаётся.',VOICE_REQUEST_CONFLICT:'Это голосовое уже зарегистрировано с другими данными.',GATEWAY_UNAVAILABLE:'Общее ядро ассистента недоступно. Запросы локально не выполняются.',GATEWAY_WRITE_OUTCOME_UNKNOWN:'Подтверждение не получено: запрос мог быть принят. Обнови беседу и проверь результат. Автоматического повтора нет; прежний идентификатор сохранён.',GATEWAY_CONFLICT:'Общее состояние изменилось. Обнови беседу или настройки перед действием.',WEB_CONTROL_BUSY:'Дождись завершения активной работы.',WEB_TOPIC_BUSY:'Дождись завершения запроса и отправки в Telegram.',WEB_TOPIC_CONFLICT:'Беседа изменилась. Обнови её перед действием.',WEB_TOPIC_SELECTION_REQUIRED:'Выбери беседу заново: активный контекст изменился.',WRITE_SCOPE_FORBIDDEN:'Запись разрешена только в каталогах, явно разрешённых владельцем этой установки.',RESERVE_CATALOG_UNAVAILABLE:'Каталог резерва недоступен. Попробуй позже.',RESERVE_MODEL_UNAVAILABLE:'Не удалось подтвердить модель и безопасный тариф. Прежние настройки сохранены.',INVALID_RESERVE_MODEL:'Укажи разрешённый ID модели или alias, не URL.',RESERVE_QUOTE_CHANGED:'Тариф или адрес модели изменился. Проверь модель заново.',RESERVE_CONFIRMATION_EXPIRED:'Подтверждение истекло или уже использовано. Проверь тариф заново.',RESERVE_MODEL_COMMIT_FAILED:'Не удалось сохранить выбор. Прежние настройки восстановлены.',RESERVE_RECOVERY_REQUIRED:'Не удалось безопасно восстановить конфигурацию. Нужна помощь администратора; не включай резерв.',RESERVE_CONFIGURATION_UNSAFE:'Конфигурация резерва требует проверки администратором.',TOPIC_BUSY:'Дождись окончания запроса или отправки ответа в Telegram.',TOPIC_CONFLICT:'Беседа изменилась. Проверь её и повтори удаление.',EXPORT_TOO_LARGE:'Папка превышает лимит: 2000 объектов, глубина64, общий размер2ГиБ.',INVALID_EXPORT:'Папка содержит имена, которые нельзя безопасно сохранить на этом устройстве.',EXPORT_NAME_CONFLICT:'В папке есть имена, совпадающие на этом устройстве. Сохранение отменено.',EXPORT_DESTINATION_CONFLICT:'Содержимое папки изменилось или имя уже занято. Сохранение остановлено.',EXPORT_DESTINATION_CHANGED:'Содержимое выбранного места изменилось во время сохранения. Операция остановлена.',EXPORT_READ_FAILED:'Не удалось загрузить файл папки с сервера. Локальная копия может быть неполной.',EXPORT_SIZE_MISMATCH:'Размер скачанного файла не совпал с ожидаемым. Локальная копия может быть неполной.',EXPORT_DIGEST_MISMATCH:'Содержимое скачанного файла не совпало с версией на сервере. Локальная копия может быть неполной.',REAUTH_LOGIN_FAILED:'Не удалось завершить вход. Прежние данные доступа не изменялись. Начни заново.',REAUTH_NOT_CONFIGURED:'Переподключение пока не настроено оператором.',REAUTH_IN_PROGRESS:'Сначала заверши или отмени переподключение подписки.',REAUTH_ASSISTANT_BUSY:'Дождись завершения текущей работы; после перезапуска службы вход готов примерно через минуту.',REAUTH_RATE_LIMIT:'Слишком много попыток входа. Подожди15минут.',REAUTH_INVALID_CALLBACK:'Адрес возврата не соответствует этому входу. Скопируй полный localhostадрес из начатой авторизации.',REAUTH_NOT_FOUND:'Авторизация принадлежит другой сессии или завершена. Начни заново.',REAUTH_INVALID_STAGE:'Этот шаг уже обработан или истёк. Начни заново.',REAUTH_COMMIT_FAILED:'Не удалось применить подписку. Нужна проверка оператором; повтор автоматически не выполняется.',REAUTH_RECOVERY_REQUIRED:'Не удалось безопасно восстановить данные доступа. Нужна помощь администратора.',CONTROL_UNAVAILABLE:'Управление ассистентом пока недоступно.',SETTINGS_CONFLICT:'Настройки изменились в другом интерфейсе. Открой меню заново.',INVALID_MODEL:'Модель отсутствует в текущем каталоге.',INVALID_REASONING:'Для этой модели такой уровень усилий недоступен.',MODEL_CATALOG_UNAVAILABLE:'Доверенный каталог моделей недоступен. Текущая модель не менялась.',PAID_CONFIRMATION_REQUIRED:'Нужно отдельно подтвердить включение платного резерва.',RESERVE_NOT_CONFIGURED:'Резерв не настроен оператором.',RESTART_NOT_CONFIGURED:'Перезапуск пока не настроен оператором.',RESTART_CONFIRMATION_INVALID:'Подтверждение перезапуска истекло или уже использовано.',RESTART_ACTIVE_REQUESTS:'Появился активный запрос. Повтори подтверждение перезапуска.',SERVICE_RESTARTING:'Ассистент перезапускается. Дождись восстановления соединения.',RESTART_IN_PROGRESS:'Перезапуск уже выполняется.',LEGACY_CONFIGURATION_NOT_READY:'Резерв включён, но его конфигурация не подтверждена. Выполнение заблокировано без отключения резерва.',LEGACY_PROVIDER_FAILED:'Общий движок не смог завершить запрос. Повтор автоматически не выполняется.',APPROVAL_NOT_ACTIVE:'Подтверждение уже обработано или истекло.',SUBSCRIPTION_QUOTA_EXHAUSTED:'Квота подписки исчерпана.',QUOTA_STOPPED_POSSIBLE_EFFECTS:'Квота исчерпана после возможных действий. Проверь результат: автоматический повтор запрещён.',TOOL_OPERATION_OUTCOME_UNKNOWN:'Исход действия неизвестен. Автоматический повтор запрещён.',LEGACY_FALLBACK_ADAPTER_REQUIRED:'У ассистента включён резервный провайдер. Для чата требуется совместимый общий движок; резерв не будет отключён автоматически.',FALLBACK_CONFIGURATION_INVALID:'Не удалось безопасно прочитать настройки резервного провайдера. Запуск ИИ заблокирован.',LOGIN_FAILED:'Неверный логин или пароль.',LOGIN_RATE_LIMIT:'Слишком много попыток. Повтори вход через 10 минут.',LOGIN_REQUIRED:'Войди в своё пространство.',FILE_CONFLICT:'Файл изменился на сервере. Обнови его перед сохранением — твой текст пока оставлен в редакторе.',FILE_MUTATION_NOT_SAFE:'Изменение, удаление или перемещение существующего файла временно недоступно: защита от одновременной записи ещё не готова. Данные не изменены.',FILE_RECOVERY_REQUIRED:'Результат операции не подтверждён. Не повторяй её и не удаляй созданные или временные файлы: сначала попроси администратора проверить состояние.',FILE_ATOMIC_CREATE_UNAVAILABLE:'Безопасное создание файлов недоступно на этой файловой системе. Файл не создан; обратись к администратору.',FILE_DIRECTORY_COPY_NOT_READY:'Копирование папок временно недоступно: безопасная защита от параллельной подмены ещё не готова.',ATTACHMENT_LEGACY_REVIEW_REQUIRED:'Старые вложения сохранены, но новые загрузки временно отключены до проверки перехода на новое хранилище.',ATTACHMENT_OUTCOME_UNKNOWN:'Результат загрузки вложения не подтверждён. Не повторяй загрузку до проверки состояния администратором.',WEB_FILE_ATOMIC_CREATE_UNAVAILABLE:'Безопасное создание файла недоступно на сервере. Обратись к администратору.',WEB_FILE_OUTCOME_UNKNOWN:'Регистрация вложения у агента не подтверждена. Не повторяй запрос до проверки состояния администратором.',FILE_MOUNT_BOUNDARY:'Вложенная файловая система не входит в разрешённый каталог. Для неё нужно отдельное разрешение владельца.',FILE_MOUNT_ID_UNAVAILABLE:'Не удалось проверить границу файловой системы. Доступ остановлен до проверки администратором.',PROTECTED_PATH:'Этот файл защищён: он может содержать ключи или служебные данные.',SYMLINK_FORBIDDEN:'Символьные ссылки недоступны для файловых операций.',FILE_TOO_LARGE:'Файл превышает допустимый размер.',BINARY_FILE:'Это двоичный файл. Его можно скачать, но нельзя редактировать как текст.',FILE_EXISTS:'Файл с таким именем уже существует.',FILE_NOT_FOUND:'Файл больше не существует.',FILE_PERMISSION_DENIED:'Нет прав для этой операции.',UNSAFE_FILE:'Этот файл нельзя безопасно открыть.',UNSAFE_DIRECTORY:'Небезопасный путь к папке.',RECURSIVE_TARGET:'Нельзя вставить папку в саму себя.',CONFIRMATION_EXPIRED:'Подтверждение истекло. Повтори действие.',DISK_FULL:'На диске не осталось места.',REQUEST_TOO_LARGE:'Слишком большой файл или запрос.',PROVIDER_UNAVAILABLE:'Движок ИИ пока не доступен. Проверь настройку службы.',PROVIDER_FAILED:'Не удалось получить ответ ИИ. Запрос не будет повторён автоматически.',PROVIDER_REJECTED:'ИИ не смог выполнить запрос. Проверь доступность подписки.',PROVIDER_TIMEOUT:'Истекло время ожидания ИИ. Автоматического повтора не будет.',TURN_INTERRUPTED_NO_AUTOMATIC_REPLAY:'Работа прервана перезапуском. Некоторые действия могли выполниться. Проверь результат перед новым запросом.',NETWORK:'Соединение прервано. Текст сохранён в поле ввода.',EMPTY_MESSAGE:'Напиши сообщение или прикрепи файл.',FOLDER_EXPORT_NOT_SAFE:'Скачивание папок временно отключено: защита от перезаписи или удаления файлов на устройстве не подтверждена. Скачай нужные файлы по отдельности.',DIRECTORY_EXISTS:'Папка с таким именем уже существует. Выбери другое имя.',INVALID_FILENAME:'Недопустимое имя файла.',INVALID_PATH:'Недопустимый путь.',CSRF_REJECTED:'Сессия изменилась. Обнови страницу.',SERVER_ERROR:'Ошибка сервера. Повтори действие позже.'};
const message=e=>e.code==='FILE_SOURCE_VERSION_REQUIRED'?'Версия исходного файла или папки не подтверждена. Выбери объект заново.':ERRORS[e.code||e]||'Не удалось выполнить действие. Проверь соединение и повтори попытку.';
let toastTimer;function notify(value){$('#toast').textContent=value;$('#toast').hidden=false;clearTimeout(toastTimer);toastTimer=setTimeout(()=>$('#toast').hidden=true,6500);}
function bind(selector,fn,event='click'){ $(selector).addEventListener(event,e=>Promise.resolve(fn(e)).catch(err=>notify(message(err)))); }
async function api(path,{method='GET',body,raw,headers={},signal}={}){guardCapability(path,state.capabilities);const requestCsrf=state.csrf;const fileChange=path==='/api/files/action'&&method!=='GET',attachmentChange=(path==='/api/attachments'||path==='/api/attachments/from-file')&&method==='POST',messageChange=method==='POST'&&/^\/api\/topics\/[\w-]+\/messages$/.test(path);let r;try{r=await fetch(path,{method,signal,credentials:'same-origin',headers:{...(method!=='GET'?{'X-CSRF-Token':requestCsrf||'','X-Agent-Pending-Version':'2'}:{}),...(body!==undefined?{'Content-Type':'application/json'}:{}),...headers},body:raw??(body===undefined?undefined:JSON.stringify(body))});}catch{throw{code:fileChange?'FILE_RECOVERY_REQUIRED':attachmentChange?'ATTACHMENT_OUTCOME_UNKNOWN':messageChange?'GATEWAY_WRITE_OUTCOME_UNKNOWN':'NETWORK'};}let data;try{data=await r.json();}catch{throw{code:fileChange?'FILE_RECOVERY_REQUIRED':attachmentChange?'ATTACHMENT_OUTCOME_UNKNOWN':messageChange?'GATEWAY_WRITE_OUTCOME_UNKNOWN':'SERVER_ERROR'};}if(!r.ok){if(r.status===401&&path!=='/api/login'&&!signal?.aborted&&requestCsrf===state.csrf)showLogin();const errorCode=data&&typeof data==='object'&&!Array.isArray(data)&&typeof data.error==='string'?data.error:null;throw{code:fileChange&&(r.status>=500||errorCode==='FILE_TIMEOUT')?'FILE_RECOVERY_REQUIRED':attachmentChange&&r.status>=500?'ATTACHMENT_OUTCOME_UNKNOWN':messageChange&&(r.status>=500||!errorCode||errorCode==='SERVER_ERROR'||!Object.hasOwn(ERRORS,errorCode))?'GATEWAY_WRITE_OUTCOME_UNKNOWN':errorCode||'SERVER_ERROR'};}return data;}
const chatDrafts=new Map();let topicSelectionEpoch=0;
function saveChatDraft(){if(state.topic)chatDrafts.set(state.topic,{text:$('#prompt').value,attached:[...state.attached]});}
function restoreChatDraft(id){const draft=chatDrafts.get(id);$('#prompt').value=draft?.text||'';state.attached=[...(draft?.attached||[])];renderAttachments();}
function showLogin(){state.csrf=null;updateNotice?.stop();chatFeatures?.logout();chatDrafts.clear();topicSelectionEpoch++;$('#prompt').value='';state.attached=[];state.topic=null;resetFileDrop();resetEditors();closeLogoutMenu();clearTimeout(reauthTimer);reauthFlow=null;reauthProvider=null;for(const d of $$('dialog[open]'))d.close();$('#reauth-callback').value='';$('#reauth-code').textContent='';$('#reauth-link').removeAttribute('href');folderController?.abort();state.streams.forEach(es=>es.close());state.streams.clear();$('#workspace').hidden=true;$('#login').hidden=false;$('#password').value='';}
function view(panel){$('.layout').dataset.mobile=panel;$$('[data-panel]').forEach(b=>{b.classList.toggle('active',b.dataset.panel===panel);b.setAttribute('aria-current',b.dataset.panel===panel?'page':'false');});}
const media=matchMedia('(prefers-color-scheme: dark)');function applyTheme(){const value=localStorage.getItem('agent-web-theme')||'dark';$('#theme').value=value;document.documentElement.dataset.theme=value==='system'?(media.matches?'dark':'light'):value;}
applyTheme();media.addEventListener('change',applyTheme);bind('#theme',()=>{localStorage.setItem('agent-web-theme',$('#theme').value);applyTheme();},'change');
function filesVisible(visible){const available=state.capabilities?.files===true;visible=visible&&available;$('#files-panel').hidden=!visible;$('.layout').classList.toggle('files-hidden',!visible);$('#show-files').hidden=!available||visible;if(available)localStorage.setItem('agent-web-files',visible?'show':'hide');}
bind('#hide-files',()=>filesVisible(false));bind('#show-files',()=>filesVisible(true));$$('[data-panel]').forEach(b=>b.addEventListener('click',()=>view(b.dataset.panel)));
function modal({title,description='',label='',value='',ok='Подтвердить'}){
  return new Promise(resolve=>{const d=$('#dialog');if(d.open){resolve(null);return;}$('#dialog-title').textContent=title;$('#dialog-description').textContent=description;$('#dialog-input').hidden=!label;$('#dialog-label').hidden=!label;$('#dialog-label').textContent=label;$('#dialog-input').value=value;$('#dialog-input').required=!!label;$('#dialog-ok').textContent=ok;let settled=false;const done=v=>{if(settled)return;settled=true;d.onclose=null;d.close();$('#dialog-form').onsubmit=null;$('#dialog-cancel').onclick=null;d.oncancel=null;resolve(v);};d.onclose=()=>done(null);$('#dialog-form').onsubmit=e=>{e.preventDefault();done(label?$('#dialog-input').value:true);};$('#dialog-cancel').onclick=()=>done(null);d.oncancel=e=>{e.preventDefault();done(null);};d.showModal();(label?$('#dialog-input'):$('#dialog-cancel')).focus();});
}
function captureEditor(){if(!state.editor)return;editorTabs.update($('#editor').value,{scrollTop:$('#editor').scrollTop,scrollLeft:$('#editor').scrollLeft,selectionStart:$('#editor').selectionStart,selectionEnd:$('#editor').selectionEnd,selectionDirection:$('#editor').selectionDirection});}
function renderEditorTabs(){
 const list=$('.workspace-tab-list'),scroll=list.scrollLeft,focused=document.activeElement?.id;
 const active=editorTabs.active,e=editorTabs.editor;$('#chat-tab').hidden=!editorTabs.chatOpen;$('#chat-tab').classList.toggle('active',active===CHAT_TAB);$('#chat-tab').setAttribute('aria-selected',String(active===CHAT_TAB));$('#chat-tab').tabIndex=active===CHAT_TAB?0:-1;
 const fragment=document.createDocumentFragment();for(const item of editorTabs.files.values()){
  const b=document.createElement('button');b.id=item.tabId;b.type='button';b.className='file-tab'+(active===item.path?' active':'');b.setAttribute('role','tab');b.setAttribute('aria-controls','editor-view');b.setAttribute('aria-selected',String(active===item.path));b.setAttribute('aria-label',item.path+(item.dirty?' · Есть изменения':''));b.tabIndex=active===item.path?0:-1;b.title=item.path;b.textContent=item.name+(item.dirty?' ●':'');b.onclick=()=>activateFile(item.path);fragment.append(b);
 }$('#file-tabs').replaceChildren(fragment);list.scrollLeft=scroll;if(focused?.startsWith('file-tab-'))document.getElementById(focused)?.focus({preventScroll:true});
 const close=$('#close-editor');close.disabled=active===null;const label=e?'Закрыть файл «'+e.name+'»':active===CHAT_TAB?'Закрыть окно чата':'Нет открытой вкладки';close.title=label;close.setAttribute('aria-label',label);
 $('#editor-view').hidden=!e;$('#chat-view').hidden=active!==CHAT_TAB;$('#empty-center').hidden=active!==null;if(e)$('#editor-view').setAttribute('aria-labelledby',e.tabId);
}
function updateEditorStatus(){const e=state.editor;$('#save-file').disabled=!e||e.readOnly||!e.dirty||e.saving;$('#save-file').textContent=e?.saving?'Сохраняю…':'Сохранить';$('#editor-state').textContent=e?.readOnly?'Только чтение':e?.saving?'Сохранение файла…':e?.dirty?'Есть несохранённые изменения':'Все изменения сохранены';}
function syncEditor(){captureEditor();updateEditorStatus();renderEditorTabs();}
function showActiveEditor(){
 state.editor=editorTabs.editor;const e=state.editor;$('#editor').readOnly=e?.readOnly===true;$('#editor').value=e?.text||'';$('#editor-path').textContent=e?.path||'';
 updateEditorStatus();renderEditorTabs();
 if(e){$('#editor').setSelectionRange(e.selectionStart,e.selectionEnd,e.selectionDirection);$('#editor').scrollTop=e.scrollTop;$('#editor').scrollLeft=e.scrollLeft;}
}
function activateFile(path){editorIntent++;captureEditor();editorTabs.select(path);showActiveEditor();document.getElementById(editorTabs.editor?.tabId)?.scrollIntoView({block:'nearest',inline:'nearest'});}
function setEditorView(on){editorIntent++;captureEditor();if(on){const first=editorTabs.files.keys().next().value;if(first)editorTabs.select(first);}else editorTabs.select(CHAT_TAB);showActiveEditor();}
function resetEditors(){editorEpoch++;editorIntent++;clipboardIntent++;state.clipboard=null;syncFileActions();openingFiles.clear();editorTabs.clear();state.editor=null;$('#editor').value='';showActiveEditor();}
async function unsaved(){captureEditor();const all=[...editorTabs.files.values()];if(all.some(e=>e.saving)){notify('Дождись завершения сохранения');return false;}return !all.some(e=>e.dirty)||!!await modal({title:'Есть несохранённые изменения',description:'В открытых файлах остались правки. Выйти без сохранения? Они будут потеряны.',ok:'Выйти без сохранения'});}
bind('#chat-tab',()=>setEditorView(false));bind('#open-chat',()=>setEditorView(false));
bind('#close-editor',async()=>{editorIntent++;captureEditor();const key=editorTabs.active,e=editorTabs.editor;if(e?.saving){notify('Дождись завершения сохранения');return;}if(e?.dirty&&!await modal({title:'Есть несохранённые изменения',description:'Закрыть «'+e.path+'» без сохранения?',ok:'Не сохранять'}))return;if(editorTabs.close(key))showActiveEditor();});
$('.workspace-tab-list').addEventListener('keydown',event=>{if(!['ArrowLeft','ArrowRight','Home','End'].includes(event.key)||event.target.getAttribute('role')!=='tab')return;const buttons=[...$('.workspace-tab-list').querySelectorAll('[role="tab"]')].filter(b=>!b.hidden);const index=buttons.indexOf(event.target);const next=event.key==='Home'?0:event.key==='End'?buttons.length-1:(index+(event.key==='ArrowRight'?1:-1)+buttons.length)%buttons.length;event.preventDefault();buttons[next]?.click();$('.workspace-tab-list [aria-selected="true"]')?.focus({preventScroll:true});});
bind('#editor',syncEditor,'input');
bind('#save-file',async()=>{captureEditor();const e=state.editor;if(!e?.dirty||e.readOnly||e.saving||fileRenameBusy)return;const text=e.text,epoch=editorEpoch;if(!await modal({title:'Сохранить изменения?',description:'Содержимое файла «'+e.path+'» будет заменено текстом из редактора.',ok:'Сохранить'}))return;if(editorTabs.files.get(e.path)!==e||epoch!==editorEpoch)return;e.saving=true;updateEditorStatus();try{const r=await api('/api/files/action',{method:'POST',body:{op:'write',path:e.path,text,expected:e.version}});editorTabs.saved(e,text,r.version);if(epoch===editorEpoch)notify('Файл сохранён');}finally{e.saving=false;if(epoch===editorEpoch){updateEditorStatus();renderEditorTabs();}}});
window.addEventListener('beforeunload',event=>{captureEditor();if(editorTabs.hasUnsaved()){event.preventDefault();event.returnValue='';}});
async function openEditor(entry){
 if(fileRenameBusy){notify('Дождись завершения переименования');return;}
 captureEditor();const intent=++editorIntent,epoch=editorEpoch;if(editorTabs.files.has(entry.path)){view('chat');activateFile(entry.path);return;}
 let loading=openingFiles.get(entry.path);if(!loading){loading=api('/api/files/read?path='+encodeURIComponent(entry.path));openingFiles.set(entry.path,loading);}
 try{const r=await loading;if(epoch!==editorEpoch)return;editorTabs.open(entry.path,entry.name,r.text,r.version,entry.readOnly===true);if(intent===editorIntent){view('chat');activateFile(entry.path);}else renderEditorTabs();}
 catch(e){if(epoch!==editorEpoch)return;if(['BINARY_FILE','FILE_TOO_LARGE'].includes(e.code)){if(await modal({title:'Открытие недоступно',description:message(e),ok:'Скачать файл'}))download(entry.path);}else throw e;}
 finally{if(openingFiles.get(entry.path)===loading)openingFiles.delete(entry.path);}
}
function download(path){const a=document.createElement('a');a.href='/api/files/download?path='+encodeURIComponent(path);a.download='';a.click();}
let folderController=null;
bind('#cancel-folder-download',()=>folderController?.abort());
async function downloadFolder(entry){
  if(!FOLDER_EXPORT_ENABLED){notify(ERRORS.FOLDER_EXPORT_NOT_SAFE);return;}
  if(folderController){notify('Скачивание папки уже выполняется');return;}
  if(typeof window.showDirectoryPicker!=='function'){notify('Этот браузер не умеет сохранять папки без архива. Открой веб-интерфейс в Chrome или Edge на компьютере.');return;}
  if(!await modal({title:'Скачивание папки',description:'Выбери место для новой папки. Пока идёт скачивание, не изменяй её и не позволяй другим программам работать с ней: браузер не может защитить от перезаписи при одновременных изменениях. При ошибке неполная папка останется на устройстве.',ok:'Выбрать место'}))return;
  if(folderController){notify('Скачивание папки уже выполняется');return;}
  const controller=new AbortController();folderController=controller;let destination;
  try{
    destination=await window.showDirectoryPicker({mode:'readwrite',id:'agent-web-folder-download'});
    $('#folder-progress').hidden=false;$('#folder-progress-text').textContent='Проверяю папку…';
    const m=await api('/api/files/export?path='+encodeURIComponent(entry.path),{signal:controller.signal});
    await saveFolder(m,destination,{signal:controller.signal,onProgress:(n,total)=>$('#folder-progress-text').textContent='Сохранено '+n+' из '+total,
      read:(e,signal)=>fetch('/api/files/download?'+new URLSearchParams({path:entry.path+e.path.slice(m.name.length),expected:e.version}),{signal,credentials:'same-origin'})});
    notify('Папка «'+m.name+'» сохранена без архива');
  }catch(e){const detail=e.name==='AbortError'||controller.signal.aborted?'Скачивание отменено.':message(e);notify(detail+(e.tempName?' В выбранном месте могла остаться неполная папка «'+e.tempName+'». Проверь её содержимое самостоятельно.':''));}
  finally{folderController=null;$('#folder-progress').hidden=true;}
}
function selectionDisplay(e){return (e.protected?protectedPathDisplay(e.path):e.path)+(e.protected?' · Защищено или недоступно':'');}
function syncFileActions(){const e=state.selected,allowed=e&&!e.protected&&['file','directory'].includes(e.kind);$('#file-selection').textContent=e?selectionDisplay(e):'Выбери файл или папку';for(const b of $$('[data-file-action]')){const op=b.dataset.fileAction;b.disabled=op==='paste'?!state.clipboard||!!state.selected?.protected:!allowed||(op==='attach'&&e.kind!=='file');}$('#paste-file').title=state.clipboard?'Вставить в корневой каталог /'+state.cwd:'Сначала скопируй или вырежи файл';$('#clipboard-state').hidden=!state.clipboard;$('#clipboard-state').textContent=state.clipboard?(state.clipboard.cut?'Перенос: ':'Копия: ')+state.clipboard.name+'. Выбери папку и нажми «Вставить».':'';}
function renderTree(){syncFileActions();$('#file-location').textContent='Папка: /'+state.cwd;const container=$('#file-tree');container.replaceChildren();function append(entries,parent){for(const e of entries){const button=document.createElement('button');button.className='file-row'+(state.selected?.path===e.path?' selected':'')+(e.protected?' protected':'');button.title=selectionDisplay(e);button.append(icon(e.protected?'lock':e.kind==='directory'?(state.opened.has(e.path)?'folderOpen':'folder'):'file'));const name=document.createElement('span');name.className='name';name.textContent=e.name;button.append(name);if(e.kind==='directory')button.setAttribute('aria-expanded',String(state.opened.has(e.path)));parent.append(button);button.addEventListener('click',async()=>{try{state.selected=e;$('#file-selection').textContent=selectionDisplay(e);if(e.protected){renderTree();return;}if(e.kind==='directory'){state.cwd=e.path;if(state.opened.has(e.path))state.opened.delete(e.path);else state.opened.set(e.path,(await api('/api/files?path='+encodeURIComponent(e.path))).entries);$('#file-location').textContent='Папка: /'+state.cwd;renderTree();}else{renderTree();await openEditor(e);}}catch(err){notify(message(err));}});if(e.kind==='directory'&&state.opened.has(e.path)){const nested=document.createElement('div');nested.className='file-children';parent.append(nested);append(state.opened.get(e.path),nested);}}}append(state.rootEntries||[],container);if(!state.rootEntries?.length){const p=document.createElement('p');p.className='muted';p.textContent='В этой папке пока пусто';container.append(p);}}
async function refreshFiles(){if(state.capabilities?.files!==true)return;state.rootEntries=(await api('/api/files')).entries;for(const path of state.opened.keys()){try{state.opened.set(path,(await api('/api/files?path='+encodeURIComponent(path))).entries);}catch{state.opened.delete(path);}}renderTree();}
bind('#refresh-files',refreshFiles);bind('#root-label',()=>{state.cwd='';state.selected=null;$('#file-selection').textContent='Корневая папка';renderTree();});
function renamedPath(value,from,to){return value===from?to:value?.startsWith(from+'/')?to+value.slice(from.length):value;}
async function fileSourceVersion(path){
 const {version}=await api('/api/files/version?path='+encodeURIComponent(path));
 if(typeof version!=='string'||version.length!==64||!/^[a-f0-9]{64}$/.test(version))throw{code:'FILE_SOURCE_VERSION_REQUIRED'};
 return version;
}
async function planFileMove(selected,options){
 const epoch=editorEpoch,path=selected.path;
 const expected=await fileSourceVersion(path);
 if(epoch!==editorEpoch||state.selected?.path!==path)return null;
 const value=await modal(options);
 if(value===null||value===false||epoch!==editorEpoch||state.selected?.path!==path)return null;
 return {value,expected};
}
function renameTarget(path,name){
 if(typeof name!=='string'||!name.trim()||/[\\/\x00-\x1f\x7f]/.test(name)||['.','..'].includes(name))throw{code:'INVALID_FILENAME'};
 return path.slice(0,path.lastIndexOf('/')+1)+name;
}
async function renameSelected(selected){
 if(fileRenameBusy){notify('Дождись завершения переименования');return;}
 const path=selected.path,epoch=editorEpoch;
 const move=await planFileMove(selected,{title:selected.kind==='directory'?'Переименовать папку':'Переименовать файл',description:'Изменится только имя, папка останется прежней.',label:'Новое имя',value:selected.name,ok:'Переименовать'});
 if(!move||fileRenameBusy)return;
 const {value:name,expected}=move;
 const dest=renameTarget(path,name);if(dest===path)return;
 if(epoch!==editorEpoch||state.selected?.path!==path){notify('Выбор изменился. Выбери объект заново.');return;}
 captureEditor();
 const affected=[...editorTabs.files.values()].filter(e=>renamedPath(e.path,path,dest)!==e.path);
 if(affected.some(e=>e.saving)||[...openingFiles.keys()].some(p=>renamedPath(p,path,dest)!==p)){notify('Дождись загрузки или сохранения файла');return;}
 if([...editorTabs.files.keys()].some(p=>!affected.some(e=>e.path===p)&&affected.some(e=>renamedPath(e.path,path,dest)===p))){notify('Закрой вкладку с новым именем и повтори');return;}
 fileRenameBusy=true;for(const e of affected)e.saving=true;
 try{
  // No runFileAction: rename must NEVER offer replacement of an existing object.
  await api('/api/files/action',{method:'POST',body:{op:'move',path,target:dest,expected}});
  if(epoch!==editorEpoch)return;
  captureEditor();editorIntent++;
  const map=new Map();for(const [old,e]of editorTabs.files){e.path=renamedPath(old,path,dest);e.name=e.path.split('/').at(-1);map.set(e.path,e);}editorTabs.files=map;
  if(typeof editorTabs.active==='string')editorTabs.active=renamedPath(editorTabs.active,path,dest);
  state.cwd=renamedPath(state.cwd,path,dest);
  state.opened=new Map([...state.opened.keys()].map(p=>[renamedPath(p,path,dest),[]]));
  if(state.selected?.path===path)state.selected={...selected,path:dest,name};
  if(state.clipboard&&renamedPath(state.clipboard.path,path,dest)!==state.clipboard.path)state.clipboard=null;
  // Move changes inode metadata: refresh CAS only when saved content still matches.
  for(const e of affected){try{const r=await api('/api/files/read?path='+encodeURIComponent(e.path));if(epoch!==editorEpoch)return;if(r.text===e.savedText)e.version=r.version;}catch{/* Preserve old CAS and draft; never silently overwrite changed content. */}}
  if(epoch!==editorEpoch)return;
  await refreshFiles();showActiveEditor();notify('Переименовано');
 }catch(e){if(['FILE_CONFLICT','FILE_EXISTS','DIRECTORY_EXISTS'].includes(e.code))notify('Имя уже занято или объект изменился. Ничего не перезаписано.');else throw e;}
 finally{fileRenameBusy=false;for(const e of affected)e.saving=false;if(epoch===editorEpoch)updateEditorStatus();}
}
async function fileAction(op){const selected=state.selected;const path=selected?.path;const current=state.cwd;const target=name=>[current,name].filter(Boolean).join('/');
  if(op==='write'||op==='mkdir'){const name=await modal({title:op==='mkdir'?'Новая папка':'Новый файл',description:'В папке /'+current,label:'Имя',ok:'Создать'});if(!name)return;if(/[\\/]/.test(name)||['.','..'].includes(name))throw{code:'INVALID_FILENAME'};await api('/api/files/action',{method:'POST',body:{op,path:target(name),...(op==='write'?{text:''}:{})}});await refreshFiles();return;}
  if(op==='paste'){
    const clipboard=state.clipboard;
    if(!clipboard){notify('Сначала скопируй или вырежи файл');return;}
    const completed=await runFileAction({op:clipboard.cut?'move':'copy',path:clipboard.path,target:target(clipboard.name),expected:clipboard.expected});
    if(completed&&clipboard.cut&&state.clipboard===clipboard)state.clipboard=null;
    syncFileActions();return;
  }
  if(!selected){notify('Сначала выбери файл или папку');return;}if(selected.protected)throw{code:'PROTECTED_PATH'};
  if(op==='rename'){await renameSelected(selected);return;}
  if(op==='copy'||op==='cut'){
    const intent=++clipboardIntent;
    state.clipboard=null;syncFileActions();
    const expected=await fileSourceVersion(path);
    if(intent!==clipboardIntent||state.selected?.path!==path)return;
    state.clipboard={path,name:selected.name,cut:op==='cut',expected};syncFileActions();
    notify(op==='cut'?'Выбери папку и нажми «Вставить»':'Скопировано. Выбери папку для вставки.');return;
  }
  if(op==='download'){if(selected.kind==='directory')await downloadFolder(selected);else download(path);return;}
  if(op==='attach'){if(selected.kind!=='file'){notify('Можно приложить только файл');return;}const f=await api('/api/attachments/from-file',{method:'POST',body:{path}});state.attached.push(f);renderAttachments();setEditorView(false);view('chat');return;}
  if(op==='move'){const move=await planFileMove(selected,{title:'Переместить файл или папку',description:'Путь относительно корня файловой панели, включая имя.',label:'Новый путь',value:path,ok:'Переместить'});if(move?.value&&move.value!==path)await runFileAction({op:'move',path,target:move.value,expected:move.expected});return;}
  if(op==='delete'){const c=await api('/api/files/confirm',{method:'POST',body:{op:'delete',path}});const yes=await modal({title:'Действительно удалить «'+selected.name+'»?',description:(c.directory?'Будет удалена папка со всем содержимым. ':'')+'Это действие нельзя отменить.',ok:'Удалить'});if(!yes)return;await api('/api/files/action',{method:'POST',body:{op:'delete',path,confirmation:c.token}});state.selected=null;if(current===path||current.startsWith(path+'/'))state.cwd='';await refreshFiles();notify('Удалено окончательно');}
}
async function runFileAction(action){try{await api('/api/files/action',{method:'POST',body:action});}catch(e){if(!['FILE_CONFLICT','FILE_EXISTS'].includes(e.code))throw e;notify(e.code==='FILE_CONFLICT'&&['copy','move'].includes(action.op)?'Исходный файл или папка изменились. Выбери объект заново.':'Имя уже занято или файл изменился. Выбери другое имя: замена временно недоступна.');return false;}await refreshFiles();notify('Готово');return true;}
bind('#create-file',()=>fileAction('write'));bind('#create-folder',()=>fileAction('mkdir'));for(const b of $$('[data-file-action]'))bind('[data-file-action="'+b.dataset.fileAction+'"]',()=>fileAction(b.dataset.fileAction));
bind('#upload-file',()=>$('#folder-upload').click());bind('#folder-upload',async e=>{const file=e.target.files[0];e.target.value='';if(!file)return;if(file.size>state.fileLimit)throw{code:'FILE_TOO_LARGE'};const raw=new Uint8Array(await file.arrayBuffer());let binary='';for(let i=0;i<raw.length;i+=8192)binary+=String.fromCharCode(...raw.subarray(i,i+8192));await runFileAction({op:'upload',path:[state.cwd,file.name].filter(Boolean).join('/'),base64:btoa(binary)});},'change');
function renderAttachments(){const c=$('#attachments');c.replaceChildren();for(const f of state.attached){const chip=document.createElement('span');chip.className='attachment-chip';const name=document.createElement('span');name.textContent=f.name;chip.append(icon('file'),name);const remove=document.createElement('button');remove.type='button';remove.setAttribute('aria-label','Убрать '+f.name);remove.append(icon('close'));remove.onclick=()=>{state.attached=state.attached.filter(a=>a.id!==f.id);renderAttachments();};chip.append(remove);c.append(chip);}}
// Both picker and clipboard use the same limits and upload lifecycle.
async function attachFiles(items){
  if(!items.length)return;
  if(state.uploading||state.sending||state.restarting){notify('Дождись завершения загрузки или отправки');return;}
  if(state.attached.length+items.length>20){notify('Не больше 20 вложений в сообщении');return;}
  if(items.some(file=>file.size>state.fileLimit))throw{code:'FILE_TOO_LARGE'};
  state.uploading=true;$('#attach').disabled=true;$('#send').disabled=true;
  try{for(const file of items){
    const f=await api('/api/attachments',{method:'POST',raw:file,headers:{'Content-Type':'application/octet-stream','X-File-Name':encodeURIComponent(file.name)}});
    state.attached.push(f);renderAttachments();
  }}finally{state.uploading=false;$('#attach').disabled=false;$('#send').disabled=!!state.sending||!!state.restarting;}
}
bind('#attach',()=>$('#chat-upload').click());
bind('#chat-upload',e=>{const items=[...e.target.files];e.target.value='';return attachFiles(items);},'change');
bind('#composer',e=>{
  // Read the paste event, not navigator.clipboard: no extra permission or key interception.
  const data=e.clipboardData;if(!data)return;
  // FileList and getAsFile are alternatives, not two batches to upload twice.
  // MIME may be empty for ordinary filesystem files: never filter by extension.
  const listed=[...(data.files||[])];
  const fileItems=[...(data.items||[])].filter(item=>item.kind==='file');
  const items=listed.length?listed:fileItems.map(item=>item.getAsFile()).filter(Boolean);
  if(!items.length){
    if(fileItems.length||[...(data.types||[])].includes('Files')){
      e.preventDefault();notify('Браузер не передал содержимое файла из буфера. Прикрепи файл через скрепку.');
    }
    return; // Ordinary text paste stays native; a filename alone is not a file.
  }
  e.preventDefault();
  // Preserve genuinely mixed text, but not OS filename/URI clipboard metadata.
  const rawText=data.getData('text/plain'),normalized=rawText.trim().replace(/\r\n/g,'\n');
  const names=items.map(file=>file.name).join('\n');
  const namesOnly=normalized===names||items.length===1&&normalized===items[0].name;
  const uriOnly=normalized.split('\n').every(line=>/^file:\/\//i.test(line));
  const text=namesOnly||uriOnly?'':rawText;
  if(text&&e.target===$('#prompt')){const input=$('#prompt');input.setRangeText(text,input.selectionStart,input.selectionEnd,'end');input.dispatchEvent(new Event('input',{bubbles:true}));}
  return attachFiles(items);
},'paste');
// File drag/drop shares the exact picker/paste upload pipeline.
let fileDragDepth=0;
function hasFileDrag(data){
 return !!data&&([...(data.types||[])].includes('Files')||data.files?.length>0||[...(data.items||[])].some(i=>i.kind==='file'));
}
function resetFileDrop(){fileDragDepth=0;$('#chat-view').classList.remove('drag-files');}
function canDropFiles(){return !$('#workspace').hidden&&!$('#chat-view').hidden&&!state.uploading&&!state.sending&&!state.restarting;}
bind('#chat-view',e=>{
 if(!hasFileDrag(e.dataTransfer))return;
 e.preventDefault();
 if(!canDropFiles())return;
 fileDragDepth++;$('#chat-view').classList.add('drag-files');
},'dragenter');
bind('#chat-view',e=>{
 if(!hasFileDrag(e.dataTransfer))return;
 e.preventDefault();e.dataTransfer.dropEffect=canDropFiles()?'copy':'none';
},'dragover');
bind('#chat-view',e=>{
 if(!fileDragDepth)return;
 fileDragDepth=Math.max(0,fileDragDepth-1);
 if(!fileDragDepth)resetFileDrop();
},'dragleave');
bind('#chat-view',e=>{
 if(!hasFileDrag(e.dataTransfer))return;
 e.preventDefault();resetFileDrop();
 if(!canDropFiles()){notify('Дождись завершения загрузки или отправки');return;}
 const data=e.dataTransfer,items=[...(data.items||[])].filter(i=>i.kind==='file');
 if(items.some(i=>i.webkitGetAsEntry?.()?.isDirectory)){notify('Перетаскивание папок не поддерживается. Выбери файлы внутри папки.');return;}
 const listed=[...(data.files||[])],files=listed.length?listed:items.map(i=>i.getAsFile()).filter(Boolean);
 if(!files.length){notify('Браузер не передал содержимое файлов. Прикрепи их через скрепку.');return;}
 return attachFiles(files);
},'drop');
// Prevent the browser from opening a dropped local file instead of the app.
// Outside the chat, nothing is uploaded; ordinary text/URL drags stay native.
document.addEventListener('dragover',e=>{if(hasFileDrag(e.dataTransfer))e.preventDefault();});
document.addEventListener('drop',e=>{
 if(!hasFileDrag(e.dataTransfer))return;
 e.preventDefault();resetFileDrop();
 if(!$('#workspace').hidden&&!$('#chat-view').contains(e.target))notify('Перетащи файлы в область чата или используй скрепку.');
});
document.addEventListener('dragend',resetFileDrop);
document.addEventListener('keydown',e=>{if(e.key==='Escape')resetFileDrop();});
document.addEventListener('visibilitychange',()=>{if(document.hidden)resetFileDrop();});
function renderTopics(){const c=$('#topics');c.replaceChildren();$('#topic-count').textContent=state.topics.length;const query=$('#topic-search').value.toLocaleLowerCase();const list=state.topics.filter(t=>t.title.toLocaleLowerCase().includes(query));for(const t of list){const row=document.createElement('div');row.className='topic-row'+(t.id===state.topic?' active':'');const b=document.createElement('button');const name=document.createElement('span');name.className='topic-name';name.textContent=t.title;const date=document.createElement('span');date.className='topic-date';date.textContent=new Date(t.updatedAt).toLocaleDateString('ru-RU',{day:'numeric',month:'short'})+' · '+(t.legacy?'Импорт':'Общий контекст');if(t.needsAttention===true&&!t.legacy&&t.id!==state.topic){const dot=document.createElement('span');dot.className='topic-ready-dot';dot.title='Новый ответ или ошибка';dot.setAttribute('role','img');dot.setAttribute('aria-label','Новый ответ или ошибка');date.append(dot);}b.append(name,date);b.onclick=()=>selectTopic(t.id).catch(e=>notify(message(e)));const rename=document.createElement('button');rename.className='icon-button topic-rename';rename.setAttribute('aria-label','Переименовать «'+t.title+'»');rename.append(icon('rename'));rename.onclick=async()=>{const title=await modal({title:'Название беседы',label:'Название',value:t.title,ok:'Сохранить'});if(!title)return;try{await api('/api/topics/'+t.id,{method:'PATCH',body:{title,expectedRevision:t.revision??0}});await refreshTopics();if(state.topic===t.id)$('#topic-title').textContent=title;}catch(e){notify(message(e));}};const remove=document.createElement('button');remove.className='icon-button topic-delete';remove.setAttribute('aria-label','Удалить «'+t.title+'»');remove.title='Удалить беседу';remove.append(icon('trash'));remove.onclick=()=>deleteTopic(t).catch(e=>notify(message(e)));row.append(b,rename,remove);c.append(row);}if(!list.length){const p=document.createElement('p');p.className='muted';p.textContent=query?'Ничего не найдено':'Здесь появятся твои беседы';c.append(p);}}
async function deleteTopic(topic){
  const c=await api('/api/topics/'+topic.id+'/delete-confirm',{method:'POST',body:{}});
  if(!await modal({title:'Удалить беседу «'+c.title+'»?',description:'История этой беседы исчезнет из веба и списка тем Telegram. Отменить удаление нельзя. Оригиналы файлов, архивы провайдеров и уже отправленные Telegram-сообщения останутся.',ok:'Удалить беседу'}))return;
  const r=await api('/api/topics/'+topic.id,{method:'DELETE',body:{token:c.token}});
  await refreshTopics();
  notify('Беседа удалена');
}
function clearTopic(){state.topic=null;state.current=null;state.messagesSignature='';state.activeTurn=null;sessionStorage.removeItem('agent-web-topic');$('#messages').replaceChildren();$('#messages').hidden=true;$('#welcome').hidden=false;$('#stop-turn').hidden=true;$('#topic-title').textContent='Новая беседа';$('#connection').textContent='На связи';}
async function refreshTopics(){const r=await api('/api/topics');state.topics=r.topics;if(state.topic&&!r.topics.some(t=>t.id===state.topic)){clearTopic();if(r.activeTopic&&r.topics.some(t=>t.id===r.activeTopic))await selectTopic(r.activeTopic);}renderTopics();return r;}
async function selectTopic(id){if(state.sending||state.uploading)throw {code:'WEB_CONTROL_BUSY'};if(id!==state.topic)chatFeatures?.onTopicChange();const epoch=++topicSelectionEpoch;saveChatDraft();await api('/api/topics/'+id,{method:'PATCH',body:{active:true}});if(epoch!==topicSelectionEpoch)return;state.topic=id;restoreChatDraft(id);state.messagesSignature='';sessionStorage.setItem('agent-web-topic',id);await loadTopic();if(epoch!==topicSelectionEpoch||state.topic!==id)return;renderTopics();setEditorView(false);view('chat');await acknowledgeVisibleTopic(state.current,epoch);}
function messageNode(m,streaming=false,error=false){const box=document.createElement('article');box.className='message '+m.role+(streaming?' streaming':'')+(error?' error':'');const head=document.createElement('div');head.className='message-head';const dot=document.createElement('span');dot.className='message-dot';dot.textContent=Array.from(m.role==='user'?state.branding.ownerName:state.branding.agentName)[0];const name=document.createElement('span');name.textContent=m.role==='user'?state.branding.ownerName:state.branding.agentName;const origin=document.createElement('small');origin.textContent=m.channel==='telegram'?'Telegram':m.channel==='archive'?'Архив':m.channel==='voice'?'Голос':m.channel==='web'?'Веб':'Источник не подтверждён';head.append(dot,name,origin);const content=document.createElement('div');content.className='message-body';
if(streaming){
 content.classList.add('processing-state');content.setAttribute('aria-live','off');
 content.dataset.processingStatus=m.processingStatus||'running';content.dataset.startedAt=String(m.processingStartedAt??Date.now());
 const label=document.createElement('span');label.className='processing-label';
 const timer=document.createElement('span');timer.className='processing-timer';
 content.append(label,timer);updateProcessingNode(content);
}else{renderMessageText(content,m.text,{formatted:m.role==='assistant'&&!error});if(m.role==='assistant'&&!error)addCodeCopyButtons(content);}
if(m.additionStatus){const note=document.createElement('p');note.className='muted';note.textContent=({accepted:'Дополнение сохранено; ожидает передачи в текущую задачу.',sending:'Передаю дополнение в текущую задачу…',applied:'Дополнение передано в текущую задачу.',rejected:'Дополнение не передано: текущий запрос уже завершился или отклонил его.',unknown:'Передача дополнения не подтверждена. Автоматического повтора нет.'})[m.additionStatus]||'Состояние дополнения неизвестно.';content.append(note);}
box.append(head,content);for(const id of m.attachments||[]){const f=state.files.get(id);if(!f)continue;const a=document.createElement('a');a.className='message-file';a.href='/api/attachments/'+id;a.download=f.name;a.append(icon('file'));const span=document.createElement('span');span.textContent=f.name;a.append(span);box.append(a);}return box;}
const attentionAcks=new Map(),attentionInFlight=new Set();
async function acknowledgeVisibleTopic(result,epoch=topicSelectionEpoch){
  if(document.hidden||!result||result.id!==state.topic||state.current!==result||epoch!==topicSelectionEpoch||result.needsAttention!==true||!result.attentionToken)return false;
  const id=result.id,token=result.attentionToken,key=id+':'+token;
  if(attentionInFlight.has(key))return false;
  attentionInFlight.add(key);
  try{
    if(attentionAcks.get(id)!==token)await api('/api/topics/'+id,{method:'PATCH',body:{seenAttentionToken:token}});
    attentionAcks.set(id,token);
    if(state.current===result&&state.topic===id&&epoch===topicSelectionEpoch)result.needsAttention=false;
    for(const t of state.topics)if(t.id===id&&t.attentionToken===token)t.needsAttention=false;
    renderTopics();return true;
  }catch{return false;}finally{attentionInFlight.delete(key);}
}
async function loadTopic(){if(!state.topic)return;const id=state.topic,epoch=topicSelectionEpoch,r=await api('/api/topics/'+id);if(id!==state.topic||epoch!==topicSelectionEpoch)return;$('#topic-title').textContent=r.title;for(const f of r.files)state.files.set(f.id,f);state.current=r;chatFeatures?.modelBadge();if(globalThis.navigator?.locks)await reconcilePendingSafely(localStorage,id,confirmedRequestIds(id,r));if(id!==state.topic||epoch!==topicSelectionEpoch)return;renderMessages();for(const t of r.turns)if(['queued','running'].includes(t.status))watchTurn(t.id);await acknowledgeVisibleTopic(r,epoch);}
function approvalNode(approval){const box=document.createElement('section');box.className='approval-card';const title=document.createElement('h3');title.textContent='Разрешить действие «'+approval.name+'»?';const description=document.createElement('p');description.textContent='Проверь точные параметры. Подтверждение действует до '+new Date(approval.expiresAt).toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit'})+'.';const params=document.createElement('pre');params.textContent=JSON.stringify(approval.args,null,2);const actions=document.createElement('div');for(const[allow,label]of [[false,'Отклонить'],[true,'Разрешить']]){const button=document.createElement('button');button.type='button';button.textContent=label;button.onclick=async()=>{for(const b of actions.children)b.disabled=true;try{await api('/api/approvals/decide',{method:'POST',body:{id:approval.id,allow}});await loadTopic();}catch(e){notify(message(e));await loadTopic();}};actions.append(button);}box.append(title,description,params,actions);return box;}
// Preserve canonical message order. A synthetic turn state belongs immediately
// after that turn's last message, never below newer completed answers.
function turnErrorText(turn){
  if(turn.status==='stopped')return 'Запрос остановлен.';
  const code=typeof turn.error==='string'?turn.error:turn.error?.code;
  return ERRORS[code]||'Этот запрос не завершён. Автоматического повтора не было.';
}
function processingPresentation(status,startedAt,now=Date.now()){
 const seconds=Math.max(0,Math.floor((now-(Number.isFinite(startedAt)?startedAt:now))/1000));
 const phrases=['Думаю…','Соображаю…','Работаю над задачей…','Обрабатываю запрос…','Разбираюсь…'];
 const label=status==='queued'?'В очереди…':phrases[Math.floor(seconds/2)%phrases.length];
 const pad=n=>String(n).padStart(2,'0');
 const timer=seconds>=3600?Math.floor(seconds/3600)+':'+pad(Math.floor(seconds%3600/60))+':'+pad(seconds%60):pad(Math.floor(seconds/60))+':'+pad(seconds%60);
 return {label,timer,seconds};
}
function updateProcessingNode(node){
 const state=processingPresentation(node.dataset.processingStatus,Number(node.dataset.startedAt));
 node.querySelector('.processing-label').textContent=state.label;
 node.querySelector('.processing-timer').textContent=' · '+state.timer;
}
function tickProcessing(){
 if(document.hidden||$('#workspace').hidden)return;
 for(const node of $$('#messages .processing-state'))updateProcessingNode(node);
}
function messageTimeline(topic){
  const rows=[],last=new Map(),starts=new Map(),anchored=new Set();
  const turns=new Map(topic.turns.map(t=>[t.id,t]));
  topic.messages.forEach((m,i)=>{if(m.turnId){
    last.set(m.turnId,i);
    const at=Date.parse(m.createdAt);if(Number.isFinite(at)&&!starts.has(m.turnId))starts.set(m.turnId,at);
  }});
  const appendState=(turn,channel)=>{
    if(!turn)return;
    const streaming=['queued','running'].includes(turn.status);
    const error=['failed','interrupted','stopped'].includes(turn.status);
    if(!streaming&&!error)return;
    // Deliberately ignore partial/tool text: only a decorative phrase + timer until terminal outcome.
    const processingStartedAt=starts.get(turn.id)??(Number.isFinite(turn.createdAtUtc)?turn.createdAtUtc:null);
    const text=streaming?processingPresentation(turn.status,processingStartedAt).label:turnErrorText(turn);
    rows.push({message:{role:'assistant',text,channel,turnId:turn.id,processingStartedAt,processingStatus:turn.status},streaming,error});
  };
  topic.messages.forEach((m,i)=>{
    rows.push({message:m,streaming:false,error:false});
    if(m.turnId&&last.get(m.turnId)===i){anchored.add(m.turnId);appendState(turns.get(m.turnId),m.channel);}
  });
  // Defensive support for DTOs without an associated message; never discard state.
  for(const turn of topic.turns)if(!anchored.has(turn.id))appendState(turn,turn.channel);
  return rows;
}
function renderMessages(){const r=state.current;if(!r)return;const sig=JSON.stringify([r.messages,r.turns]);if(sig===state.messagesSignature)return;state.messagesSignature=sig;const c=$('#messages'),nearBottom=c.scrollHeight-c.scrollTop-c.clientHeight<150;c.replaceChildren();for(const row of messageTimeline(r))c.append(messageNode(row.message,row.streaming,row.error));$('#welcome').hidden=!!r.messages.length;$('#messages').hidden=!r.messages.length;const active=r.turns.find(t=>['queued','running'].includes(t.status));state.activeTurn=active?.id;for(const t of r.turns){for(const notice of t.notices||[])c.append(messageNode({role:'assistant',text:'Уведомление: '+notice}));for(const approval of t.approvals||[])c.append(approvalNode(approval));}$('#stop-turn').hidden=!active;$('#connection').textContent=active?(active.status==='queued'?'В очереди':'Думаю…'):'На связи';if(nearBottom)c.scrollTop=c.scrollHeight;}
function watchTurn(id){if(state.streams.has(id))return;const cursor=state.current?.turns.find(t=>t.id===id)?.cursor||0;const es=new EventSource('/api/turns/'+id+'/events?after='+cursor);state.streams.set(id,es);es.onmessage=async e=>{const t=JSON.parse(e.data);if(state.current?.id===t.topicId){const old=state.current.turns.find(x=>x.id===id);if(old)Object.assign(old,t);renderMessages();}if(!['queued','running'].includes(t.status)){es.close();state.streams.delete(id);try{await refreshTopics();await loadTopic();await refreshControl(true);}catch(e){notify(message(e));}}};es.onerror=()=>{$('#connection').textContent='Переподключение…';};}
bind('#new-topic',async()=>{const t=await api('/api/topics',{method:'POST',body:{title:'Новая беседа'}});await refreshTopics();await selectTopic(t.id);});bind('#topic-search',renderTopics,'input');
bind('#composer',async e=>{e.preventDefault();if(state.restarting||state.uploading)return;if(chatFeatures?.isRecording()){chatFeatures.send();return;}if(/^\/status\s*$/i.test($('#prompt').value.trim())){await showStatus();$('#prompt').value='';return;}if(state.sending)return;const prompt=$('#prompt').value,attachments=state.attached.map(f=>f.id);if(!prompt.trim()&&!attachments.length)return;state.sending=true;$('#send').disabled=true;try{if(!state.topic){const t=await api('/api/topics',{method:'POST',body:{title:'Новая беседа'}});state.topic=t.id;await api('/api/topics/'+t.id,{method:'PATCH',body:{active:true}});}const prepared=await prepareMessage(localStorage,{topicId:state.topic,prompt,attachments});state.requestId=prepared.requestId;const t=await api('/api/topics/'+prepared.topicId+'/messages',{method:'POST',body:{requestId:prepared.requestId,prompt:prepared.prompt,attachments:prepared.attachments}});assertMessageReceipt(prepared,t);await clearPendingSafely(localStorage,prepared.requestId);if(draftMatchesPrepared({topicId:state.topic,prompt:$('#prompt').value,attachments:state.attached.map(f=>f.id)},prepared)){$('#prompt').value='';state.attached=[];renderAttachments();}else notify('Сообщение отправлено. Изменённый черновик сохранён.');await refreshTopics();await loadTopic();watchTurn(t.id);}finally{state.sending=false;$('#send').disabled=!!state.restarting;}},'submit');
bind('#prompt',e=>{if(e.key==='Enter'&&!e.shiftKey&&!e.isComposing){e.preventDefault();$('#composer').requestSubmit();}},'keydown');
bind('#stop-turn',async()=>{if(state.activeTurn)await api('/api/turns/'+state.activeTurn+'/stop',{method:'POST',body:{}});});
$$('[data-prompt]').forEach(b=>b.onclick=()=>{$('#prompt').value=b.dataset.prompt;$('#prompt').focus();});
function closeLogoutMenu(focus=false){$('#logout-menu').hidden=true;$('#logout').setAttribute('aria-expanded','false');if(focus)$('#logout').focus();}
function openLogoutMenu(last=false){$('#logout-menu').hidden=false;$('#logout').setAttribute('aria-expanded','true');const items=$$('#logout-menu [role=menuitem]').filter(b=>!b.disabled);(last?items.at(-1):items[0])?.focus();}
bind('#logout',()=>$('#logout-menu').hidden?openLogoutMenu():closeLogoutMenu(true));
bind('#logout',e=>{if(['ArrowDown','ArrowUp'].includes(e.key)){e.preventDefault();openLogoutMenu(e.key==='ArrowUp');}},'keydown');
bind('#logout-menu',e=>{const items=$$('#logout-menu [role=menuitem]').filter(b=>!b.disabled);if(e.key==='Escape'){e.preventDefault();closeLogoutMenu(true);}else if(e.key==='Tab')closeLogoutMenu();else if(['ArrowDown','ArrowUp','Home','End'].includes(e.key)){e.preventDefault();const i=items.indexOf(document.activeElement),next=e.key==='Home'?0:e.key==='End'?items.length-1:(i+(e.key==='ArrowDown'?1:-1)+items.length)%items.length;items[next].focus();}},'keydown');
document.addEventListener('pointerdown',e=>{if(!e.target.closest('.logout-control'))closeLogoutMenu();});
bind('#logout-here',async()=>{chatFeatures?.onTopicChange();closeLogoutMenu();if(!await unsaved())return;await api('/api/logout',{method:'POST',body:{}});state.editor=null;showLogin();});
let logoutOthersPending=false;
bind('#logout-others',async()=>{if(logoutOthersPending)return;closeLogoutMenu(true);logoutOthersPending=true;$('#logout-others').disabled=true;try{const r=await api('/api/logout-others',{method:'POST',body:{}});notify(r.revoked?'На других устройствах выполнен выход. Здесь ты остаёшься в аккаунте.':'Других активных сеансов нет.');}finally{logoutOthersPending=false;$('#logout-others').disabled=false;}});
function renderControl(s){state.controls=s;const note=$('#catalog-description');if(note)note.textContent=s.catalog.stale?'Не удалось обновить каталог. Показаны последние известные версии; выбор Codex временно недоступен.':s.catalog.fetchedAt?'Каталог обновлён: '+new Date(s.catalog.fetchedAt).toLocaleString('ru-RU',{}):'';$('#control-provider').value=s.aiProvider;const selected=s.aiProvider==='codex'?s.codexModel:s.model;const options=s.catalog[s.aiProvider]||[];const modelSelect=$('#control-model');modelSelect.replaceChildren();for(const model of options){const option=document.createElement('option');option.value=model.id;option.textContent=model.label;modelSelect.append(option);}if(!options.some(m=>m.id===selected)){const option=document.createElement('option');option.value=selected||'';option.textContent=(selected||'Модель не выбрана')+' · нет в каталоге';option.disabled=true;modelSelect.append(option);}modelSelect.value=selected||'';const model=options.find(m=>m.id===selected);const effortSelect=$('#control-effort');effortSelect.replaceChildren();for(const effort of (s.aiProvider==='claude'?['default',...(s.catalog.claudeEfforts||[])]:model?.efforts||[])){const option=document.createElement('option');option.value=effort;option.textContent=effort;effortSelect.append(option);}effortSelect.value=s.aiProvider==='claude'?(s.claudeEffort||'default'):(s.codexReasoningEffort||'');modelSelect.disabled=s.aiProvider==='codex'&&s.catalog.stale===true;effortSelect.disabled=modelSelect.disabled;$('#effort-field').hidden=s.aiProvider==='codex'?!model?.efforts?.length:!s.catalog.claudeEfforts?.length;
if(state.capabilities.reserve){$('#control-reserve').checked=s.reserve.enabled;$('#control-reserve').disabled=!s.reserve.enabled&&!s.reserve.keyConfigured;$('#reserve-description').textContent=(s.reserve.model||'Модель не настроена')+' · лимит '+s.reserve.limitMicroRub/1e6+' ₽/день. '+(s.reserve.keyConfigured?'Переключение при квоте; без автоматического повтора после возможных действий.':'Ключ не настроен.');renderReserveActivity(s.reserve);}chatFeatures?.modelBadge();renderUsage(s.usage);for(const id of ['model-control','reserve-control','assistant-status'])$('#'+id).disabled=false;$('#restart-assistant').disabled=!s.canRestart;for(const p of ['claude','codex'])$('#reauth-'+p).disabled=!s.canReauth;applyCapabilities(document,state.capabilities);$('#control-reserve').disabled=!state.capabilities.reserve||!s.reserve?.enabled&&!s.reserve?.keyConfigured;$('#restart-assistant').disabled=!state.capabilities.restart||!s.canRestart;for(const p of ['claude','codex'])$('#reauth-'+p).disabled=!state.capabilities.oauth||!s.canReauth;}
function renderUsage(usage){const v=usagePresentation(usage),b=$('#usage-summary');b.textContent=v.label;b.title=v.description;b.setAttribute('aria-label',v.label+'. '+v.description);}
function renderReserveActivity(reserve){if(state.capabilities?.reserve!==true){$('#reserve-control').hidden=true;$('#reserve-control').disabled=true;return;}const v=reservePresentation(reserve),b=$('#reserve-control');b.textContent=v.label;b.title=v.description;b.setAttribute('aria-label',v.label+'. '+v.description);b.classList.toggle('reserve-on',v.active);$('#reserve-activity').textContent=v.description;}
async function refreshControl(activityOnly=false){if(state.restarting||state.capabilities?.controls!==true)return;try{const s=await api('/api/control/settings');if(activityOnly){renderReserveActivity(s.reserve);renderUsage(s.usage);}else renderControl(s);}catch{if(!activityOnly){for(const id of ['model-control','reserve-control','assistant-status'])$('#'+id).disabled=true;$('#model-control').textContent='Настройки недоступны';}renderReserveActivity({unavailable:true});renderUsage({unavailable:true});}}
async function showStatus(){const s=await api('/api/control/status');$('#status-body').textContent=statusPresentation(s);$('#status-dialog').showModal();}
bind('#model-control',()=>chatFeatures.openModel());
let reservePage=0,reserveBusy=false,reserveCatalogState=null,reserveCatalogSeq=0,reserveSearchTimer;
bind('#reserve-control',async()=>{guardCapability('/api/control/reserve',state.capabilities);renderControl(await api('/api/control/settings'));$('#reserve-feedback').textContent='';$('#reserve-dialog').showModal();});
bind('#close-reserve',()=>$('#reserve-dialog').close());
function reservePageButtons(pending=false){$('#reserve-catalog').disabled=pending;$('#reserve-prev').disabled=pending||!reserveCatalogState||reservePage===0;$('#reserve-next').disabled=pending||!reserveCatalogState||(reservePage+1)*reserveCatalogState.pageSize>=reserveCatalogState.total||reservePage>=1000;}
async function reserveCatalog(page){const seq=++reserveCatalogSeq,query=$('#reserve-search').value.trim();reservePageButtons(true);$('#reserve-catalog-panel').hidden=false;$('#reserve-catalog-panel').setAttribute('aria-busy','true');$('#reserve-page-label').textContent='Загружаю модели…';$('#reserve-model-list').replaceChildren();try{const r=await api('/api/control/reserve/models?page='+page+'&q='+encodeURIComponent(query));if(seq!==reserveCatalogSeq||query!==$('#reserve-search').value.trim())return;reservePage=r.page;reserveCatalogState=r;$('#reserve-page-label').textContent=r.total?'Найдено: '+r.total+' · страница '+(r.page+1):'Модели не найдены';$('#reserve-model-list').replaceChildren(...r.items.map(m=>{const b=document.createElement('button');b.type='button';b.className='secondary';const name=document.createElement('strong'),id=document.createElement('small');name.textContent=m.name;id.textContent=m.id;b.append(name,id);b.addEventListener('click',()=>{$('#reserve-model-id').value=m.id;$('#reserve-model-id').focus();});return b;}));}catch(e){if(seq===reserveCatalogSeq){reserveCatalogState=null;$('#reserve-page-label').textContent=message(e);}}finally{if(seq===reserveCatalogSeq){$('#reserve-catalog-panel').setAttribute('aria-busy','false');reservePageButtons();}}}
bind('#reserve-search',()=>{clearTimeout(reserveSearchTimer);++reserveCatalogSeq;reservePage=0;reserveCatalogState=null;$('#reserve-model-list').replaceChildren();$('#reserve-catalog-panel').hidden=false;$('#reserve-page-label').textContent='Поиск…';reservePageButtons(true);reserveSearchTimer=setTimeout(()=>void reserveCatalog(0),250);},'input');
bind('#reserve-catalog',()=>{clearTimeout(reserveSearchTimer);return reserveCatalog(0);});bind('#reserve-prev',()=>reserveCatalog(Math.max(0,reservePage-1)));bind('#reserve-next',()=>reserveCatalog(reservePage+1));
bind('#reserve-model-form',async e=>{e.preventDefault();if(reserveBusy)return;reserveBusy=true;$('#reserve-check').disabled=true;$('#reserve-feedback').textContent='Проверяю модель и тариф…';try{const q=await api('/api/control/reserve/model/prepare',{method:'POST',body:{model:$('#reserve-model-id').value.trim(),revision:state.controls.reserve.revision}});$('#reserve-feedback').textContent='Тариф проверен; выбор ещё не применён.';if(!await modal({title:'Заменить резервную модель?',description:'Модель: '+q.model+' → '+q.canonical+'. Вход: '+q.inputMicroPerToken+' ₽/1 млн токенов; выход: '+q.outputMicroPerToken+' ₽/1 млн токенов. Контекст до '+q.maxInput+', ответ до '+q.maxOutput+' токенов. Лимит '+q.limitMicroRub/1e6+' ₽ за расчётные сутки ядра: консервативная оценка, не гарантия списания. Авторезерв останется '+(q.enabled?'РАЗРЕШЁННЫМ: при лимите подписки запросы могут быть платными.':'ЗАПРЕЩЁННЫМ.')+' Подтверждение действует 2 минуты.',ok:'Применить модель'})){ await api('/api/control/reserve/model/cancel',{method:'POST',body:{token:q.token}});$('#reserve-feedback').textContent='Отменено. Настройки не менялись.';return;}renderControl(await api('/api/control/reserve/model/apply',{method:'POST',body:{token:q.token,confirmedPaid:q.enabled}}));$('#reserve-feedback').textContent='Модель сохранена. Авторезерв '+(state.controls.reserve.enabled?'разрешён.':'запрещён.');}catch(e){$('#reserve-feedback').textContent=message(e);await refreshControl();}finally{reserveBusy=false;$('#reserve-check').disabled=false;}},'submit');
bind('#close-control',()=>$('#control-dialog').close());bind('#close-status',()=>$('#status-dialog').close());bind('#assistant-status',showStatus);
async function changeSettings(patch){const buttons=$$('#control-dialog select');for(const b of buttons)b.disabled=true;try{renderControl(await api('/api/control/settings',{method:'PATCH',body:{revision:state.controls.revision,...patch}}));$('#control-feedback').textContent='Настройки сохранены';}catch(e){await refreshControl();throw e;}finally{for(const b of buttons)b.disabled=false;if(state.controls)renderControl(state.controls);}}
bind('#control-provider',()=>changeSettings({aiProvider:$('#control-provider').value}),'change');bind('#control-model',()=>changeSettings({[state.controls.aiProvider==='codex'?'codexModel':'model']:$('#control-model').value}),'change');bind('#control-effort',()=>changeSettings({[state.controls.aiProvider==='claude'?'claudeEffort':'codexReasoningEffort']:$('#control-effort').value}),'change');
bind('#control-reserve',async()=>{const enabled=$('#control-reserve').checked,s=state.controls;$('#control-reserve').checked=s.reserve.enabled;if(enabled&&!await modal({title:'Включить платный резерв?',description:'Модель '+s.reserve.model+', лимит '+s.reserve.limitMicroRub/1e6+' ₽/день. Консервативная оценка расходов — не гарантия итогового списания. Расчёт суток задаётся общим ядром. Расходы учитываются существующим резервом; неизвестные побочные действия не повторяются автоматически.',ok:'Включить резерв'}))return;$('#control-reserve').disabled=true;try{renderControl(await api('/api/control/reserve',{method:'POST',body:{enabled,revision:s.reserve.revision,confirmedPaid:enabled}}));$('#reserve-feedback').textContent=enabled?'Авторезерв включён':'Новые платные запросы выключены';}finally{await refreshControl();}},'change');
async function waitRestart(id){state.restarting=true;const controls=$$('#composer button, #composer textarea, #composer input, .assistant-controls button');const previous=controls.map(el=>[el,el.disabled]);for(const[el]of previous)el.disabled=true;notify(state.branding.agentName+' перезапускается. Ожидаю восстановления соединения…');const deadline=Date.now()+60000;while(Date.now()<deadline){await new Promise(r=>setTimeout(r,1500));try{const r=await api('/api/control/restart',{signal:AbortSignal.timeout(2000)});if(r?.id===id&&r.status==='restarted'){location.reload();return;}if(r?.id===id&&r.status==='failed'){notify('Перезапуск не выполнен. Обратись к администратору.');state.restarting=false;for(const[el,disabled]of previous)el.disabled=disabled;return;}}catch(e){if(e.code==='LOGIN_REQUIRED'){location.reload();return;}}}notify('Перезапуск пока не подтверждён. Подожди и обнови страницу; запросы не повторяются.');}
bind('#restart-assistant',async()=>{if(!await unsaved())return;const c=await api('/api/control/restart/prepare',{method:'POST',body:{}});if(!await modal({title:'Перезапустить '+state.branding.agentName+'?',description:'Будут перезапущены только службы ассистента, не сервер. Активных запросов: '+c.active+'. Работа может прерваться после уже выполненных действий. История сохранится, автоматического повтора не будет. Потребуется снова войти.',ok:'Перезапустить'}))return;const accepted=await api('/api/control/restart',{method:'POST',body:{token:c.token,force:c.active>0}});$('#control-dialog').close();await waitRestart(accepted.id);});
let reauthFlow=null,reauthProvider=null,reauthTimer=null,reauthPending=false;
const authApi=(action,body={})=>api('/api/control/reauth/'+action,{method:'POST',body});
function renderReauth(f){reauthFlow=f;const labels={starting:'Готовлю безопасный вход…',awaiting_callback:'Войди в Claude по ссылке. Ошибка localhost после Authorize ожидаема: вставь полный адрес ниже.',awaiting_device:'Войди по ссылке и введи код. Ожидаю подтверждения…',exchanging:'Подтверждаю вход. Не закрывай окно…',ready:'Вход подтверждён. Прежние данные ещё не заменены.',applied:'Подписка сохранена. Ожидается перезапуск.',succeeded:'Подписка сохранена.',failed:'Вход не завершён. Начни заново.',expired:'Время авторизации истекло. Начни заново.',cancelled:'Отменено. Прежние данные сохранены.'};$('#reauth-state').textContent=f?.error?message({code:f.error}):f?labels[f.status]||'Ожидание':'';$('#reauth-link').hidden=!f?.url;if(f?.url)$('#reauth-link').href=f.url;else $('#reauth-link').removeAttribute('href');$('#reauth-code').hidden=!f?.deviceCode;$('#reauth-code').textContent=f?.deviceCode||'';$('#reauth-submit-form').hidden=f?.status!=='awaiting_callback';$('#reauth-start').hidden=!!f&&!['failed','expired','cancelled'].includes(f.status);$('#reauth-apply').hidden=f?.status!=='ready';$('#reauth-close').textContent=f&&['starting','awaiting_callback','awaiting_device','exchanging','ready'].includes(f.status)?'Отменить':'Закрыть';$('#reauth-close').disabled=reauthPending||['applying','applied'].includes(f?.status);if(!['starting','awaiting_callback','awaiting_device','exchanging','ready'].includes(f?.status))clearTimeout(reauthTimer);}
async function pollReauth(){clearTimeout(reauthTimer);if(!reauthFlow||!$('#reauth-dialog').open)return;const id=reauthFlow.id;try{const f=await authApi('status',{id});if(!$('#reauth-dialog').open||reauthFlow?.id!==id)return;renderReauth(f);}catch(e){$('#reauth-feedback').textContent=message(e);}if($('#reauth-dialog').open&&['starting','awaiting_callback','awaiting_device','exchanging','ready'].includes(reauthFlow?.status))reauthTimer=setTimeout(pollReauth,1500);}
function openReauth(provider,flow=null){reauthProvider=provider;$('#reauth-title').textContent='Переподключить '+(provider==='codex'?'Codex':'Claude');$('#reauth-instruction').textContent=provider==='codex'?'В ChatGPT открой Настройки → Безопасность и вход и разреши вход по коду устройства для Codex. Затем нажми «Начать авторизацию».':'Нажми «Начать авторизацию», открой полученную ссылку, войди в Claude и нажми Authorize. После ошибки localhost скопируй полный адрес в защищённое поле этого окна.';$('#reauth-feedback').textContent='';$('#reauth-callback').value='';renderReauth(flow);if(!$('#reauth-dialog').open)$('#reauth-dialog').showModal();if(flow)void pollReauth();}
for(const provider of ['claude','codex'])bind('#reauth-'+provider,async()=>{const current=await authApi('current');const existing=current&&['starting','awaiting_callback','awaiting_device','exchanging','ready'].includes(current.status)?current:null;openReauth(existing?.provider||provider,existing);});
bind('#reauth-start',async()=>{reauthPending=true;$('#reauth-start').disabled=true;try{renderReauth(await authApi('start',{provider:reauthProvider}));void pollReauth();}catch(e){$('#reauth-feedback').textContent=message(e);}finally{reauthPending=false;$('#reauth-start').disabled=false;}});
bind('#reauth-submit-form',async e=>{e.preventDefault();const callback=$('#reauth-callback').value;$('#reauth-callback').value='';const button=$('#reauth-submit-form button');button.disabled=true;const id=reauthFlow.id;try{const f=await authApi('submit',{id,callback});if($('#reauth-dialog').open&&reauthFlow?.id===id)renderReauth(f);}catch(e){$('#reauth-feedback').textContent=message(e);}finally{button.disabled=false;}},'submit');
async function closeReauth(){if(reauthPending||['applying','applied'].includes(reauthFlow?.status))return;if(reauthFlow&&['starting','awaiting_callback','awaiting_device','exchanging','ready'].includes(reauthFlow.status))await authApi('cancel',{id:reauthFlow.id});clearTimeout(reauthTimer);$('#reauth-callback').value='';$('#reauth-code').textContent='';$('#reauth-link').removeAttribute('href');reauthFlow=null;$('#reauth-dialog').close();}
bind('#reauth-close',closeReauth);bind('#reauth-dialog',e=>{e.preventDefault();void closeReauth().catch(e=>notify(message(e)));},'cancel');
bind('#reauth-apply',async()=>{if(!await unsaved())return;if(!await modal({title:'Применить подписку?',description:'Новые данные входа заменят прежние у ассистента в вебе и Telegram. Перезапустятся только две его службы, не сервер. История, модель и резерв сохранятся. Потребуется повторный вход в веб.',ok:'Применить и перезапустить'}))return;reauthPending=true;$('#reauth-apply').disabled=true;try{const r=await authApi('apply',{id:reauthFlow.id});clearTimeout(reauthTimer);$('#reauth-dialog').close();$('#control-dialog').close();reauthFlow=null;if(r.accepted&&r.restart?.id)await waitRestart(r.restart.id);else notify('Подписка сохранена, но перезапуск не принят. Перезапусти ассистента через настройки.');}catch(e){$('#reauth-feedback').textContent=message(e);}finally{reauthPending=false;$('#reauth-apply').disabled=false;}});
async function boot(){showActiveEditor();const me=await api('/api/me');state.csrf=me.csrf;state.fileLimit=me.fileLimit;state.capabilities=normalizeCapabilities(me.capabilities);applyCapabilities(document,state.capabilities);$('#root-label').textContent=(me.rootDisplay||me.rootLabel)+'/';$('#workspace').hidden=false;$('#login').hidden=true;updateNotice?.start();chatFeatures?.resume();filesVisible(localStorage.getItem('agent-web-files')!=='hide');await refreshControl();await refreshFiles();const r=await refreshTopics();const saved=sessionStorage.getItem('agent-web-topic')||localStorage.getItem('agent-web-topic');const chosen=r.topics.find(t=>t.id===saved)?.id||r.activeTopic;if(chosen){state.topic=chosen;sessionStorage.setItem('agent-web-topic',chosen);await loadTopic();renderTopics();}else{state.current=null;$('#welcome').hidden=false;$('#messages').replaceChildren();}try{const current=state.controls?.canReauth?await authApi('current'):null;if(current&&['starting','awaiting_callback','awaiting_device','exchanging','ready'].includes(current.status))openReauth(current.provider,current);}catch{}try{const restart=state.capabilities.restart?await api('/api/control/restart'):null;if(['accepted','launching'].includes(restart?.status))void waitRestart(restart.id);}catch{}}
bind('#login-form',async e=>{e.preventDefault();$('#login-error').textContent='';const button=$('#login-form button[type=submit]');button.disabled=true;try{await api('/api/login',{method:'POST',body:{username:$('#username').value,password:$('#password').value}});$('#password').value='';await boot();}catch(e){$('#login-error').textContent=message(e);}finally{button.disabled=false;}},'submit');

setInterval(async()=>{if($('#workspace').hidden)return;try{await refreshTopics();await loadTopic();}catch{}await refreshControl($('#control-dialog').open||$('#reserve-dialog').open);},5000);

// One UI-only timer, not one timer per turn; terminal/logout removes or hides its nodes.
setInterval(tickProcessing,1000);
document.addEventListener('visibilitychange',tickProcessing);

// Returning to the foreground loads and acknowledges only the displayed result.
document.addEventListener('visibilitychange',()=>{if(!document.hidden&&state.topic)void loadTopic().catch(()=>{});});

chatFeatures=mountChatFeatures({api,state,$,notify,message,openGlobalSettings:async()=>{guardCapability('/api/control/settings',state.capabilities);renderControl(await api('/api/control/settings'));$('#control-dialog').showModal();},ensureTopic:async()=>{if(state.topic)return state.topic;const t=await api('/api/topics',{method:'POST',body:{title:'Новая беседа'}});topicSelectionEpoch++;state.topic=t.id;sessionStorage.setItem('agent-web-topic',t.id);await api('/api/topics/'+t.id,{method:'PATCH',body:{active:true}});await refreshTopics();await loadTopic();renderTopics();setEditorView(false);view('chat');return t.id;},onDispatched:async(turnId,topicId)=>{if(state.topic===topicId){await loadTopic();await refreshTopics();}watchTurn(turnId);}});

// Resolve non-secret installation identity before either login or workspace is shown.
updateNotice=createUpdateNotice({
 readStatus:()=>api('/api/update/status'),
 readPlan:(tag,signal)=>api('/api/update/plan',{method:'POST',body:{tag},signal}),
 root:$('#update-notice'),message:$('#update-notice-text'),button:$('#update-notice-button'),
 showPlan:plan=>modal({title:'Подготовка обновления',description:`Установлено ${plan.installedVersion}, найден ${plan.tag}. Это предварительный обзор, а не готовый план установки. Необходимые этапы: ${plan.steps.map((step,index)=>`${index+1}. ${step}`).join(' ')} Ограничения: ${plan.blockers.join(' ')} Ничего не скачано и не изменено; обновление пока недоступно.`,ok:'Понятно'}),
 showUnavailable:code=>modal({title:'План обновления недоступен',description:code==='UPDATE_PLAN_STALE'?'Сведения о выпуске изменились. Обнови страницу и проверь уведомление.':'Не удалось проверить сведения о выпуске. Ничего не скачано и не изменено.',ok:'Понятно'})
});
bind('#update-notice-button',()=>updateNotice.openPlan());
(async()=>{try{state.branding=applyBranding(document,await api('/api/branding'));await boot();}catch(e){showLogin();if(e.code!=='LOGIN_REQUIRED')$('#login-error').textContent=message(e);if(e.code==='BRANDING_UNAVAILABLE')$('#login-form button[type=submit]').disabled=true;}})();
