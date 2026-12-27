// Persist only opaque identifiers and SHA256, never message text or credentials.
const KEY='agent-web-pending-turn',STORE='agent-web-pending-turn-v2',ID=/^[a-zA-Z0-9_-]{1,100}$/,SHA=/^[a-f0-9]{64}$/,MAX_PENDING=128;
const fail=code=>{throw Object.assign(Error(code),{code});};
const valid=r=>r&&typeof r==='object'&&!Array.isArray(r)&&typeof r.topicId==='string'&&ID.test(r.topicId)&&typeof r.requestId==='string'&&ID.test(r.requestId)&&typeof r.fingerprint==='string'&&SHA.test(r.fingerprint)&&Object.keys(r).length===3;
export function readPendings(storage){
 const raw=storage.getItem(STORE);if(raw===null)return [];
 let value;try{value=JSON.parse(raw);}catch{fail('PENDING_STORE_INVALID');}
 // Validate the complete versioned store; never mutate legacy storage here.
 const rows=valid(value)?[value]:value&&value.schema===1&&Array.isArray(value.entries)&&Object.keys(value).length===2?value.entries:null;
 if(!rows||rows.length>MAX_PENDING||rows.some(r=>!valid(r))||new Set(rows.map(r=>r.requestId)).size!==rows.length)fail('PENDING_STORE_INVALID');
 return rows;
}
export function readPending(storage){return readPendings(storage).at(-1)??null;}
function writePendings(storage,rows){if(rows.length)storage.setItem(STORE,JSON.stringify({schema:1,entries:rows}));else storage.removeItem(STORE);}
export function rememberPending(storage,{topicId,fingerprint},makeId=()=>crypto.randomUUID()){
 if(typeof topicId!=='string'||!ID.test(topicId)||typeof fingerprint!=='string'||!SHA.test(fingerprint))fail('INVALID_PENDING_TURN');
 // Never mutate or silently migrate legacy state: old pages do not honour locks.
 if(storage.getItem(KEY)!==null)fail('PENDING_LEGACY_REVIEW_REQUIRED');
 const rows=readPendings(storage),old=rows.find(r=>r.topicId===topicId&&r.fingerprint===fingerprint);
 if(old)return old;
 if(rows.length>=MAX_PENDING)fail('PENDING_STORE_FULL');
 const row={topicId,fingerprint,requestId:makeId()};
 if(!valid(row)||rows.some(r=>r.requestId===row.requestId))fail('INVALID_PENDING_TURN');
 writePendings(storage,[...rows,row]);return row;
}
export function clearPending(storage,requestId){const rows=readPendings(storage),remaining=rows.filter(r=>r.requestId!==requestId);if(rows.length!==remaining.length)writePendings(storage,remaining);}
// Cross-tab exclusion is required around the complete read/modify/write cycle.
// No silent fallback: an unsupported browser cannot safely initiate a turn.
async function withPendingLock(action,locks=globalThis.navigator?.locks){
 if(!locks||typeof locks.request!=='function')fail('PENDING_LOCK_UNAVAILABLE');
 return locks.request(KEY,action);
}
export async function clearPendingSafely(storage,requestId,locks=globalThis.navigator?.locks){
 return withPendingLock(()=>clearPending(storage,requestId),locks);
}
export async function reconcilePendingSafely(storage,topicId,confirmedIds,locks=globalThis.navigator?.locks){
 const confirmed=new Set(confirmedIds);
 return withPendingLock(()=>{
  const rows=readPendings(storage),remaining=rows.filter(r=>r.topicId!==topicId||!confirmed.has(r.requestId));
  if(rows.length!==remaining.length)writePendings(storage,remaining);
 },locks);
}
// Never clear a draft edited while the sent request was in flight.
export function draftMatchesPrepared(current,prepared){
 return !!current&&!!prepared&&typeof current.prompt==='string'&&current.topicId===prepared.topicId&&current.prompt===prepared.prompt&&Array.isArray(current.attachments)&&Array.isArray(prepared.attachments)&&current.attachments.length===prepared.attachments.length&&current.attachments.every((id,index)=>id===prepared.attachments[index]);
}
// Only a well-formed view of the selected topic can reconcile recovery IDs.
export function confirmedRequestIds(topicId,view){
 const id=x=>typeof x==='string'&&ID.test(x);
 if(!id(topicId)||!view||typeof view!=='object'||Array.isArray(view)||view.id!==topicId||!Array.isArray(view.turns)||!Array.isArray(view.messages))fail('GATEWAY_WRITE_OUTCOME_UNKNOWN');
 const turns=new Map(),confirmed=new Set(),association=new Map();
 const associate=(requestId,turnId,confirm=false)=>{const previous=association.get(requestId);if(previous!==undefined&&previous!==turnId)fail('GATEWAY_WRITE_OUTCOME_UNKNOWN');association.set(requestId,turnId);if(confirm)confirmed.add(requestId);};
 for(const turn of view.turns){
  if(!turn||typeof turn!=='object'||Array.isArray(turn)||!id(turn.id)||turn.topicId!==topicId||!id(turn.requestId)||turns.has(turn.id))fail('GATEWAY_WRITE_OUTCOME_UNKNOWN');
  turns.set(turn.id,turn.requestId);associate(turn.requestId,turn.id);
 }
 for(const message of view.messages){
  if(!message||typeof message!=='object'||Array.isArray(message))fail('GATEWAY_WRITE_OUTCOME_UNKNOWN');
  if(message.requestId!==undefined||(message.role==='user'&&message.channel==='web')){
   if(typeof message.id!=='string'||!/^[a-zA-Z0-9_-]{1,105}$/.test(message.id)||typeof message.text!=='string'||!Array.isArray(message.attachments)||message.attachments.length>20||message.attachments.some(value=>!id(value)))fail('GATEWAY_WRITE_OUTCOME_UNKNOWN');
  }
  if(message.requestId!==undefined){
   if(!id(message.requestId)||message.role!=='user'||message.channel!=='web'||!id(message.turnId)||!turns.has(message.turnId))fail('GATEWAY_WRITE_OUTCOME_UNKNOWN');
   associate(message.requestId,message.turnId,true);
  }else if(message.role==='user'&&message.channel==='web'){
   if(!id(message.turnId)||!turns.has(message.turnId))fail('GATEWAY_WRITE_OUTCOME_UNKNOWN');
   // Normal web messages carry their request ID on the linked turn, unlike
   // steering additions. A naked turn alone does not confirm web metadata.
   associate(turns.get(message.turnId),message.turnId,true);
  }
 }
 return [...confirmed];
}
// A syntactically valid 2xx response can still be unrelated or incomplete.
// Do not remove the recovery ID unless the turn or accepted steering addition
// explicitly binds it to this topic. This is not proof of completed execution.
export function assertMessageReceipt(prepared,receipt){
 const id=x=>typeof x==='string'&&ID.test(x);
 if(!prepared||!id(prepared.topicId)||!id(prepared.requestId)||!receipt||typeof receipt!=='object'||Array.isArray(receipt)||!id(receipt.id)||receipt.topicId!==prepared.topicId)fail('GATEWAY_WRITE_OUTCOME_UNKNOWN');
 if(receipt.addition!==undefined){
  const a=receipt.addition;
  if(!a||typeof a!=='object'||Array.isArray(a)||a.parentTurnId!==receipt.id||a.requestId!==prepared.requestId)fail('GATEWAY_WRITE_OUTCOME_UNKNOWN');
 }else if(receipt.requestId!==prepared.requestId)fail('GATEWAY_WRITE_OUTCOME_UNKNOWN');
 return receipt;
}
export async function messageFingerprint(value,webcrypto=crypto){const bytes=new TextEncoder().encode(value),digest=await webcrypto.subtle.digest('SHA-256',bytes);return [...new Uint8Array(digest)].map(n=>n.toString(16).padStart(2,'0')).join('');}
export async function prepareMessage(storage,input,{webcrypto=crypto,makeId,locks=globalThis.navigator?.locks}={}){
 // Capture topic/body before the asynchronous hash: a later UI selection or
 // upload must not redirect an already composed request into another topic.
 const {topicId,prompt}=input,attachments=[...input.attachments];
 if(!ID.test(topicId)||typeof prompt!=='string'||attachments.length>20||attachments.some(id=>!ID.test(id)))fail('INVALID_PENDING_TURN');
 const fingerprint=await messageFingerprint(JSON.stringify({topicId,prompt,attachments}),webcrypto);
 const pending=await withPendingLock(()=>rememberPending(storage,{topicId,fingerprint},makeId),locks);
 return Object.freeze({topicId,prompt,attachments:Object.freeze(attachments),requestId:pending.requestId});
}
