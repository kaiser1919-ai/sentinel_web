// Authenticated server-side browser DTO adapter. Canonical conversations remain
// in existing agent's existing process; this object owns no conversation database.
import {fail} from './util.mjs';
import {assertMessageReceipt} from '../public/pending-turn.mjs';
const displayReceipt=receipt=>{
 if(receipt.addition===undefined)return receipt;
 const {id,requestId,parentTurnId}=receipt.addition;
 return {...receipt,addition:{...(typeof id==='string'&&/^[a-zA-Z0-9_-]{1,100}$/.test(id)?{id}:{}),requestId,parentTurnId}};
};
export class SharedConversations {
 constructor(client){this.client=client;}
 async handle({method,path,session,readBody,json,res,req,auth,streams,streamOwners,resolveAttachment}){
  if(path==='/api/approvals/decide'&&method==='POST'){const body=await readBody();if(!body||Object.keys(body).some(k=>!['id','allow'].includes(k))||typeof body.allow!=='boolean')fail('INVALID_APPROVAL');json(res,200,await this.client.webApproval(body.id,body.allow));return true;}
  if(path==='/api/topics'){
   if(method==='GET'){const r=await this.client.webTopics();json(res,200,r);return true;}
   if(method==='POST'){json(res,201,await this.client.webTopics('POST',await readBody()));return true;}
  }
  const attachment=/^\/api\/attachments\/([a-zA-Z0-9_-]{1,100})$/.exec(path);
  if(attachment&&method==='GET'){const r=await this.client.webDownload(attachment[1]);if(typeof r?.base64!=='string'||typeof r?.file?.name!=='string')fail('FILE_RESPONSE_INVALID',502);const bytes=Buffer.from(r.base64,'base64');if(bytes.length!==r.file.size||bytes.length>25*1024*1024)fail('FILE_RESPONSE_INVALID',502);res.writeHead(200,{'Content-Type':'application/octet-stream','Content-Disposition':`attachment; filename*=UTF-8''${encodeURIComponent(r.file.name)}`,'Cache-Control':'no-store'});res.end(bytes);return true;}
  const topic=/^\/api\/topics\/([\w-]+)(?:\/(messages|delete-confirm|model|voice|voice-status))?$/.exec(path);
  if(topic){const [,id,action]=topic;
   if(action==='model'&&['GET','PATCH'].includes(method)){json(res,200,await this.client.webTopic(id,{method,action,body:method==='PATCH'?await readBody():undefined}));return true;}
   if(action==='voice'&&method==='POST'){const body=await readBody();if(typeof resolveAttachment!=='function')fail('VOICE_UNAVAILABLE',503);await this.client.webRegisterInput(resolveAttachment(body.attachmentId));json(res,202,await this.client.webTopic(id,{method:'POST',action,body}));return true;}
   if(action==='voice-status'&&method==='GET'){json(res,200,await this.client.webTopic(id,{action,requestId:new URL(req.url,'http://local').searchParams.get('requestId')}));return true;}
   if(action==='delete-confirm'&&method==='POST'){await readBody();json(res,200,await this.client.webTopic(id,{method:'POST',action,body:{session:session.id}}));return true;}
   if(action==='messages'&&method==='POST'){const body=await readBody();if(body.attachments!==undefined&&!Array.isArray(body.attachments))fail('INVALID_ATTACHMENTS');if((body.attachments||[]).length>20)fail('INVALID_ATTACHMENTS');for(const input of body.attachments||[]){if(typeof resolveAttachment!=='function')fail('ATTACHMENTS_NOT_READY',503);await this.client.webRegisterInput(resolveAttachment(input));}const receipt=await this.client.webTopic(id,{method:'POST',action,body});try{assertMessageReceipt({topicId:id,requestId:body?.requestId},receipt);}catch{fail('GATEWAY_WRITE_OUTCOME_UNKNOWN',503);}json(res,202,displayReceipt(receipt));return true;}
   if(!action&&['GET','PATCH','DELETE'].includes(method)){let body=method==='GET'?undefined:await readBody();if(method==='DELETE'){if(Object.keys(body).some(k=>k!=='token'))fail('INVALID_DELETE');body={token:body.token,session:session.id};}json(res,200,await this.client.webTopic(id,{method,body}));return true;}
  }
  const turn=/^\/api\/turns\/([\w-]+)(?:\/(events|stop))?$/.exec(path);
  if(turn){const [,id,action]=turn;
   if(method==='POST'&&action==='stop'){await readBody();json(res,200,await this.client.webTurn(id,true));return true;}
   if(method==='GET'&&!action){json(res,200,await this.client.webTurn(id));return true;}
   if(method==='GET'&&action==='events'){
    // Poll private core, expose UI DTO SSE. Never recreate/replay the model request.
    const first=await this.client.webTurn(id);
    const rawCursor=req.headers['last-event-id']??new URL(req.url,'http://local').searchParams.get('after')??'0';
    if(!/^\d{1,10}$/.test(rawCursor)||!Number.isSafeInteger(first.cursor)||Number(rawCursor)>first.cursor)fail('INVALID_CURSOR',400);
    let cursor=Number(rawCursor),heartbeats=0;

    res.writeHead(200,{'Content-Type':'text/event-stream','Cache-Control':'no-store','X-Accel-Buffering':'no'});res.flushHeaders();streams.add(res);streamOwners.set(res,session.id);
    let timer,working=false,closed=false;
    const close=()=>{closed=true;clearInterval(timer);streams.delete(res);streamOwners.delete(res);if(!res.writableEnded)res.end();};
    const emit=async(initial)=>{if(closed||working)return;working=true;try{if(!auth.sessions.has(session.id)||session.expires<Date.now())return close();const row=initial||await this.client.webTurn(id);if(closed)return;if(!Number.isSafeInteger(row.cursor)||row.cursor<cursor)return close();if(initial||row.cursor>cursor){cursor=row.cursor;heartbeats=0;if(!res.write(`id: ${cursor}\ndata: ${JSON.stringify(row)}\n\n`))return close();}else if(++heartbeats>=15){heartbeats=0;if(!res.write(': keepalive\n\n'))return close();}if(!['queued','running'].includes(row.status))close();}catch{close();}finally{working=false;}};
    timer=setInterval(()=>void emit(),1000);res.on('close',close);await emit(first);return true;
   }
  }
  // Do not fall back to the local Store for any shared conversation route.
  if(path.startsWith('/api/topics')||path.startsWith('/api/turns')||path.startsWith('/api/approvals'))fail('NOT_FOUND',404);
  return false;
 }
}
