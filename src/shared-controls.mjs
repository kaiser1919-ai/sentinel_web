// All settings stay in the original existing agent process. Browser session identity
// is supplied by this authenticated server, never read from browser JSON.
import {fail} from './util.mjs';
export class SharedControls {
 constructor(client){this.client=client;}
 async closeSession(session){return this.client.webControl("session/close",{method:"POST",body:{},session});}
 async handle({method,path,session,readBody,json,res,req}){
  if(!path.startsWith('/api/control/'))return false;
  const action=path.slice('/api/control/'.length),url=new URL(req.url,'http://local');
  const allowed=new Set(['settings','catalog/refresh','status','reserve','reserve/models','reserve/model/prepare','reserve/model/apply','reserve/model/cancel','restart','restart/prepare','restart/execute','reauth/start','reauth/current','reauth/status','reauth/submit','reauth/cancel','reauth/apply']);
  if(!allowed.has(action)||action==='restart/execute')fail('NOT_FOUND',404);
  const body=method==='GET'?undefined:await readBody();
  if(body&&(typeof body!=='object'||Array.isArray(body)||'session'in body))fail('INVALID_CONTROL');
  const r=await this.client.webControl(action,{method,body,session:session.id,query:action==='reserve/models'?url.search:''});
  if((action==='restart'||action==='reauth/apply')&&method==='POST'&&r?.accepted){
   // Public HTTP ACK must be flushed BEFORE contacting the restart broker.
   res.once('finish',()=>{void this.client.webControl('restart/execute',{method:'POST',body:{id:r.id},session:session.id}).catch(()=>{});});
  }
  json(res,(action==='restart'&&method==='POST')||action==='reauth/apply'?202:200,r);return true;
 }
}
