import { scryptSync, randomBytes, timingSafeEqual } from 'node:crypto';
import { hash, fail } from './util.mjs';
export function passwordRecord(username,password){
  if(typeof username!=='string'||!username.trim()||username.length>100||typeof password!=='string'||password.length<12||password.length>1024)fail('PASSWORD_MINIMUM_12_CHARACTERS');
  const salt=randomBytes(24).toString('hex');return {username,salt,hash:scryptSync(password,salt,64).toString('hex')};
}
export class Auth {
  constructor(record,{secure=true,insecureHttp=false}={}){if(typeof record?.username!=='string'||!record.username.trim()||record.username.length>100||typeof record.salt!=='string'||!/^[a-f0-9]{48}$/.test(record.salt)||typeof record.hash!=='string'||!/^[a-f0-9]{128}$/.test(record.hash))fail('AUTH_NOT_CONFIGURED',503);this.record=record;this.secure=secure;this.cookieName=insecureHttp?'agent_web_insecure':'agent_web';this.sessions=new Map();this.attempts=[];}
  login(username,password){
    const now=Date.now();this.attempts=this.attempts.filter(t=>now-t<600000);
    if(this.attempts.length>=10)fail('LOGIN_RATE_LIMIT',429);this.attempts.push(now);
    if(typeof password!=='string'||password.length>1024)fail('LOGIN_FAILED',401);
    const candidate=scryptSync(password,this.record.salt,64);
    if(!timingSafeEqual(candidate,Buffer.from(this.record.hash,'hex'))||username!==this.record.username)fail('LOGIN_FAILED',401);
    const token=randomBytes(32).toString('hex'),csrf=randomBytes(32).toString('hex');
    for(const [key,s]of this.sessions)if(s.expires<now)this.sessions.delete(key);
    if(this.sessions.size>=30)this.sessions.delete(this.sessions.keys().next().value);
    const session={id:hash(token),csrf,username,expires:now+12*3600000};this.sessions.set(session.id,session);
    return {session,cookie:`${this.cookieName}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200${this.secure?'; Secure':''}`};
  }
  get(req){const prefix=this.cookieName+'=';const token=(req.headers.cookie||'').split(';').map(s=>s.trim()).find(s=>s.startsWith(prefix))?.slice(prefix.length);const s=token&&this.sessions.get(hash(token));if(!s||s.expires<Date.now())fail('LOGIN_REQUIRED',401);return s;}
  verify(req,session){if(req.headers['x-csrf-token']!==session.csrf)fail('CSRF_REJECTED',403);}
  logoutOthers(session){
    if(this.sessions.get(session.id)!==session||session.expires<=Date.now())fail('LOGIN_REQUIRED',401);
    const revoked=[];for(const [id,s]of this.sessions)if(id!==session.id){this.sessions.delete(id);revoked.push({id,active:s.expires>Date.now()});}
    return revoked;
  }
  logout(session){this.sessions.delete(session.id);return `${this.cookieName}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${this.secure?'; Secure':''}`;}
}
