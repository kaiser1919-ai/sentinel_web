// Advisory only. A release check is not verification or permission to install.
const DAY=24*60*60*1000;
const TAG=/^v?(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$/;
export function createUpdateNotice({readStatus,readPlan,root,message,button,showPlan,showUnavailable,schedule=setInterval,cancel=clearInterval}){
 let timer=null,epoch=0,sequence=0,tag=null,pendingPlan=null;
 const canPlan=typeof readPlan==='function'&&typeof showPlan==='function';
 function renderAction(){button.disabled=!tag||!canPlan||pendingPlan!==null;button.setAttribute?.('aria-busy',String(pendingPlan!==null));}
 function setTag(next){if(tag!==next){tag=next;pendingPlan?.controller.abort();pendingPlan=null;}renderAction();}
 function clear(){setTag(null);root.hidden=true;message.textContent='';}
 async function refresh(){
  const current=epoch,request=++sequence;
  try{
   const result=await readStatus();if(current!==epoch||request!==sequence)return;
   if(result?.state!=='newer'||typeof result.tag!=='string'||!TAG.test(result.tag)){clear();return;}
   setTag(result.tag);
   message.textContent=`Найден релиз ${result.tag}. Подлинность и безопасная установка пока не подтверждены.`;
   root.hidden=false;
  }catch{if(current===epoch&&request===sequence)clear();}
 }
 function start(){
  if(timer!==null)return;
  epoch++;void refresh();timer=schedule(()=>void refresh(),DAY);
 }
 function stop(){epoch++;if(timer!==null){cancel(timer);timer=null;}clear();}
 async function openPlan(){
  if(timer===null||!tag||!canPlan||pendingPlan!==null)return;
  const request={epoch,tag,controller:new AbortController()};pendingPlan=request;renderAction();
  const current=()=>epoch===request.epoch&&tag===request.tag&&pendingPlan===request;
  const validLines=items=>Array.isArray(items)&&items.length>0&&items.length<=10&&items.every(x=>typeof x==='string'&&x.length>0&&x.length<=400);
  try{
   const plan=await readPlan(request.tag,request.controller.signal);
   if(!current())return;
   if(plan?.kind!=='update-preflight'||plan.tag!==request.tag||plan.executable!==false||
      typeof plan.installedVersion!=='string'||!TAG.test(plan.installedVersion)||!validLines(plan.steps)||!validLines(plan.blockers))throw Error('UPDATE_PLAN_INVALID');
   return showPlan(plan);
  }catch(error){if(current())return showUnavailable?.(error?.code);}
  finally{if(pendingPlan===request){pendingPlan=null;renderAction();}}
 }
 return Object.freeze({start,stop,openPlan});
}
