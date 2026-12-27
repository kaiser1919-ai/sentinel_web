// Scheduling only. The injected check must be read-only, bounded and must not
// download, install or claim artifact authenticity. No timers or I/O on import.
const DAY=24*60*60*1000;
const fail=code=>Object.assign(new Error(code),{code});
export function createUpdateMonitor({check,intervalMs=DAY,timeoutMs=15000,schedule=setTimeout,cancel=clearTimeout}={}){
 if(typeof check!=='function'||!Number.isSafeInteger(intervalMs)||intervalMs<1||intervalMs>DAY||!Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>60000||typeof schedule!=='function'||typeof cancel!=='function')throw fail('UPDATE_MONITOR_CONFIG_INVALID');
 let started=false,stopped=false,timer=null,pending=null,cancelPending=null,controller=null;
 function queue(){
  if(stopped||!started)return;
  timer=schedule(async()=>{
   timer=null;
   try{await checkOnOpen();}catch{/* a failed check is not an update and must not stop future checks */}
   finally{queue();}
  },intervalMs);
  timer?.unref?.();
 }
 function start(){if(stopped)throw fail('UPDATE_MONITOR_STOPPED');if(started)return;started=true;queue();}
 function stop(){if(stopped)return;stopped=true;if(timer!==null){cancel(timer);timer=null;}controller?.abort();cancelPending?.();}
 async function checkOnOpen(){
  if(stopped)throw fail('UPDATE_MONITOR_STOPPED');
  if(!pending){
   let deadline;controller=new AbortController();const activeController=controller;
   const timed=new Promise((_,reject)=>{deadline=setTimeout(()=>{activeController.abort();reject(fail('UPDATE_CHECK_TIMEOUT'));},timeoutMs);});
   const interrupted=new Promise((_,reject)=>{cancelPending=()=>reject(fail('UPDATE_MONITOR_STOPPED'));});
   const work=Promise.race([Promise.resolve().then(()=>{if(stopped)throw fail('UPDATE_MONITOR_STOPPED');return check({signal:activeController.signal});}),timed,interrupted])
    .catch(()=>{throw fail(stopped?'UPDATE_MONITOR_STOPPED':'UPDATE_CHECK_UNAVAILABLE');});
   pending=work.finally(()=>{clearTimeout(deadline);activeController.abort();controller=null;pending=null;cancelPending=null;});
  }
  const result=await pending;if(stopped)throw fail('UPDATE_MONITOR_STOPPED');return result;
 }
 return Object.freeze({start,stop,checkOnOpen});
}
