// Capture only. No keys, speech API, network, model calls or DOM assumptions.
export class VoiceRecorder{
 constructor({mediaDevices,Recorder,BlobImpl=Blob,onState=()=>{},onSend=async()=>{},setTimer=(...args)=>globalThis.setTimeout(...args),clearTimer=(...args)=>globalThis.clearTimeout(...args),maxMs=300000,maxBytes=25*1024*1024}){Object.assign(this,{mediaDevices,Recorder,BlobImpl,onState,onSend,setTimer,clearTimer,maxMs,maxBytes});this.phase='idle';this.epoch=0;}
 emit(phase,error=null){this.phase=phase;this.onState({phase,error,topicId:this.topicId});}
 cleanup(){this.clearTimer(this.timer);this.timer=null;for(const t of this.stream?.getTracks()||[])t.stop();this.stream=null;}
 async begin(topicId,x=0,locked=false){if(!['idle','error'].includes(this.phase))return;const epoch=++this.epoch;this.topicId=topicId;this.x=x;this.parts=[];this.blob=null;this.bytes=0;this.sendAfterStop=false;this.emit('requesting');try{
  if(!this.mediaDevices?.getUserMedia||!this.Recorder?.isTypeSupported)throw Error('VOICE_UNSUPPORTED');
  const mime=['audio/webm;codecs=opus','audio/ogg;codecs=opus','audio/mp4'].find(t=>this.Recorder.isTypeSupported(t));if(!mime)throw Error('VOICE_UNSUPPORTED');
  const stream=await this.mediaDevices.getUserMedia({audio:true});if(epoch!==this.epoch){for(const t of stream.getTracks())t.stop();return;}this.stream=stream;this.recorder=new this.Recorder(stream,{mimeType:mime});this.mime=mime;
  this.recorder.ondataavailable=e=>{if(epoch!==this.epoch||!e.data?.size)return;this.bytes+=e.data.size;if(this.bytes>this.maxBytes){this.cancel();this.emit('error','VOICE_TOO_LARGE');return;}this.parts.push(e.data);};
  this.recorder.onerror=()=>{if(epoch===this.epoch){this.cancel();this.emit('error','VOICE_RECORDING_FAILED');}};
  this.recorder.onstop=async()=>{if(epoch!==this.epoch){for(const t of stream.getTracks())t.stop();return;}this.cleanup();this.blob=new this.BlobImpl(this.parts,{type:this.mime});this.parts=[];if(!this.blob.size){this.emit('error','VOICE_EMPTY');return;}if(this.sendAfterStop)await this.send();else this.emit('ready');};
  this.recorder.start(1000);this.startedAt=Date.now();this.emit(locked?'locked':'recording');this.timer=this.setTimer(()=>this.finish(false),this.maxMs);
 }catch(e){if(epoch!==this.epoch)return;this.cleanup();this.emit('error',e?.message==='VOICE_UNSUPPORTED'?'VOICE_UNSUPPORTED':e?.name==='NotAllowedError'?'VOICE_PERMISSION_DENIED':'VOICE_RECORDING_FAILED');}}
 move(x){if(this.phase==='recording'&&this.x-x>=64)this.lock();}
 lock(){if(this.phase==='recording')this.emit('locked');}
 release(){if(this.phase==='requesting')this.cancel();else if(this.phase==='recording')this.finish(true);}
 finish(send=true){if(this.phase==='ready'){if(send)void this.send();return;}if(!['recording','locked'].includes(this.phase))return;this.sendAfterStop=send;this.emit('stopping');this.clearTimer(this.timer);try{this.recorder.stop();}catch{this.cleanup();this.emit('error','VOICE_RECORDING_FAILED');}}
 async send(){if(!this.blob?.size||this.phase==='sending')return;const epoch=this.epoch,blob=this.blob,topicId=this.topicId;this.emit('sending');try{await this.onSend({blob,topicId,isCurrent:()=>this.epoch===epoch});if(epoch===this.epoch){this.blob=null;this.emit('idle');}}catch(e){if(epoch===this.epoch){if(e?.code==='VOICE_OFFLINE')this.emit('ready');else this.emit('error','VOICE_SEND_FAILED');}}finally{if(epoch===this.epoch)this.cleanup();}}
 cancel(){++this.epoch;this.clearTimer(this.timer);const recorder=this.recorder;this.recorder=null;this.cleanup();if(recorder&&recorder.state!=='inactive')try{recorder.stop();}catch{}this.parts=[];this.blob=null;this.emit('idle');}
}
