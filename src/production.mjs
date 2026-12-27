// One web transport, one existing agent Gateway. No executor/router import here.
import {loadConfiguration} from './config.mjs';
import {GatewayClient} from './gateway-client.mjs';
import {SharedConversations} from './shared-conversations.mjs';
import {SharedControls} from './shared-controls.mjs';
import {createApp} from './server.mjs';
import {checkGithubRelease} from './update-check.mjs';
import {compareStableVersions} from './update-version.mjs';

// Public advisory source expressly chosen by the owner; not a signing trust anchor.
const OFFICIAL_UPDATE_SOURCE='kaiser1919-ai/sentinel_web';

export async function createProductionApp({home,fetchImpl=fetch,createApplication=createApp,healthIdentity,updateChecker,releaseVersion,expectedConfiguration}={}){
  const config=loadConfiguration(home);
  if(expectedConfiguration!==undefined&&(!/^[a-f0-9]{64}$/.test(expectedConfiguration)||
      config.configurationSha!==expectedConfiguration)){
    throw Object.assign(Error('MANAGED_CONFIGURATION_CHANGED'),{code:'MANAGED_CONFIGURATION_CHANGED'});
  }
  const client=new GatewayClient({base:config.connection.gatewayBase,token:config.token,fetchImpl});
  const profile=await client.probeCompatibility();
  const capabilities={...profile.features,files:config.settings.fileAccess.length>0};
  if(updateChecker===undefined&&typeof releaseVersion==='string'){
    // Unrecognised/unreleased versions do not initiate any network activity.
    try{compareStableVersions(releaseVersion,releaseVersion);
      const [owner,repository]=OFFICIAL_UPDATE_SOURCE.split('/');
      updateChecker=({signal})=>checkGithubRelease({owner,repository,installedVersion:releaseVersion,fetchImpl,signal});
    }catch{/* advisory is disabled, never a reason to start an unsafe update */}
  }
  const app=await createApplication({dataDir:config.dataDir,origin:config.connection.origin,
    development:config.connection.development,authRecord:config.authRecord,branding:config.branding,
    ...(config.connection.allowInsecureHttp===true?{allowInsecureHttp:true}:{}),
    healthIdentity,updateChecker,releaseVersion,emblemPng:config.emblemPng,fileLimit:25*1024*1024,fileAccess:config.settings.fileAccess,capabilities,
    sharedConversations:new SharedConversations(client),
    sharedControls:capabilities.controls?new SharedControls(client):null});
  return {app,connection:config.connection,capabilities};
}
export async function startProduction({home=process.env.AGENT_WEB_HOME,fetchImpl=fetch,signals=true,updateChecker,listenerFd,expectedConfiguration}={}){
  const release=process.env.AGENT_WEB_RELEASE_SHA,nonce=process.env.AGENT_WEB_HEALTH_NONCE;
  const healthIdentity=release||nonce?{release,nonce}:undefined;
  const releaseVersion=process.env.AGENT_WEB_RELEASE_VERSION;
  const {app,connection,capabilities}=await createProductionApp({home,fetchImpl,healthIdentity,updateChecker,releaseVersion,expectedConfiguration});
  try{
    if(listenerFd===undefined)await app.listen({host:'127.0.0.1',port:connection.listenPort});
    else await app.listenInherited(listenerFd);
  }catch(error){await app.close();throw error;}
  if(signals){
    let stopping=false;
    const stop=async()=>{
      if(stopping)return;stopping=true;
      try{await app.close();process.exitCode=0;}catch{process.exitCode=1;}
      finally{for(const signal of ['SIGTERM','SIGINT'])process.off(signal,stop);}
    };
    for(const signal of ['SIGTERM','SIGINT'])process.on(signal,stop);
  }
  return {app,capabilities};
}
