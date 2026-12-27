import {startProduction} from './production.mjs';
try{await startProduction();console.log('Agent web interface ready on private loopback.');}
catch(error){
 if(error?.code==='FILE_GRANT_REAUTH_REQUIRED')console.error('AGENT_WEB_START_FAILED: FILE_GRANT_REAUTH_REQUIRED. Старые разрешения папок требуют повторного согласования; настройки не изменены.');
 else console.error('AGENT_WEB_START_FAILED: check private configuration and Gateway compatibility.');
 process.exitCode=1;
}
