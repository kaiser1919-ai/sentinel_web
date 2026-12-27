// Detached-signature primitive for update assets. NOT a downloader, key manager,
// installer, or release-approval mechanism. Caller must supply a trusted public
// key established independently of the untrusted update source.
import {createHash,createPublicKey,verify,timingSafeEqual} from 'node:crypto';
import {compareStableVersions} from './update-version.mjs';
const PURPOSE='agent-web-release-v1',MAX_MANIFEST=4096,MAX_ASSET=256*1024*1024;
const trustedDescriptors=new WeakSet(),descriptorKeys=new WeakMap(),descriptorVersions=new WeakMap();
const fail=code=>{throw Object.assign(new Error(code),{code});};
export function verifySignedRelease({manifest,signature,publicKeyPem,installedVersion,expectedTag,highestTrustedVersion}={}){
 if(!Buffer.isBuffer(manifest)||manifest.length<1||manifest.length>MAX_MANIFEST||
    !Buffer.isBuffer(signature)||signature.length!==64||typeof publicKeyPem!=='string'||
    publicKeyPem.length>4096||!publicKeyPem.startsWith('-----BEGIN PUBLIC KEY-----\n'))fail('UPDATE_SIGNATURE_INPUT_INVALID');
 // Authenticate and parse the same private snapshot, even if the caller
 // mutates its buffers (including shared-memory backed buffers) concurrently.
 const manifestSnapshot=Buffer.from(manifest),signatureSnapshot=Buffer.from(signature);
 let key;try{key=createPublicKey(publicKeyPem);}catch{fail('UPDATE_TRUST_KEY_INVALID');}
 if(key.type!=='public'||key.asymmetricKeyType!=='ed25519')fail('UPDATE_TRUST_KEY_INVALID');
 let authenticated=false;try{authenticated=verify(null,manifestSnapshot,key,signatureSnapshot);}catch{fail('UPDATE_SIGNATURE_INVALID');}
 if(!authenticated)fail('UPDATE_SIGNATURE_INVALID');
 // Preserve a BOM as a code point so the strict JSON/canonical check rejects it.
 let value,text;try{text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(manifestSnapshot);value=JSON.parse(text);}catch{fail('UPDATE_SIGNED_MANIFEST_INVALID');}
 if(!value||typeof value!=='object'||Array.isArray(value)||value.schema!==1||value.purpose!==PURPOSE||
    typeof value.version!=='string'||typeof value.assetSha256!=='string'||!/^([a-f0-9]{64})$/.test(value.assetSha256)||
    !Number.isSafeInteger(value.assetBytes)||value.assetBytes<1||value.assetBytes>MAX_ASSET)fail('UPDATE_SIGNED_MANIFEST_INVALID');
 const canonical=JSON.stringify({schema:1,purpose:PURPOSE,version:value.version,assetSha256:value.assetSha256,assetBytes:value.assetBytes});
 if(text!==canonical)fail('UPDATE_SIGNED_MANIFEST_INVALID');
 if(typeof expectedTag!=='string'||expectedTag!==value.version)fail('UPDATE_RELEASE_TAG_MISMATCH');
 let order;try{order=compareStableVersions(installedVersion,value.version);}catch{fail('UPDATE_VERSION_UNSUPPORTED');}
 if(order!=='newer')fail('UPDATE_NOT_NEWER');
 // Watermark must be persisted independently of the untrusted release source.
 // This primitive validates it but does not itself store or protect it.
 let watermarkOrder,releaseVsWatermark;
 try{watermarkOrder=compareStableVersions(installedVersion,highestTrustedVersion);
     releaseVsWatermark=compareStableVersions(highestTrustedVersion,value.version);}
 catch{fail('UPDATE_WATERMARK_INVALID');}
 if(watermarkOrder==='older')fail('UPDATE_WATERMARK_INVALID');
 if(releaseVsWatermark==='older')fail('UPDATE_ROLLBACK_DETECTED');
 const descriptor=Object.freeze({version:value.version,assetSha256:value.assetSha256,assetBytes:value.assetBytes});
 trustedDescriptors.add(descriptor);
 descriptorKeys.set(descriptor,createHash('sha256').update(key.export({type:'spki',format:'der'})).digest('hex'));
 descriptorVersions.set(descriptor,{installedVersion,highestTrustedVersion});
 return descriptor;
}
export function verifiedDescriptorIdentity(descriptor){
 if(!descriptor||typeof descriptor!=='object'||!trustedDescriptors.has(descriptor))fail('UPDATE_UNVERIFIED_DESCRIPTOR');
 return Object.freeze({version:descriptor.version,keyFingerprint:descriptorKeys.get(descriptor)});
}
export function verifyReleaseAsset(descriptor,bytes){
 if(!descriptor||typeof descriptor!=='object'||!trustedDescriptors.has(descriptor))fail('UPDATE_UNVERIFIED_DESCRIPTOR');
 if(!Buffer.isBuffer(bytes)||bytes.length!==descriptor.assetBytes)fail('UPDATE_ASSET_MISMATCH');
 const actual=createHash('sha256').update(bytes).digest(),expected=Buffer.from(descriptor.assetSha256,'hex');
 if(!timingSafeEqual(actual,expected))fail('UPDATE_ASSET_MISMATCH');
 return true;
}

// Non-executable draft only. It deliberately cannot grant approval or bypass
// missing host admission, backup, artifact delivery, and release-source gates.
export function draftSignedReleasePlan({descriptor,installedVersion,currentReleaseSha256}={}){
 if(!descriptor||typeof descriptor!=='object'||!trustedDescriptors.has(descriptor))fail('UPDATE_UNVERIFIED_DESCRIPTOR');
 if(typeof currentReleaseSha256!=='string'||!/^([a-f0-9]{64})$/.test(currentReleaseSha256))fail('UPDATE_CURRENT_RELEASE_INVALID');
 let order;try{order=compareStableVersions(installedVersion,descriptor.version);}catch{fail('UPDATE_VERSION_UNSUPPORTED');}
 if(order!=='newer')fail('UPDATE_NOT_NEWER');
 const draft={schema:1,kind:'non-executable-update-draft',installedVersion,currentReleaseSha256,
  proposedVersion:descriptor.version,assetSha256:descriptor.assetSha256,assetBytes:descriptor.assetBytes,
  assetContentVerified:false,applicable:false,requiresOwnerConfirmation:true,
  blockers:['TRUSTED_SOURCE_NOT_CONFIGURED','SAFE_CUTOVER_UNAVAILABLE','BACKUP_AND_RECOVERY_UNAVAILABLE']};
 return sealDraft(draft);
}

function sealDraft(draft){
 const digest=createHash('sha256').update(JSON.stringify(draft),'utf8').digest('hex');
 return Object.freeze({...draft,blockers:Object.freeze([...draft.blockers]),draftSha256:digest});
}

// Verify the bytes actually observed from a local source without retaining the
// archive in memory. This is not a trusted file handle for later application:
// any consumer must authenticate the bytes again at its own use boundary.
export function draftLocalAssetPlan({descriptor,installedVersion,currentReleaseSha256,assetChunks}={}){
 const {draftSha256:_oldDigest,...draft}=draftSignedReleasePlan({descriptor,installedVersion,currentReleaseSha256});
 const verified=descriptorVersions.get(descriptor);
 if(installedVersion!==verified.installedVersion)fail('UPDATE_CURRENT_RELEASE_INVALID');
 if(!assetChunks||typeof assetChunks[Symbol.iterator]!=='function')fail('UPDATE_ASSET_INPUT_INVALID');
 const hash=createHash('sha256');let size=0;
 for(const chunk of assetChunks){
  if(!Buffer.isBuffer(chunk)||chunk.length===0||chunk.length>descriptor.assetBytes-size)fail('UPDATE_ASSET_MISMATCH');
  hash.update(chunk);size+=chunk.length;
 }
 if(size!==descriptor.assetBytes||!timingSafeEqual(hash.digest(),Buffer.from(descriptor.assetSha256,'hex')))fail('UPDATE_ASSET_MISMATCH');
 return sealDraft({...draft,assetContentVerified:true,
  keyFingerprint:verifiedDescriptorIdentity(descriptor).keyFingerprint,
  highestTrustedVersion:verified.highestTrustedVersion});
}
