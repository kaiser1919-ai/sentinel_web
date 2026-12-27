// Advisory-only version comparison. This module never contacts a repository,
// downloads files, changes state, or authenticates an update. A newer tag is
// not evidence that a release or artifact is trustworthy.
const STABLE=/^v?(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$/;
const fail=()=>{throw Object.assign(new Error('UPDATE_VERSION_UNSUPPORTED'),{code:'UPDATE_VERSION_UNSUPPORTED'});};
function parse(value){
 if(typeof value!=='string')fail();
 const match=STABLE.exec(value);if(!match)fail();
 return match.slice(1).map(Number);
}
export function compareStableVersions(installed, release){
 const current=parse(installed),candidate=parse(release);
 for(let i=0;i<3;i++){
  if(candidate[i]>current[i])return 'newer';
  if(candidate[i]<current[i])return 'older';
 }
 return 'same';
}

// This validates the shape of already-received, untrusted metadata only.
// Caller MUST independently pin and verify the source and artifact before any
// notification that claims authenticity, download, installation, or execution.
export function assessStableRelease(installed, metadata){
 if(!metadata||typeof metadata!=='object'||Array.isArray(metadata)||
    !Number.isSafeInteger(metadata.id)||metadata.id<=0||
    metadata.draft!==false||metadata.prerelease!==false||
    typeof metadata.published_at!=='string'||
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(metadata.published_at)||
    !Number.isFinite(Date.parse(metadata.published_at))||
    new Date(metadata.published_at).toISOString()!==metadata.published_at.slice(0,-1)+'.000Z'||
    typeof metadata.tag_name!=='string'){
  throw Object.assign(new Error('UPDATE_RELEASE_INVALID'),{code:'UPDATE_RELEASE_INVALID'});
 }
 return Object.freeze({status:compareStableVersions(installed,metadata.tag_name),tag:metadata.tag_name});
}
