// In-memory only: owner file buffers (including secrets) never enter browser storage.
export const CHAT_TAB=Symbol('chat');
// Reversible ASCII rendering: no bidi controls, lone surrogates, or ambiguity
// between a literal backslash and the escape used for a non-ASCII code unit.
export function protectedPathDisplay(path){return path.replace(/[^\x20-\x7e]|\\/g,c=>c==='\\'?'\\\\':'\\u'+c.charCodeAt(0).toString(16).padStart(4,'0'));}
export class EditorTabs {
 constructor(){this.files=new Map();this.chatOpen=true;this.active=CHAT_TAB;this.sequence=0;}
 get editor(){return this.active===CHAT_TAB||this.active===null?null:this.files.get(this.active)||null;}
 keys(){return [...(this.chatOpen?[CHAT_TAB]:[]),...this.files.keys()];}
 open(path,name,text,version,readOnly=false){
  if(!this.files.has(path))this.files.set(path,{path,name,text,savedText:text,version,readOnly:readOnly===true,dirty:false,saving:false,scrollTop:0,scrollLeft:0,selectionStart:0,selectionEnd:0,selectionDirection:'none',tabId:'file-tab-'+(++this.sequence)});
  return this.files.get(path);
 }
 select(key){if(key===CHAT_TAB)this.chatOpen=true;else if(!this.files.has(key))return false;this.active=key;return true;}
 update(text,position={}){const e=this.editor;if(!e)return;Object.assign(e,position,{text,dirty:text!==e.savedText});}
 saved(entry,text,version){if(this.files.get(entry.path)!==entry)return;entry.version=version;entry.savedText=text;entry.dirty=entry.text!==text;}
 close(key=this.active){
  if(key===null)return false;const e=this.files.get(key);if(e?.saving)return false;
  const keys=this.keys(),index=keys.indexOf(key);if(index<0)return false;
  if(key===CHAT_TAB)this.chatOpen=false;else this.files.delete(key);
  if(this.active===key){const next=this.keys();this.active=next[Math.max(0,index-1)]??next[0]??null;}
  return true;
 }
 hasUnsaved(){return [...this.files.values()].some(e=>e.dirty||e.saving);}
 clear(){this.files.clear();this.chatOpen=true;this.active=CHAT_TAB;}
}
