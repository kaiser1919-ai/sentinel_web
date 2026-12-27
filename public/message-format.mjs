import {Marked} from './vendor/marked-18.1.1.mjs';
// Markdown is compiled locally, then passed through the same DOM-only boundary
// as raw Telegram HTML. The compiler's output is NEVER assigned to innerHTML.
const markdown=new Marked({gfm:true,breaks:true,renderer:{
  // No remote image requests/tracking and no interactive form controls.
  image({text}){return text.replace(/[&<>\"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));},
  checkbox({checked}){return checked?'☑ ':'☐ ';}
}});
const TAGS = {b:'strong',strong:'strong',i:'em',em:'em',u:'u',ins:'u',s:'s',strike:'s',del:'s',code:'code',pre:'pre',blockquote:'blockquote',a:'a',p:'p',div:'div',span:'span',br:'br',hr:'hr',h1:'h1',h2:'h2',h3:'h3',h4:'h4',h5:'h5',h6:'h6',ul:'ul',ol:'ol',li:'li',table:'table',thead:'thead',tbody:'tbody',tfoot:'tfoot',tr:'tr',th:'th',td:'td',caption:'caption',dl:'dl',dt:'dt',dd:'dd',sub:'sub',sup:'sup',mark:'mark',small:'small',kbd:'kbd',samp:'samp',var:'var',abbr:'abbr',details:'details',summary:'summary',q:'q',time:'time',figure:'figure',figcaption:'figcaption',ruby:'ruby',rt:'rt',rp:'rp',bdi:'bdi',bdo:'bdo',wbr:'wbr',tt:'code',font:'span',center:'div','tg-spoiler':'span','tg-emoji':'span'};
const ENTITIES = {lt:'<',gt:'>',amp:'&',quot:'"',apos:"'",nbsp:'\u00a0'};
function hasMarkdown(tokens,depth=0){
  if(depth>=64)return false;
  return tokens.some(t=>!['paragraph','text','html','space'].includes(t.type)||(t.tokens&&hasMarkdown(t.tokens,depth+1)));
}
function decode(text) {
  return text.replace(/&(#x[0-9a-f]+|#\d+|lt|gt|amp|quot|apos|nbsp);/gi,(raw,key)=>{
    if(key[0]!=='#')return ENTITIES[key.toLowerCase()];
    const n=key[1].toLowerCase()==='x'?parseInt(key.slice(2),16):Number(key.slice(1));
    return n>0&&n<=0x10ffff&&!(n>=0xd800&&n<=0xdfff)?String.fromCodePoint(n):raw;
  });
}
function link(attrs) {
  // No event handlers, style, target, or arbitrary attributes are copied.
  let rest=attrs,href=null;
  while(rest.trim()){
    const match=/^\s+([\w:-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'`=<>]+)))?/.exec(rest);
    if(!match)return null;
    if(match[1].toLowerCase()==='href'){
      if(href!==null)return null;
      href=decode(match[2]??match[3]??match[4]??'');
    }
    rest=rest.slice(match[0].length);
  }
  if(!href)return null;
  if(/[\x00-\x20\x7f]/.test(href))return null;
  try {const url=new URL(href);return ['https:','http:'].includes(url.protocol)&&!url.username&&!url.password?url.href:null;}catch{return null;}
}
export function renderMessageText(container,text,{formatted=false}={}) {
  container.replaceChildren();
  container.classList?.remove('rich-markdown');
  if(!formatted){container.textContent=text;return;}
  const doc=container.ownerDocument,stack=[{name:'',node:container}];
  const append=value=>stack.at(-1).node.append(doc.createTextNode(decode(value)));
  // Bounded token/depth processing; unmatched/incomplete markup stays text.
  let html;
  try{
    const source=String(text),lexed=markdown.lexer(source),rich=hasMarkdown(lexed);
    html=rich?markdown.parser(lexed):source;
    container.classList?.toggle('rich-markdown',rich);
  }catch{container.textContent=text;return;}
  const tokens=html.split(/(<[^<>]{1,2048}>)/g);
  for(const token of tokens){
    const match=/^<(\/?)\s*([a-z][a-z0-9-]*)([^<>]*)>$/i.exec(token);
    if(!match){append(token);continue;}
    const [,closing,rawName,attrs]=match,name=rawName.toLowerCase(),top=stack.at(-1);
    if(closing){
      if(!attrs.trim()&&top.name===name)stack.pop();else append(token);
      continue;
    }
    // Code is literal, except the common <pre><code> wrapper.
    if(top.name==='code'||(top.name==='pre'&&name!=='code')){append(token);continue;}
    const tag=Object.hasOwn(TAGS,name)?TAGS[name]:null,href=name==='a'?link(attrs):null;
    if(!tag||stack.length>=64||(name==='a'&&!href)||(name==='a'&&stack.some(x=>x.name==='a'))){append(token);continue;}
    const node=doc.createElement(tag);
    // All other attributes (including class/style/events/id) are discarded.
    if(name==='ol') {const start=/^\s+start=["']?(\d{1,6})["']?\s*$/.exec(attrs);if(start)node.setAttribute('start',start[1]);}
    if(href){node.setAttribute('href',href);node.setAttribute('target','_blank');node.setAttribute('rel','noopener noreferrer');}
    top.node.append(node);if(!['br','hr','wbr'].includes(name))stack.push({name,node});
  }
}

// Trusted UI decoration AFTER sanitization. Model text cannot supply a button,
// clipboard destination or handler. Only the visible pre/code text is copied.
export function addCodeCopyButtons(container,{writeText,resetMs=2000}={}){
 const doc=container.ownerDocument;
 for(const pre of container.querySelectorAll('pre')){
  if(pre.parentElement?.classList.contains('code-block'))continue;
  const wrapper=doc.createElement('div');wrapper.className='code-block';
  const toolbar=doc.createElement('div');toolbar.className='code-toolbar';
  toolbar.setAttribute('aria-live','off');
  const button=doc.createElement('button');button.type='button';button.className='copy-code-button';button.textContent='Копировать код';
  const feedback=doc.createElement('span');feedback.className='sr-only code-copy-feedback';
  feedback.setAttribute('role','status');feedback.setAttribute('aria-live','polite');
  toolbar.append(button,feedback);pre.replaceWith(wrapper);wrapper.append(toolbar,pre);
  let busy=false,reset;
  button.onclick=async()=>{
   if(busy)return;busy=true;button.disabled=true;clearTimeout(reset);
   const source=pre.querySelector('code')||pre;
   // Never copy wrapper/toolbar text, fences or surrounding explanation.
   const text=source.textContent;
   try{
    if(writeText)await writeText(text);
    else{
     const clipboard=doc.defaultView?.navigator?.clipboard;
     if(typeof clipboard?.writeText!=='function')throw Error('CLIPBOARD_UNAVAILABLE');
     await clipboard.writeText(text);
    }
    button.textContent='Скопировано';feedback.textContent='Код скопирован';
    reset=setTimeout(()=>{button.textContent='Копировать код';feedback.textContent='';},resetMs);
   }catch{
    // Do not fake success on denied permission. Select only code for manual copy.
    try{const range=doc.createRange();range.selectNodeContents(source);const selection=doc.defaultView?.getSelection();selection?.removeAllRanges();selection?.addRange(range);}catch{}
    button.textContent='Скопировать вручную';feedback.textContent='Автоматическое копирование недоступно. Выделенный код можно скопировать вручную.';
   }finally{busy=false;button.disabled=false;}
  };
 }
}
