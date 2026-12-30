'use strict';
const $ = id => document.getElementById(id);
const copy = {
  vi: {
    home:'Trang chủ',help:'Hướng dẫn',all:'Tất cả ghi chú',stars:'Đã đánh dấu',create:'Ghi chú mới',
    heading:'Sổ tay học tập',search:'Tìm kiếm',title:'Tiêu đề',body:'Nội dung',save:'Lưu ghi chú',
    refresh:'Xem tất cả',queryHint:'Tìm theo tiêu đề hoặc nội dung…',titleHint:'Nhập tiêu đề ghi chú',
    bodyHint:'Viết ghi chú của bạn…',empty:'Chưa có ghi chú',first:'Nhập tiêu đề rồi viết nội dung.',
    noStars:'Chưa có ghi chú được đánh dấu',markHint:'Bấm ngôi sao cạnh ghi chú để đánh dấu.',
    results:'Kết quả tìm kiếm',none:'Không tìm thấy ghi chú',retry:'Thử từ khóa khác hoặc xem tất cả ghi chú.',
    helpText:'Gõ từ khóa rồi nhấn Enter. Trang hiển thị tối đa 100 kết quả mới nhất.\n\nChọn Ghi chú mới để viết. Bấm Lưu ghi chú khi viết xong.\n\nDấu sao chỉ lưu trên trình duyệt này. Chỉ admin được xóa ghi chú.',
    account:'Đăng nhập',username:'Tên đăng nhập',password:'Mật khẩu',logout:'Đăng xuất',
    adminInfo:'Bạn có quyền xóa ghi chú. Phiên kết thúc sau 30 phút hoặc khi tải lại trang.',
    lab:'Chỉ dùng tài khoản thực hành Education WebApp. Không dùng mật khẩu của trường.',
    invalid:'Sai tên đăng nhập hoặc mật khẩu.',limited:'Thử lại sau một phút.',expired:'Vui lòng đăng nhập lại.',
    alerts:'Hoạt động gần đây',quiet:'Chưa có hoạt động trong phiên này.',close:'Đóng',
    pending:'Đang xử lý…',saved:'Đã lưu ghi chú',removed:'Đã xóa ghi chú',done:'Đã tìm kiếm',
    denied:'Yêu cầu bị từ chối',failed:'Không thể xử lý yêu cầu',offline:'Không thể kết nối. Vui lòng thử lại.',
    remove:'Xóa',confirm:'Xóa ghi chú này?',mark:'Đánh dấu',unmark:'Bỏ đánh dấu',latest:'100 mới nhất',
    fill:'Ghi chú cần có cả tiêu đề lẫn nội dung.',noInfo:'Không tải được ghi chú'
  },
  en: {
    home:'Home',help:'Help',all:'All notes',stars:'Starred',create:'New note',
    heading:'Study notebook',search:'Search',title:'Title',body:'Content',save:'Save note',
    refresh:'Show all',queryHint:'Search titles or content…',titleHint:'Enter a title',bodyHint:'Write your note…',
    empty:'No notes yet',first:'Choose New note to start writing.',
    noStars:'No starred notes',markHint:'Select the star next to a note to keep it here.',
    results:'Search results',none:'No notes found',retry:'Try another search or show all notes.',
    helpText:'Type a keyword. Press Enter to see up to 100 recent matches.\n\nChoose New note to write. Click Save note when done.\n\nStars stay in this browser. Only the admin can delete notes.',
    account:'Sign in',username:'Username',password:'Password',logout:'Sign out',
    adminInfo:'You can delete notes. This session ends after 30 minutes or on page reload.',
    lab:'Use your Education WebApp practice account. Never enter your university password.',
    invalid:'Incorrect username or password.',limited:'Try again in a minute.',expired:'Sign in again.',
    alerts:'Recent activity',quiet:'No activity in this session yet.',close:'Close',
    pending:'Working…',saved:'Note saved',removed:'Note deleted',done:'Search complete',
    denied:'Request denied',failed:'Request failed',offline:'Connection failed. Try again.',
    remove:'Delete',confirm:'Delete this note?',mark:'Star',unmark:'Unstar',latest:'latest 100',
    fill:'Fill in both fields.',noInfo:'Notes could not be loaded'
  }
};
function read(key, fallback) {
  try {return JSON.parse(localStorage.getItem('docs.'+key)) ?? fallback;} catch {return fallback;}
}
function store(key,value){
  try {localStorage.setItem('docs.'+key,JSON.stringify(value));} catch { /* Session only. */ }
}
const initial = read('stars',[]);
const stars = new Set(Array.isArray(initial)?initial:[]);
let lang = read('lang','vi')==='en'?'en':'vi';
let busy=false, collection=[], collectionMore=false, notes=[], mode='all', more=false, loaded=false;
const historyItems=[];
let session='', expiry;
const t=key=>copy[lang][key];
function node(tag,text,cls=''){
  const e=document.createElement(tag);
  e.textContent=text;
  e.className=cls;
  return e;
}
function icon(name) {
  const ns='http://www.w3.org/2000/svg';
  const svg=document.createElementNS(ns,'svg');
  const use=document.createElementNS(ns,'use');
  use.setAttribute('href','#'+name);
  svg.setAttribute('class','ico');
  svg.setAttribute('aria-hidden','true');
  svg.append(use);
  return svg;
}
function action(name,label,fn) {
  const button=node('button','','icon');
  button.append(icon(name));
  button.title=t(label);
  button.setAttribute('aria-label',t(label));
  button.onclick=fn;
  return button;
}
function favorite(id){
  if(stars.has(id)) stars.delete(id); else stars.add(id);
  store('stars',[...stars]);
  render();
}
function compose() {
  $('title').focus({preventScroll:true});
  document.querySelector('.editor').scrollIntoView({behavior:'smooth',block:'center'});
}
function render(){
  for(const key of ['all','stars']) $(key).setAttribute('aria-pressed',mode===key);
  const rows=mode==='stars'?notes.filter(n=>stars.has(n.id)):notes;
  const count=more&&mode!=='stars'?t('latest'):rows.length;
  $('count').textContent=t(mode)+(loaded?' ('+count+')':'');
  const list=$('list');
  list.replaceChildren();
  if(!rows.length){
    const empty=node('div','','empty');
    const isAll=mode==='all';
    const state=!loaded?'noInfo':isAll?'empty':mode==='stars'?'noStars':'none';
    const msg=!loaded?'offline':isAll?'first':mode==='stars'?'markHint':'retry';
    const button=node('button',t(isAll&&loaded?'create':'refresh'));
    button.onclick=isAll&&loaded?compose:showAll;
    const art=document.createElementNS('http://www.w3.org/2000/svg','svg');
    art.setAttribute('viewBox','0 0 112 112');
    art.setAttribute('aria-hidden','true');
    art.innerHTML='<circle cx="56" cy="56" r="50" fill="#f0f4ff"/><g stroke-linejoin="round" stroke-width="2.3" stroke="#5a76cb"><rect x="23" y="27" width="48" height="62" rx="4" fill="#cddafe" transform="rotate(-12 47 58)"/><path fill="white" d="M42 18h27l16 16v53q0 4-4 4H42q-4 0-4-4V22q0-4 4-4Z"/><path fill="#d2dfff" d="M69 18v16h16Z"/><path stroke-linecap="round" d="M49 45h24M49 55h24M49 65h14"/></g><circle cx="83" cy="81" r="15" fill="#293e9d"/><path stroke="white" stroke-width="2.5" stroke-linecap="round" d="M76 81h14m-7-7v14"/>';
    empty.append(art,node('h3',t(state)),node('p',t(msg)),button);
    list.append(empty);
    return;
  }
  for(const n of rows){
    const card=node('article','');
    const head=node('div','','actions');
    const star=action('star',stars.has(n.id)?'unmark':'mark',()=>favorite(n.id));
    star.setAttribute('aria-pressed',stars.has(n.id));
    const remove=action('trash','remove',()=>{
      if(confirm(t('confirm'))) request('/api/remove',new URLSearchParams({id:n.id}));
    });
    head.append(node('h3',n.title),star);
    if(session)head.append(remove);
    card.append(head,node('p',n.body));
    list.append(card);
  }
}
function translate(){
  document.documentElement.lang=lang;
  document.querySelectorAll('[data-t]').forEach(el=>{el.textContent=t(el.dataset.t);});
  for(const id of ['vi','en']) $(id).setAttribute('aria-pressed',lang===id);
  for(const id of ['query','title','body']) $(id).placeholder=t(id+'Hint');
  for(const id of ['alerts','account','close','query']){
    const label=t(id==='query'?'search':id);
    $(id).title=label;
    $(id).setAttribute('aria-label',label);
  }
  authLabel();
  render();
}
function popup(key,body){
  $('topic').textContent=t(key);
  $('info').textContent=body;
  $('popup').showModal();
}
function announce(event,quiet){
  if(quiet&&!event.error) return;
  if(event.error) popup('alerts',t(event.key));
  historyItems.unshift({...event,time:new Date()});
  historyItems.length=Math.min(10,historyItems.length);
  $('alerts').querySelector('i').hidden=false;
}
async function request(path,data,view='all',quiet=false){
  if(busy)return;
  busy=true;
  const submitters=document.querySelectorAll('form button');
  submitters.forEach(btn=>btn.disabled=true);
  try{
    if(path==='/api/remove')data.set('session',session);
    const response=await fetch(path,data?{method:'POST',headers:{'X-WebSec':'notebook'},body:data}:{});
    const info={error:!response.ok};
    if(response.status===401){ clearSession(); openAuth('expired'); return; }
    if(!response.ok){
      announce({...info,key:response.status===403?'denied':'failed'},false);
      return;
    }
    const json=await response.json();
    let key='done';
    if(json.notes){
      notes=json.notes;
      mode=view;
      more=json.more;
      if(view!=='results'){collection=notes;collectionMore=more;}
      loaded=true;
    }else if(json.saved){
      notes=collection;
      more=collectionMore;
      notes.unshift({id:json.saved,title:data.get('title').trim(),body:data.get('body').trim()});
      if(notes.length>100){notes.pop();more=true;}
      collectionMore=more;
      mode='all';
      loaded=true;
      $('query').value='';
      $('write').reset();
      $('length').textContent='0 / 2000';
      key='saved';
    }else if(json.removed){
      const removed=Number(data.get('id'));
      notes=notes.filter(n=>n.id!==removed);
      collection=collection.filter(n=>n.id!==removed);
      stars.delete(removed);
      store('stars',[...stars]);
      key='removed';
    }
    render();
    announce({...info,key},quiet);
    if(json.saved && !window.matchMedia('(min-width:761px)').matches) $('list').scrollIntoView({block:'start'});
  }catch{
    announce({key:'offline',error:true},false);
  }finally{
    busy=false;
    submitters.forEach(btn=>btn.disabled=false);
  }
}
function showAll(){
  $('query').value='';
  request('/api/search?q=');
}
$('find').onsubmit=e=>{
  e.preventDefault();
  const params=new URLSearchParams(new FormData(e.target));
  request('/api/search?'+params,null,params.get('q')?'results':'all');
};
$('write').onsubmit=e=>{
  e.preventDefault();
  if(!$('title').value.trim()||!$('body').value.trim()){announce({key:'fill',error:true},false);return;}
  request('/api/notes',new URLSearchParams(new FormData(e.target)));
};
$('body').oninput=()=>{$('length').textContent=$('body').value.length+' / 2000';};
$('all').onclick=$('refresh').onclick=showAll;
$('home').onclick=()=>{showAll();window.scrollTo(0,0);};
$('stars').onclick=()=>{$('query').value='';request('/api/search?q=',null,'stars');};
$('create').onclick=compose;
$('help').onclick=()=>popup('help',t('helpText'));
function authLabel(){
  $('account').textContent=session?'Admin':t('account');
  $('account').title=$('account').textContent;
  $('account').setAttribute('aria-label',$('account').textContent);
}
function clearSession(){
  clearTimeout(expiry);
  session='';
  $('auth').close();
  authLabel();
  render();
}
function openAuth(message){
  $('authTitle').textContent=session?'Admin':t('account');
  $('authError').textContent=message?t(message):'';
  $('login').hidden=Boolean(session);
  $('signed').hidden=!session;
  $('auth').showModal();
  if(!session)$('username').focus();
}
$('account').onclick=()=>openAuth();
$('closeAuth').onclick=()=>$('auth').close();
$('auth').onclose=()=>{$('login').reset();};
async function authenticate(out){
  const data=out?new URLSearchParams({session}):new URLSearchParams(new FormData($('login')));
  $('password').value='';
  $('authError').textContent=t('pending');
  $('auth').querySelectorAll('button').forEach(btn=>btn.disabled=true);
  try{
    const res=await fetch(out?'/api/logout':'/api/login',{
      method:'POST',body:data,headers:{'X-WebSec':'notebook'},signal:AbortSignal.timeout(10000)
    });
    if(!res.ok){
      const status={401:'invalid',403:'denied',429:'limited'};
      $('authError').textContent=t(status[res.status]||'failed');
      return;
    }
    if(out){clearSession();return;}
    const result=await res.json();
    session=result.token;
    expiry=setTimeout(clearSession,result.ttl*1000);
    $('auth').close();
    authLabel();
    render();
  }catch{$('authError').textContent=t('offline');}
  finally{$('auth').querySelectorAll('button').forEach(btn=>btn.disabled=false);}
}
$('login').onsubmit=e=>{e.preventDefault();authenticate(false);};
$('logout').onclick=()=>authenticate(true);
window.addEventListener('pagehide',()=>{
  if(session){
    fetch('/api/logout',{method:'POST',headers:{'X-WebSec':'notebook'},body:new URLSearchParams({session}),keepalive:true}).catch(()=>{});
    clearSession();
  }
});
$('alerts').onclick=()=>{
  $('alerts').querySelector('i').hidden=true;
  const entries=historyItems.map(e=>e.time.toLocaleTimeString(lang)+'   '+t(e.key));
  popup('alerts',entries.join('\n')||t('quiet'));
};
$('close').onclick=()=>$('popup').close();
for(const id of ['vi','en']) $(id).onclick=()=>{lang=id;store('lang',lang);translate();};
translate();
request('/api/search?q=',null,'all',true);
