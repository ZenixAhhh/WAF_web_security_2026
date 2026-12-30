'use strict';
const $ = id => document.getElementById(id);
const node = (tag,text,cls='') => { const el=document.createElement(tag); el.textContent=text; el.className=cls; return el; };
let data, draft, selected, lastView, saving=false, connected=false;
const suffix = rev => rev ? rev.slice(-8) : 'unknown';
const score = rec => (rec.source==='estimate'?'~':'') + rec.score;
function tab(edit) {
  $('feed').hidden=edit;
  $('editor').hidden=!edit;
  $('traffic').classList.toggle('current',!edit);
  $('manage').classList.toggle('current',edit);
}
$('traffic').onclick=()=>tab(false);
$('manage').onclick=()=>{tab(true);loadRules();};
function filtered(){
  const q=$('filter').value.toLowerCase().trim();
  const exact=/^rule:(\d+)$/.exec(q);
  const decision=$('decision').value;
  return (data?.events||[]).filter(r=>(!decision||r.decision===decision)&&
    (exact ? r.ids.includes(Number(exact[1])) : [r.id,r.route,r.method,...r.ids].join(' ').toLowerCase().includes(q)));
}
function timestamp(item, full=false) {
  if (!item.local_time) return full && item.time ? item.time+' UTC' : '—';
  const clock=item.local_time.slice(11,19);
  const date=item.local_time.slice(0,10).split('-').reverse().join('/');
  return full ? date+' '+clock+' UTC+7' : clock;
}
function evidence(item) {
  const d=$('details');
  d.replaceChildren();
  if(!item) { d.append(node('h2','Request details'),node('p','Select a request to see the log.','hint')); return; }
  const heading=node('div','','row');
  heading.append(node('h2','Request details'),node('span',timestamp(item,true),'hint'));
  const id=node('code',item.id);
  const mode=item.mode==='Enabled'?'Blocking':'Detection only';
  const backend=item.backend?'Education WebApp responded':'No app response recorded';
  const source=item.source==='none'?'No CRS score reported':(item.source==='estimate'?'Estimated score ':'Inbound score ')+item.score;
  const meta=node('p',mode+' · '+backend+' · Policy '+suffix(item.rev),'hint');
  const facts=node('p',source+(item.threshold?' · Threshold '+item.threshold:'')+(item.field?' · '+item.field:''));
  d.append(heading,id,meta,facts);
  if(item.route==='/api/login' && item.backend) {
    const result={200:'Admin signed in',401:'Invalid credentials',429:'Too many attempts'};
    d.append(node('p',result[item.code]||'Sign-in failed'));
  }
  if(!item.messages.length) d.append(node('p','No matches logged.','hint'));
  item.messages.forEach(m=>{
    const p=node('p','');
    const family=({941:'XSS',942:'SQLi'})[Math.floor(Number(m.id)/1000)];
    p.append(node('strong',m.id+'  '+(family||'')+'  '),document.createTextNode(m.message));
    d.append(p);
  });
}
function render(){
  const list=filtered();
  const view=JSON.stringify([list,selected]);
  if(view===lastView) return;
  lastView=view;
  $('empty').hidden=!!list.length;
  $('empty').textContent=data?.events.length?'No requests match this filter.':'No requests yet.';
  $('stats').textContent=list.length+' recent · '+list.filter(r=>r.decision==='Blocked').length+' blocked';
  $('follow').textContent=selected?'Resume live':'Following latest';
  const item=selected||list[0];
  const body=$('events');
  body.replaceChildren();
  list.forEach(r=>{
    const tr=document.createElement('tr');
    tr.tabIndex=0;
    tr.classList.toggle('picked',r.id===item?.id);
    tr.onclick=()=>{ selected=r; render(); };
    tr.onkeydown=e=>{ if(e.key==='Enter') tr.click(); };
    const badge=node('td','');
    badge.append(node('span',r.decision,'badge '+r.decision));
    const time=node('td',timestamp(r));
    time.title=timestamp(r,true);
    tr.append(node('td',r.id.slice(0,8)),time,node('td',r.method+' '+r.route),node('td',r.code),badge,node('td',score(r)));
    body.append(tr);
  });
  if(!selected) body.parentNode.parentNode.scrollTop=0;
  evidence(item);
}
function follow(){selected=null;render();}
$('filter').oninput=follow;
$('decision').onchange=follow;
$('follow').onclick=follow;
$('export').onclick=()=>{
  const link=document.createElement('a');
  const payload={exportedAt:new Date().toISOString(),activePolicy:data.policy,events:filtered()};
  link.download='Education-WebApp-'+Date.now()+'.json';
  link.href=URL.createObjectURL(new Blob([JSON.stringify(payload,null,2)],{type:'application/json'}));
  link.click();
  setTimeout(()=>URL.revokeObjectURL(link.href),1000);
};
function ruleEditor() {
  $('rules').replaceChildren();
  for(const rule of draft.rules){
    const row=node('div','','rule');
    row.append(node('span',rule.id,'mono'));
    function select(key,choices){
      const sel=node('select','');
      sel.setAttribute('aria-label',key+' '+rule.id);
      for(const [value,label] of Object.entries(choices)) sel.add(new Option(label,value));
      sel.value=rule[key];
      sel.onchange=()=>{rule[key]=sel.value;};
      return sel;
    }
    const word=node('input','');
    word.setAttribute('aria-label','Word '+rule.id);
    word.placeholder='Word';
    word.value=rule.word;
    word.maxLength=40;
    word.oninput=()=>{rule.word=word.value.trim().toLowerCase();};
    const remove=node('button','×','link');
    remove.title='Remove rule '+rule.id;
    remove.onclick=()=>{draft.rules=draft.rules.filter(r=>r!==rule);ruleEditor();};
    row.append(select('field',{q:'Search',title:'Title',body:'Text'}),word,select('action',{deny:'Deny',log:'Log'}),remove);
    $('rules').append(row);
  }
  $('add').disabled=draft.rules.length>=20;
}
function edit(p) {
  draft=structuredClone(p);
  $('mode').value=draft.mode;
  $('limit').value=draft.threshold;
  ruleEditor();
}
$('add').onclick=()=>{
  let id=1100000;
  while(draft.rules.some(r=>r.id===id)) id++;
  draft.rules.push({id,field:'q',word:'',action:'deny'});
  ruleEditor();
  $('rules').lastChild.querySelector('input').focus();
};
$('reset').onclick=()=>{edit(data.policy);$('feedback').textContent='Active version loaded.';};
$('apply').onclick=async()=>{
  if(saving||!draft) return;
  saving=true;
  $('editor').inert=true;
  const msg=$('feedback');
  msg.textContent='Applying policy…';
  try {
    const response=await fetch('/api/policy',{method:'POST',headers:{'Content-Type':'application/json','X-WebSec':'console'},
      signal:AbortSignal.timeout(16000),body:JSON.stringify({...draft,mode:$('mode').value,threshold:Number($('limit').value)})});
    const result=await response.json();
    if(!response.ok) throw Error(result.error);
    edit(result);
    await refresh();
    msg.textContent='Policy '+suffix(result.rev)+' is active.';
  } catch (e) { msg.textContent=e.message; }
  finally { saving=false; $('editor').inert=false; }
};
let sequence=0;
async function refresh(){
  const ticket=++sequence;
  try {
    const response=await fetch('/api/live',{signal:AbortSignal.timeout(5000)});
    if(!response.ok) throw Error();
    const current=await response.json();
    if(ticket!==sequence) return;
    data=current;
    connected=data.ready;
    const p=data.policy;
    if(!draft) edit(p);
    $('summary').textContent=(p.mode==='On'?'Blocking':'Detection only')+'   ·   Threshold '+p.threshold+'   ·   '+p.rules.length+' custom rule'+(p.rules.length===1?'':'s');
    $('revision').textContent='rev '+suffix(p.rev);
    $('installed').textContent=data.installed||'No local rules installed.';
    const e=data.engine;
    $('versions').textContent=[e.modsecurity,e.connector,...(e.components||[])].filter(Boolean).join('   ·   ').replaceAll('"','');
    $('health').textContent=data.ready?'Gateway online':'Gateway not confirmed';
    render();
  } catch {
    if(ticket!==sequence) return;
    connected=false;
    $('health').textContent='Offline. Showing the last update.';
  }
  $('health').className=connected?'online':'';
  $('apply').disabled=!connected;
  $('export').disabled=!data;
  $('manage').disabled=!draft;
}
async function poll(){await refresh();setTimeout(poll,document.hidden?6000:1400);}
$('manage').disabled=$('export').disabled=true;
poll();

let builtins=[];
function showRules(){
  const q=$('findRule').value.trim().toLowerCase();
  const group=$('family').value;
  const rows=builtins.filter(r=>(!group||r.family===group) &&
    [r.id,r.family,r.message].join(' ').toLowerCase().includes(q));
  $('crsCount').textContent=rows.length+' / '+builtins.length+' rules';
  $('builtins').replaceChildren();
  for(const r of rows){
    const tr=node('tr','');
    const cell=node('td','');
    const view=node('button','View logs','link');
    view.onclick=()=>{
      $('filter').value='rule:'+r.id;
      $('decision').value='';
      tab(false);
      follow();
      $('filter').focus();
    };
    cell.append(view);
    tr.append(node('td',r.id),node('td',r.family),node('td',r.phase),node('td',r.message),cell);
    $('builtins').append(tr);
  }
}
async function loadRules(){
  try {
    const res=await fetch('/api/crs');
    if(!res.ok) throw Error();
    builtins=await res.json();
    showRules();
  } catch {
    builtins=[];
    $('builtins').replaceChildren();
    $('crsCount').textContent='Gateway rule list unavailable';
  }
}
$('findRule').oninput=showRules;
$('family').onchange=showRules;
