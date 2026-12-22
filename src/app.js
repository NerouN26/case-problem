'use strict';
const $=sel=>document.querySelector(sel);
const esc=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const ic=name=>`<svg class="icon" aria-hidden="true"><use href="#i${name}"></use></svg>`;
const num=value=>value==null?'—':value.toFixed(1).replace('.',',');
const plural=(n,a,b,c)=>n+' '+(n%100>=11&&n%100<=14?c:n%10===1?a:n%10>=2&&n%10<=4?b:c);
const cnt=n=>plural(n,'запись','записи','записей');
const systemsCount=n=>plural(n,'система','системы','систем');
const clientName=r=>r.source.client||'Без клиента';
const colors=['#f25a64','#f7a733','#19b69b','#929ab5'];
const groups=Engine.labels;
const groupShort=['72 часа','Месяц','Принять риск','Уточнить'];
const factorIcons=['Globe','BriefcaseBusiness','FileCode2','UsersRound'];
const unknown=['Доступ из интернета неизвестен','Критичность для бизнеса неизвестна','Нет сведений о публикации','Нет сведений о персональных данных'];
const state={view:'queue',client:'*',group:-1,page:1,per:10,q:'',limit:10,filters:{},issue:'',sort:'rank',direction:1};
const titles={queue:'Очередь устранения',compare:'Сравнение за неделю',rules:'Правила приоритета'};
const modal=$('#modal');
let db,ranked,scoped,clients,simulation,sourceName,timer;
function toast(msg){
  clearTimeout(timer);
  $('#toast').textContent=msg; $('#toast').hidden=false;
  timer=setTimeout(()=>$('#toast').hidden=true,3600);
}
function download(name,contents){
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([contents],{type:'text/csv;charset=utf-8'}));
  a.download=name; document.body.append(a); a.click(); a.remove();
  setTimeout(()=>URL.revokeObjectURL(a.href),2500);
}
function opt(value,label,isSelected=false){
  return `<option value="${esc(value)}"${isSelected?' selected':''}>${esc(label)}</option>`;
}
function resetFilters(){
  Object.assign(state,{page:1,group:-1,q:'',filters:{},issue:'',sort:'rank',direction:1});
}
function load(data,name,keepView=false){
  const evaluated=Engine.rank(data.scan,data.systems);
  const selected=keepView && state.client!=='*'?clients[+state.client]:null;
  const searchFocus=document.activeElement===$('#search') && !!$('#search');
  const caret=searchFocus?[$('#search').selectionStart,$('#search').selectionEnd]:null;
  const active=modal.open && modal.dataset.rowIndex!==undefined?scoped.find(r=>r.idx===+modal.dataset.rowIndex):null;
  db=data; ranked=evaluated; sourceName=name;
  clients=[...new Set(ranked.map(r=>r.source.client))].sort((a,b)=>a.localeCompare(b,'ru'));
  $('#client').innerHTML=opt('*','Все клиенты')+clients.map((client,i)=>opt(i,client||'Без клиента')).join('');
  if(!keepView){
    state.view='queue';state.client='*';state.limit=10;resetFilters();
  }else if(selected!==null){
    const index=clients.indexOf(selected);
    state.client=index<0?'*':String(index);
    if(index<0)resetFilters();
  }
  $('#client').value=state.client;
  $('.pagehead').hidden=false;
  $('#mode').innerHTML=ic('Database')+esc(name);
  render();
  if(caret && $('#search')){
    $('#search').focus({preventScroll:true});
    $('#search').setSelectionRange(...caret);
  }
  if(active){
    const same=scoped.filter(r=>r.key===active.key && r.source.vuln_id===active.source.vuln_id && r.source.service===active.source.service);
    if(same.length===1 && active.source.vuln_id && active.source.system_id){
      const top=modal.scrollTop;detail(same[0].idx);modal.scrollTop=top;
    }else modal.close();
  }
}
function render(){
  scoped=ranked.filter(r=>state.client==='*'||r.source.client===clients[+state.client]).map((r,index)=>({...r,rank:r.group===3?null:index+1}));
  simulation=Engine.simulate(scoped,state.limit);
  document.querySelectorAll('nav button').forEach(b=>b.setAttribute('aria-current',b.dataset.view===state.view?'page':'false'));
  $('#page-title').textContent=titles[state.view];
  $('#export').hidden=state.view==='rules';
  $('#export').innerHTML=ic('Download')+(state.view==='compare'?'Планы в CSV':'Экспорт CSV');
  $('#export').disabled=state.view==='compare'&&!simulation.modern.selected.length&&!simulation.old.selected.length;
  $('#export').title=state.view==='compare'?'Скачать оба плана на неделю':'';
  const nClients=new Set(scoped.map(r=>r.source.client).filter(Boolean)).size;
  const nSystems=new Set(scoped.filter(r=>r.source.system_id&&r.source.client).map(r=>r.key)).size;
  $('#foot').textContent=[sourceName,cnt(scoped.length),systemsCount(nSystems),plural(nClients,'клиент','клиента','клиентов')].join('  ·  ');
  if(state.view==='queue') queueView();
  if(state.view==='compare') comparisonView();
  if(state.view==='rules') rulesView();
}
function wave(){
  let lines='';
  for(let i=0;i<42;i++){
    const t=i/41;
    lines+=`<path d="M 0 ${194+t*110} C 156 ${190+t*210}, 180 ${70+t*175}, 320 ${145+t*72} S 510 ${130-t*175}, 640 ${10+t*180}" opacity="${.48+.38*Math.cos(4*t)}"/>`;
  }
  return `<svg class="wave" viewBox="0 0 600 240" preserveAspectRatio="none" fill="none" aria-hidden="true"><defs><linearGradient id="lines"><stop stop-color="#557dff" stop-opacity="0"/><stop offset=".48" stop-color="#608bff" stop-opacity=".5"/><stop offset=".73" stop-color="#94b7ff"/><stop offset="1" stop-color="#52d5ff"/></linearGradient></defs><g stroke="url(#lines)" stroke-width=".92">${lines}</g></svg>`;
}
function badge(group){
  const label=['72 часа','Месяц','Принять риск','Уточнить'][group];
  return `<span class="badge g${group}"><i></i>${label}</span>`;
}
function chart(counts){
  let offset=0;
  const n=counts.filter(x=>x).length;
  return `<div class="donut"><svg viewBox="0 0 200 200" role="img" aria-label="Распределение записей по приоритету">
    ${counts.map((count,i)=>{
      const part=count*100/scoped.length, gap=n>1?Math.min(part*.25,.75):0;
      const arc=part?`<circle cx="100" cy="100" r="87" fill="none" stroke="${colors[i]}" stroke-width="23" transform="rotate(-90 100 100)" pathLength="100" stroke-dasharray="${part-gap} ${100-part+gap}" stroke-dashoffset="${-offset-gap/2}" data-group="${i}"><title>${groups[i]} · ${count}</title></circle>`:'';
      offset+=part;return arc;
    }).join('')}</svg>
    <div><b>${scoped.length}</b>${cnt(scoped.length).split(' ')[1]}</div></div>`;
}
function queueView(){
  const counts=groups.map((_,g)=>scoped.filter(r=>r.group===g).length);
  const sim=Engine.simulate(scoped,10);
  const pct=sim.before?Math.round(sim.modern.out/sim.before*100):0;
  const size=sim.modern.selected.length;
  $('#body').innerHTML=`<section class="summary">
   <div class="card distribution">
    ${chart(counts)}
    <div class="legend">
    ${groups.map((label,i)=>`<button data-group="${i}" class="legendrow g${i}" title="Показать в таблице"><i></i><span>${label}</span><b>${counts[i]}</b><span>${num(counts[i]*100/scoped.length)}%</span></button>`).join('')}
    </div>
   </div>
   <div class="prediction">${wave()}
    <div class="predtitle">${ic('TrendingDown')} ${size===10?'Первые 10 исправлений':'Прогноз на неделю · '+plural(size,'исправление','исправления','исправлений')}</div>
    ${counts[3]===scoped.length?`<h2 class="space">Нет оценённых записей</h2>
    <p>Для прогноза нужны данные сканера и паспортов.</p>
    <button class="btn" data-group="3">Что уточнить ${ic('ArrowRight')}</button>`:`
    <div class="big">${sim.before} ${ic('MoveRight')} ${sim.modern.after} ${pct?`<small>−${pct}%</small>`:''}</div>
    <p>Критичные системы с доступом из интернета<br>в группе «72 часа»</p>
    <button class="btn" data-action="ten">Сравнить за неделю ${ic('ArrowRight')}</button>`}
   </div>
  </section>
  <section class="card listing">
   <div class="toolbar">
    <div class="tabs" aria-label="Группа приоритета">
    ${['Все',...groupShort].map((label,i)=>`<button data-group="${i-1}">${label} <small>${i?counts[i-1]:scoped.length}</small></button>`).join('')}
    </div>
    <div class="searchtools"><label class="search">${ic('Search')}<input type="search" id="search" placeholder="Поиск по ID, системе…" aria-label="Поиск" value="${esc(state.q)}"></label>
    <button id="filters" class="btn square" title="Фильтры" aria-label="Фильтры" data-action="filters">${ic('SlidersHorizontal')}</button></div>
   </div>
    <div id="issues" hidden></div>
    <div id="results"></div>
  </section>`;
  $('#search').oninput=e=>{state.q=e.target.value;state.page=1;table();};
  table();
}
function applyFilters(ignoreIssue=false){
  const q=state.q.trim().toLowerCase();
  const matches=scoped.filter(r=>{
    if(state.group!==-1&&r.group!==state.group)return false;
    if(!ignoreIssue && state.issue && !r.reasons.includes(state.issue))return false;
    for(const [key,value] of Object.entries(state.filters)){
      if(key==='system' ? r.key!==value : String(r.flags[key]??null)!==value) return false;
    }
    if(/^№\s*\d+$/.test(q))return r.idx+1===Number(q.slice(1).trim());
    return !q||[...Object.values(r.source),...Object.values(r.passport??{}),r.explanation].join(' ').toLowerCase().includes(q);
  });
  const key=state.sort;
  return matches.sort((a,b)=>{
    if((a.group===3)!==(b.group===3))return a.group===3?1:-1;
    return a[key]==null&&b[key]==null?0:a[key]==null?1:b[key]==null?-1:(a[key]-b[key])*state.direction;
  });
}
function pageRows(rows){
  let pending=false;
  return rows.map(r=>{
    let heading='';
    if(!pending&&r.group===3){
      pending=true;
      heading='<tr class="pending"><td colspan="8">Требуют уточнения · вне очереди исправлений</td></tr>';
    }
    return heading+rowHtml(r);
  }).join('');
}
function factors(r){
  if(r.group===3) return `<div class="reason">${esc(r.reasons.join(' · '))}</div>`;
  return `<div class="factors">${Engine.weights.map(([key,,yes,no],i)=>{
    const v=r.flags[key], label=v===null?unknown[i]:v?yes:no;
    return `<span class="f${i} ${v?'yes':''}" aria-label="${label}" title="${label}">${v===null?'?':ic(factorIcons[i])}</span>`;
  }).join('')}</div>`;
}
function rowHtml(r){
  const s=r.source;
  return `<tr data-row="${r.idx}">
    <td class="position">${r.rank??'—'}</td>
    <td><button class="rowname" aria-label="Подробности ${esc(s.vuln_id||'записи '+(r.idx+1))}">${esc(s.vuln_id||'Запись №'+(r.idx+1))}</button><span class="sub">${esc(s.service||'Сервис не указан')}</span></td>
    <td><strong>${esc(s.system_id||'Без ID')}</strong><span class="sub">${esc(clientName(r))}</span></td>
    <td class="numeric">${num(r.score)}</td>
    <td class="facts">${factors(r)}</td>
    <td class="numeric"><span class="total">${num(r.total)}</span></td>
    <td>${badge(r.group)}</td>
    <td class="openrow">${ic('ChevronRight')}</td></tr>`;
}
function sortHeader(key,text){
  const active=state.sort===key;
  return `<th aria-sort="${active?(state.direction===1?'ascending':'descending'):'none'}"><button data-sort="${key}">${text} ${ic(!active?'ChevronDown':state.direction>0?'ArrowUp':'ArrowDown')}</button></th>`;
}
function reviewPanel(){
  const box=$('#issues');
  box.hidden=state.group!==3;
  if(box.hidden)return;
  const rows=applyFilters(true), counts=new Map();
  for(const row of rows)for(const reason of row.reasons)counts.set(reason,(counts.get(reason)??0)+1);
  if(state.issue&&!counts.has(state.issue))counts.set(state.issue,0);
  box.hidden=!counts.size;
  const chip=(reason,n)=>`<button data-issue="${esc(reason)}" aria-pressed="${reason===state.issue}">${esc(reason||'Все причины')} <b>${n}</b></button>`;
  box.innerHTML=`<div class="issue-list">${chip('',rows.length)}${[...counts].sort((a,b)=>b[1]-a[1]).map(([label,n])=>chip(label,n)).join('')}</div>
    <p>${rows.some(r=>r.reasons.length>1)?'У одной записи может быть несколько причин. ':''}Откройте запись, чтобы увидеть, что проверить в исходных таблицах.</p>`;
}
function table(){
  reviewPanel();
  document.querySelectorAll('[data-group]').forEach(x=>x.setAttribute('aria-pressed',String(+x.dataset.group===state.group)));
  const list=applyFilters(),n=list.length,max=Math.max(1,Math.ceil(n/state.per));
  state.page=Math.min(state.page,max);
  const start=(state.page-1)*state.per;
  const nf=Object.keys(state.filters).length;
  $('#filters').classList.toggle('active',nf>0);
  $('#export').disabled=n===0;
  $('#export').title='Скачать выбранные записи со всех страниц ('+n+')';
  $('#export').innerHTML=ic('Download')+(state.group===3?'На уточнение в CSV':'Экспорт CSV');
  let pages='';
  for(let p=1;p<=max;p++){
    if(p===1||p===max||Math.abs(p-state.page)<=1||(state.page<4&&p<=4)||(state.page>max-3&&p>=max-3))
      pages+=`<button data-page="${p}" class="${p===state.page?'on':''}">${p}</button>`;
    else if(!pages.endsWith('</span>'))pages+='<span>…</span>';
  }
  $('#results').innerHTML=`${nf?`<div class="filterstatus"><span>Фильтров: ${nf} · Найдено: ${n}</span><button class="link" data-action="clearExtra">Снять фильтры ${ic('X')}</button></div>`:''}
   ${n?`<div class="scroll"><table class="main-table"><thead><tr>${sortHeader('rank','№')}<th>Уязвимость</th><th>Система / клиент</th>${sortHeader('score','Сканер')}<th><button data-action="why">Факторы ${ic('CircleHelp')}</button></th>${sortHeader('total','Балл')}<th>Приоритет</th><th></th></tr></thead>
    <tbody>${pageRows(list.slice(start,start+state.per))}</tbody></table></div>
    <div class="pagination"><span>${start+1}–${Math.min(start+state.per,n)} из ${n}</span>
    <div class="pages"><button aria-label="Предыдущая страница" data-page="${state.page-1}" ${state.page===1?'disabled':''}>${ic('ChevronLeft')}</button>${pages}<button aria-label="Следующая страница" data-page="${state.page+1}" ${state.page===max?'disabled':''}>${ic('ChevronRight')}</button></div>
    <label>На странице <select id="per">${[10,25,50,100].map(p=>opt(p,p,p===state.per)).join('')}</select></label></div>`:
    `<div class="empty">${ic('Search')}<h3>Записей не найдено</h3><button class="link" data-action="reset">Сбросить фильтры и поиск</button></div>`}`;
  if($('#per'))$('#per').onchange=e=>{state.per=+e.target.value;state.page=1;table();};
}
