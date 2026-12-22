const $=sel=>document.querySelector(sel);
const esc=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const ic=name=>`<svg class="icon" aria-hidden="true"><use href="#i${name}"></use></svg>`;
const num=value=>value==null?'—':value.toFixed(1).replace('.',',');
const plural=(n,a,b,c)=>n+' '+(n%100>=11&&n%100<=14?c:n%10===1?a:n%10>=2&&n%10<=4?b:c);
const cnt=n=>plural(n,'запись','записи','записей');
const systemsCount=n=>plural(n,'система','системы','систем');
const clientName=r=>r.source.client||'Без клиента';
const groups=Engine.labels;
const counter=(key,value)=>`<span class="counter" data-counter="${key}">${value}</span>`;
const groupShort=['72 часа','Месяц',groups[2],'Уточнить'];
let summaryExpanded=false;
const factorIcons=['Globe','BriefcaseBusiness','FileCode2','UsersRound'];
const unknown=['Доступ из интернета неизвестен','Критичность для продаж неизвестна','Нет сведений о публикации','Нет сведений о персональных данных'];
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
  $('#mode').innerHTML='<i></i>'+esc(name==='Учебные данные'?'Демо':name);
  const bdu=name==='БДУ ФСТЭК';
  $('#bdu-toggle').setAttribute('aria-pressed',String(bdu));
  $('#bdu-toggle span').textContent=bdu?'К своим данным':'БДУ ФСТЭК';
  $('#bdu-toggle').setAttribute('aria-label',bdu?'Вернуться к предыдущему набору данных':'БДУ ФСТЭК · открыть примеры с CVSS');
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
  Menus.close();
  Menus.bind($('#client'),'client');
  const oldNav=Motion.captureNav();
  scoped=ranked.filter(r=>state.client==='*'||r.source.client===clients[+state.client]).map((r,index)=>({...r,rank:r.group===3?null:index+1}));
  simulation=Engine.simulate(scoped,state.limit);
  document.querySelectorAll('nav button').forEach(b=>b.setAttribute('aria-current',b.dataset.view===state.view?'page':'false'));
  $('#page-title').textContent=titles[state.view];
  $('#export').hidden=state.view==='rules';
  $('#export').innerHTML=ic('Download')+(state.view==='compare'?'Планы в CSV':'Экспорт CSV');
  $('#export').disabled=state.view==='compare'&&!simulation.modern.selected.length&&!simulation.old.selected.length;
  const nClients=new Set(scoped.map(r=>r.source.client).filter(Boolean)).size;
  const nSystems=new Set(scoped.filter(r=>r.source.system_id&&r.source.client).map(r=>r.key)).size;
  $('#foot').textContent=[cnt(scoped.length),systemsCount(nSystems),plural(nClients,'клиент','клиента','клиентов')].join('  ·  ');
  if(state.view==='queue') queueView();
  if(state.view==='compare') comparisonView();
  if(state.view==='rules') rulesView();
  if(state.view!=='queue')tintBadges($('#body'));
  Motion.show(state.view,oldNav);
}
function wave(){
  let lines='';
  for(let i=0;i<42;i++){
    const t=i/41;
    lines+=`<path d="M 0 ${194+t*110} C 156 ${190+t*210}, 180 ${70+t*175}, 320 ${145+t*72} S 510 ${130-t*175}, 640 ${10+t*180}"/>`;
  }
  return `<svg class="wave" viewBox="0 0 600 240" preserveAspectRatio="none" aria-hidden="true"><defs><linearGradient id="lines"><stop/><stop offset=".48"/><stop offset=".73"/><stop offset="1"/></linearGradient></defs><g>${lines}</g></svg>`;
}
function badge(group,r){
  const label=groupShort[group];
  return `<span class="badge g${group}"${r?` data-depth="${rowDepth(r)}"`:''}><i></i>${label}</span>`;
}
function chart(counts){
  let offset=0;
  const n=counts.filter(x=>x).length;
  const point=percent=>{
    const angle=percent*Math.PI/50;
    return `${100+87*Math.sin(angle)} ${100-87*Math.cos(angle)}`;
  };
  const current=state.group<0?scoped.length:counts[state.group];
  return `<div class="donut"><svg viewBox="0 0 200 200" data-series="${counts.join(',')}" role="img" aria-label="Распределение записей по приоритету">
    ${counts.map((count,i)=>{
      const part=count*100/scoped.length, gap=n>1?Math.min(part*.25,.75):0;
      if(!part)return '';
      // Две дуги позволяют показать и полную окружность при одной группе.
      const d=`M ${point(offset+gap/2)} A 87 87 0 0 1 ${point(offset+part/2)} A 87 87 0 0 1 ${point(offset+part-gap/2)}`;
      offset+=part;
      return `<path class="g${i}" pathLength="1" d="${d}" data-group="${i}"></path>`;
    }).join('')}</svg>
    <div><b>${counter('donut',current)}</b><span class="unit">${cnt(current).split(' ')[1]}</span></div></div>`;
}
function queueView(){
  const counts=groups.map((_,g)=>scoped.filter(r=>r.group===g).length);
  const sim=Engine.simulate(scoped,10);
  const pct=sim.before?Math.round(sim.modern.out/sim.before*100):0;
  const size=sim.modern.selected.length;
  $('#body').innerHTML=`<button class="summary-toggle card" aria-controls="queue-summary" aria-expanded="${summaryExpanded}" data-action="summary">
    ${ic('ChartNoAxesColumn')} Сводка · ${cnt(scoped.length)} <span>Срочных ${counts[0]}</span>${ic('ChevronDown')}
   </button>
   <section class="summary" id="queue-summary">
   <div class="card distribution">
    ${chart(counts)}
    <div class="legend">
    ${groups.map((label,i)=>`<button data-group="${i}" class="legendrow g${i}" aria-label="${label} · ${counts[i]}"><i></i><span>${label}</span><b>${counter('group'+i,counts[i])}</b><span>${num(counts[i]*100/scoped.length)}%</span></button>`).join('')}
    </div>
   </div>
   <div class="prediction">${wave()}
    <div class="predtitle">${ic('TrendingDown')} ${size===10?'Первые 10 исправлений':'Прогноз на неделю · '+plural(size,'исправление','исправления','исправлений')}</div>
    ${counts[3]===scoped.length?`<h2 class="space">Нет оценённых записей</h2>
    <p>Все записи требуют уточнения.</p>
    <button class="btn" data-group="3">К записям ${ic('ArrowRight')}</button>`:`
    <div class="big">${counter('before',sim.before)} ${ic('MoveRight')} ${counter('after',sim.modern.after)} ${pct?`<small>−${counter('percent',pct)}%</small>`:''}</div>
    <p>Критичные для продаж системы в интернете<br> со срочными уязвимостями</p>
    <button class="btn" data-action="ten"><span>Сравнить<span class="long-label"> за неделю</span></span> ${ic('ArrowRight')}</button>`}
   </div>
  </section>
  <section class="card listing">
   <div class="toolbar">
    <div class="tabs" aria-label="Группа приоритета">
    ${['Все',...groupShort].map((label,i)=>`<button class="g${i-1}" data-group="${i-1}">${label} <small>${i?counts[i-1]:scoped.length}</small></button>`).join('')}
    </div>
    <div class="searchtools"><label class="search">${ic('Search')}<input type="search" id="search" placeholder="ID, CVE, БДУ, система" aria-label="Поиск" value="${esc(state.q)}"></label>
    <div class="mobile-sort">
      <select aria-label="Сортировка" id="mobile-sort">
        <option value="rank:1">По месту в очереди</option><option value="rank:-1">С конца очереди</option>
        <option value="score:-1">Сканер ↓</option><option value="score:1">Сканер ↑</option>
        <option value="total:-1">Итоговый балл ↓</option><option value="total:1">Итоговый балл ↑</option>
      </select>
    </div>
    <button id="filters" class="btn" data-hint="Фильтры" aria-label="Фильтры" data-action="filters">${ic('SlidersHorizontal')}<span>Фильтры</span></button></div>
   </div>
    <div id="issues" hidden></div>
    <div id="results"></div>
  </section>`;
  $('#search').oninput=e=>{state.q=e.target.value;state.page=1;table();};
  $('#mobile-sort').onchange=e=>{
    const [key,direction]=e.target.value.split(':');
    state.sort=key;state.direction=Number(direction);state.page=1;table();
  };
  table();
}
function applyFilters(ignoreIssue=false,filters=state.filters){
  const q=state.q.trim().toLowerCase().replace(/^(бду|bdu)\s*[:-]\s*(?=\d)/,'bdu:');
  const matches=scoped.filter(r=>{
    if(state.group!==-1&&r.group!==state.group)return false;
    if(!ignoreIssue && state.issue && !r.reasons.includes(state.issue))return false;
    for(const [key,value] of Object.entries(filters)){
      if(key==='system' ? r.key!==value : String(r.flags[key]??null)!==value) return false;
    }
    if(/^№\s*\d+$/.test(q))return r.idx+1===Number(q.slice(1).trim());
    return !q||[...Object.values(r.source),...Object.values(r.passport??{}),r.ref.bdu,r.ref.cve,r.ref.product,r.explanation].join(' ').toLowerCase().includes(q);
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
      heading='<tr class="pending"><td colspan="8">Требуют уточнения</td></tr>';
    }
    return heading+rowHtml(r);
  }).join('');
}
function factors(r){
  if(r.group===3) return `<div class="reason">${esc(r.reasons.join(' · '))}</div>`;
  return `<div class="factors">${Engine.weights.map(([key,,yes,no],i)=>{
    const v=r.flags[key], label=v===null?unknown[i]:v?yes:no;
    const hint=r.pairBonus && (key==='internet'||key==='published')
      ? label+' · +'+r.pairBonus+' за сочетание двух факторов' : label;
    return `<span class="f${i} ${v?'yes':''}" role="img" aria-label="${hint}" data-hint="${hint}">${v===null?'?':ic(factorIcons[i])}</span>`;
  }).join('')}</div>`;
}
// Фиксированная шкала внутри каждого диапазона, независимая от фильтров и страницы.
function rowDepth(r){
  if(r.group===3)return 0;
  const [min,max]=[[13,Engine.maxTotal],[7,12.9],[0,6.9]][r.group];
  return Math.round(100*(r.total-min)/(max-min));
}
// Цвет шкалы зависит только от итогового балла. Меняется и насыщенность заливки строки.
const palette=[
  [[225,32,49],[117,8,50]],
  [[255,226,79],[252,144,23]],
  [[181,231,69],[4,91,53]],
  [[147,157,177],[147,157,177]]
];
function tintBadges(root){
  root.querySelectorAll('[data-depth]').forEach(node=>{
    const level=Number(node.dataset.depth)/100;
    const g=palette.findIndex((_,i)=>node.classList.contains('g'+i));
    const [low,high]=palette[g];
    const rgb=low.map((v,i)=>Math.round(v+(high[i]-v)*level));
    const mix=(fraction,tone=255)=>'rgb('+rgb.map(v=>Math.round(tone+(v-tone)*fraction)).join(',')+')';
    const luminance=rgb.map(v=>v/255).map(v=>v<0.04045?v/12.92:((v+0.055)/1.055)**2.4);
    const light=luminance[0]*.2126+luminance[1]*.7152+luminance[2]*.0722;
    const alpha=g===3 ? .085:.075+.067*level;
    node.style.setProperty('--rail',mix(1));
    node.style.setProperty('--wash',mix(alpha));
    node.style.setProperty('--fade',mix(alpha*.56));
    node.style.setProperty('--over',mix(alpha+.075));
    // На пограничных зелёных оттенках выбираем текст с большим контрастом.
    const darkInk=light>.179;
    node.style.setProperty('--badge-ink',darkInk?(light<.22?'#000':'#101709'):'#fff');
    node.style.setProperty('--sheen',darkInk?'#ffffff0d':'#0000000a');
    if(!node.matches('tr'))return;
    // Оттенки для ночной палитры рассчитываются один раз вместе со строкой.
    const base=[21,30,46];
    const tone=[[255,93,112],[255,186,64],[56,211,136],[156,170,192]][g];
    const night=strength=>'rgb('+base.map((v,i)=>Math.round(v+(tone[i]-v)*strength)).join(',')+')';
    const weight=[.085+.093*level,.064+.063*level,.068+.083*level,.069][g];
    node.style.setProperty('--night-wash',night(weight));
    node.style.setProperty('--night-fade',night(weight*.55));
    node.style.setProperty('--night-over',night(weight+.067));
    node.style.setProperty('--night-rail',g===3?mix(1):'rgb('+rgb.map((v,i)=>Math.round(.5*v+.5*tone[i])).join(',')+')');
  });
}
function rowHtml(r){
  const s=r.source;
  const ids=[r.ref.cve,r.ref.bdu].filter(id=>id&&id!==String(s.vuln_id||'').toUpperCase());
  const cvss=r.ref.score===null?'':`CVSS ${r.ref.version}${r.ref.score===r.score?'':' · '+num(r.ref.score)}`;
  return `<tr data-row="${r.idx}" class="g${r.group}" data-depth="${rowDepth(r)}">
    <td class="position">${r.rank??'—'}</td>
    <td><button class="rowname" aria-label="Подробности ${esc(s.vuln_id||'записи '+(r.idx+1))}">${esc(s.vuln_id||'Запись №'+(r.idx+1))}</button>${ids.map(id=>`<span class="ref-code">${esc(id)}</span>`).join('')}<span class="sub">${esc(s.service||'Сервис не указан')}</span></td>
    <td><strong>${esc(s.system_id||'Без ID')}</strong><span class="sub">${esc(clientName(r))}</span></td>
    <td class="numeric${r.fromCVSS?' from-cvss':''}">${num(r.score)}${cvss?`<span class="ref-score">${cvss}</span>`:''}</td>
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
  box.innerHTML=`<div class="issue-list">${chip('',rows.length)}${[...counts].sort((a,b)=>b[1]-a[1]).map(([label,n])=>chip(label,n)).join('')}</div>`;
}
const filterNames={system:'Система',...Object.fromEntries(Engine.weights.map(([key,,label])=>[key,label]))};
function filterSummary(n){
  const chips=Object.entries(state.filters).map(([key,value])=>{
    const system=key==='system' ? scoped.find(r=>r.key===value) : null;
    const label=key==='system' ? (system ? system.source.system_id||'Без ID' : 'Нет в данных') :
      filterNames[key]+' · '+({true:'Да',false:'Нет',null:'Нет данных'})[value];
    return `<button type="button" class="filter-chip" data-remove="${key}" aria-label="Убрать фильтр ${esc(label)}">${esc(label)} ${ic('X')}</button>`;
  }).join('');
  return `<div class="filterstatus">${chips}<span>Найдено: ${n}</span><button class="btn danger" data-action="clearExtra">${ic('X')} Снять фильтры</button></div>`;
}
function table(){
  Menus.close();
  reviewPanel();
  document.querySelectorAll('[data-group]').forEach(x=>x.setAttribute('aria-pressed',String(+x.dataset.group===state.group)));
  const list=applyFilters(),n=list.length,max=Math.max(1,Math.ceil(n/state.per));
  state.page=Math.min(state.page,max);
  const start=(state.page-1)*state.per;
  const nf=Object.keys(state.filters).length;
  const donut=$('.donut .counter');
  const shown=state.group<0?scoped.length:scoped.filter(r=>r.group===state.group).length;
  if(Number(donut.textContent)!==shown){
    donut.textContent=shown;
    $('.donut .unit').textContent=cnt(shown).split(' ')[1];
    Motion.number(donut,'queue:donut',shown);
  }
  $('#mobile-sort').value=state.sort+':'+state.direction;
  Menus.bind($('#mobile-sort'),'sort');
  $('.mobile-sort').classList.toggle('active',state.sort!=='rank'||state.direction!==1);
  $('#filters').classList.toggle('active',nf>0);
  $('#export').disabled=n===0;
  $('#export').innerHTML=ic('Download')+(state.group===3?'На уточнение в CSV':'Экспорт CSV');
  let pages='';
  for(let p=1;p<=max;p++){
    if(p===1||p===max||Math.abs(p-state.page)<=1||(state.page<4&&p<=4)||(state.page>max-3&&p>=max-3))
      pages+=`<button data-page="${p}" class="${p===state.page?'on':''}">${p}</button>`;
    else if(!pages.endsWith('</span>'))pages+='<span>…</span>';
  }
  $('#results').innerHTML=`${nf?filterSummary(n):''}
   ${n?`<div class="scroll"><table class="main-table"><thead><tr>${sortHeader('rank','№')}<th>Уязвимость</th><th>Система / клиент</th>${sortHeader('score',scoped.some(r=>r.fromCVSS)?'Оценка':'Сканер')}<th><button data-action="why">Факторы ${ic('CircleHelp')}</button></th>${sortHeader('total','Балл')}<th>Приоритет</th><th></th></tr></thead>
    <tbody>${pageRows(list.slice(start,start+state.per))}</tbody></table></div>
    <div class="pagination"><span>${start+1}–${Math.min(start+state.per,n)} из ${n}</span>
    <div class="pages"><button aria-label="Предыдущая страница" data-page="${state.page-1}" ${state.page===1?'disabled':''}>${ic('ChevronLeft')}</button>${pages}<button aria-label="Следующая страница" data-page="${state.page+1}" ${state.page===max?'disabled':''}>${ic('ChevronRight')}</button></div>
    <div class="page-size">На странице <select id="per" aria-label="Строк на странице">${[10,25,50,100].map(p=>opt(p,p,p===state.per)).join('')}</select></div></div>`:
    `<div class="empty">${ic('Search')}<h3>Записей не найдено</h3><button class="link" data-action="reset">Сбросить фильтры и поиск</button></div>`}`;
  tintBadges($('#results'));
  if($('#per')) Menus.bind($('#per'),'per');
  if($('#per'))$('#per').onchange=e=>{state.per=+e.target.value;state.page=1;table();};
}
