'use strict';

// src/engine.js
// Вычисления не зависят от интерфейса и входных полей с готовым приоритетом.
const Engine = (() => {
  const scanFields = ['client','system_id','vuln_id','service','score','published','description'];
  const sysFields = ['client','system_id','purpose','internet','personal_data','critical','downtime'];
  const labels = ['До 72 часов','В течение месяца','Принять риск','Требуют уточнения'];
  const weights = [
    ['internet',3,'Доступ из интернета','Нет доступа из интернета'],
    ['critical',2,'Критична для бизнеса','Не критична для бизнеса'],
    ['published',2,'Способ эксплуатации опубликован','Нет опубликованного способа'],
    ['personal_data',1,'Есть персональные данные','Нет персональных данных']
  ];
  function fail(message){ throw new Error(message); }
  function csv(rows, fields){
    const encode = v => {
      let s = String(v ?? '');
      if (/^[\s\u0000-\u001f]*[=+@-]/.test(s)) s = "'"+s;
      return /[;"\r\n]/.test(s) ? '"'+s.replaceAll('"','""')+'"' : s;
    };
    return '\ufeff'+[fields, ...rows.map(row=>fields.map(k=>row[k]))].map(r=>r.map(encode).join(';')).join('\r\n')+'\r\n';
  }
  function parseCSV(text, kind){
    const scanner = kind==='scan';
    const which = scanner ? 'Сканер' : 'Паспорта';
    const fields = scanner ? scanFields : sysFields;
    const error = m => fail(which+' · '+m);
    // Убирать табуляцию со всего файла нельзя: она может обозначать пустое поле.
    text = text.replace(/^\uFEFF/,'').replace(/^(?:[ \t]*\r?\n)+/,'');
    if(!text.trim() || text.includes('\u0000')) error('нужен непустой текстовый CSV.');
    const directive=text.match(/^sep=([;,\t])(?:\r\n|[\n\r])/i);
    if(directive)text=text.slice(directive[0].length);
    const head = text.split(/[\r\n]/,1)[0];
    const sep = directive?.[1]??[';',',','\t'].sort((a,b)=>head.split(b).length-head.split(a).length)[0];
    let rows=[], row=[], val='', quoted=false, closed=false, keys=null;
    for(let i=0;i<=text.length;i++){
      const ch=text[i]??'\n';
      if(quoted){
        if(ch==='"' && text[i+1]==='"'){ val+='"'; i++; }
        else if(ch==='"'){quoted=false; closed=true;}
        else val+=ch;
        continue;
      }
      if(ch===sep || ch==='\n' || ch==='\r'){
        row.push(val.trim()); val=''; closed=false;
        if(ch===sep) continue;
        if(row.some(Boolean)){
          if(!keys){
            keys=row.map(k=>k.toLowerCase());
            if(scanner && !keys.includes('score') && !keys.includes('vuln_id'))
              error('нет столбцов score или vuln_id. Проверьте, что это выгрузка сканера.');
            if(!scanner && (!keys.includes('client') || !keys.includes('system_id') ||
                (!sysFields.slice(2).some(k=>keys.includes(k)) && (keys.includes('vuln_id')||keys.includes('score')))))
              error('для паспортов нужны столбцы client и system_id. Проверьте порядок файлов.');
            if(new Set(keys).size!==keys.length) error('повторяются заголовки столбцов.');
          } else {
            if(row.length!==keys.length) error('запись '+(rows.length+1)+', ожидалось полей: '+keys.length+', получено: '+row.length+'.');
            rows.push(Object.fromEntries(fields.map(k=>[k,row[keys.indexOf(k)]??''])));
          }
        }
        row=[];
      } else if(ch==='"' && !val && !closed) quoted=true;
      else if(closed && !/\s/.test(ch)) error('лишние символы после кавычек, запись '+(rows.length+1)+'.');
      else val+=ch;
    }
    if(quoted) error('не закрыты кавычки.');
    if(!keys || (scanner && !rows.length)) error('не найдены данные.');
    return rows;
  }
  function flag(raw) {
    const v=String(raw??'').trim().toLowerCase();
    if(['да','yes','true','1'].includes(v)) return true;
    if(['нет','no','false','0'].includes(v)) return false;
    return null;
  }
  const sysKey = r => JSON.stringify([r.client,r.system_id]);
  const priorityOrder=(a,b)=>a.group-b.group || (b.total??0)-(a.total??0) ||
    (a.group===3?0:b.score-a.score) || a.idx-b.idx;
  function rank(scan,systems){
    const passports = new Map();
    for(const s of systems){
      if(!s.client || !s.system_id) fail('В паспорте отсутствует клиент или system_id. Укажите оба значения.');
      if(passports.has(sysKey(s))) fail('Повтор паспорта: '+s.client+' / '+s.system_id+'.');
      passports.set(sysKey(s),s);
    }
    const seen=new Map();
    const rows=scan.map((s,idx)=>{
      const key=sysKey(s), passport=passports.get(key);
      const reasons=[];
      const raw=String(s.score??'').trim().replace(',','.');
      const score=/^\d+(?:\.\d)?$/.test(raw) && +raw<=10 ? +raw : null;
      if(!s.client) reasons.push('Не указан клиент');
      if(!s.system_id) reasons.push('Нет ID системы');
      if(!s.vuln_id) reasons.push('Нет ID уязвимости');
      if(!s.service) reasons.push('Не указан сервис');
      if(score===null) reasons.push(raw?'Некорректная оценка сканера':'Нет оценки сканера');
      const flags={published:flag(s.published)};
      if(!passport){
        if(s.client && s.system_id)reasons.push('Нет паспорта системы');
      }
      else {
        flags.internet=flag(passport.internet);
        flags.personal_data=flag(passport.personal_data);
        flags.critical=flag(passport.critical);
        if(flags.internet===null) reasons.push('Неизвестен доступ из интернета');
        if(flags.critical===null) reasons.push('Неизвестна критичность для бизнеса');
        if(flags.personal_data===null) reasons.push('Нет сведений о персональных данных');
      }
      if(s.client && s.system_id && s.vuln_id && s.service && score!==null){
        const id=JSON.stringify([s.client,s.system_id,s.vuln_id,s.service]);
        const signature=JSON.stringify([score,flags.published]);
        if(!seen.has(id))seen.set(id,{signature,indices:[],conflict:false});
        const item=seen.get(id);
        item.indices.push(idx);
        if(signature!==item.signature)item.conflict=true;
      }
      return {idx,source:s,passport,key,flags,score,reasons};
    });
    for(const {indices,conflict} of seen.values()){
      if(indices.length===1)continue;
      for(const idx of indices){
        const row=rows[idx];
        if(conflict)row.reasons.push('Расхождение в оценке или сведениях о публикации');
        else if(idx!==indices[0])row.reasons.push('Повтор записи сканера');
        else continue;
        row.related=indices[0]===idx?indices[1]+1:indices[0]+1;
      }
    }
    return rows.map(row=>{
      const {flags,score,reasons}=row;
      const points=weights.reduce((sum,[k,w])=>sum+(flags[k]===true?w:0),0);
      const total=reasons.length ? null : Math.round(score*10+points*10)/10;
      const group=total===null?3:total>=13?0:total>=7?1:2;
      const facts=weights.flatMap(([k,,yes,no])=>flags[k]===true?[yes]:flags[k]===false?[no]:[]);
      const display=n=>n.toFixed(1).replace('.',',');
      const explanation=reasons.length?reasons.join('. ')+(row.related?'. Сравните с записью № '+row.related:''):
        ['Оценка '+display(score),...facts,'Итог '+display(total)].join('. ');
      return {...row,group,total,explanation};
    }).sort(priorityOrder);
  }
  function simulate(rows,limit=10){
    const urgent=rows.filter(r=>r.group===0);
    const monitored=new Map();
    for(const r of urgent){
      if(r.flags.internet && r.flags.critical){
        if(!monitored.has(r.key)) monitored.set(r.key,{source:r.source,passport:r.passport,before:0});
        monitored.get(r.key).before++;
      }
    }
    const old=rows.filter(r=>r.group!==3 && r.score>=9).sort((a,b)=>b.score-a.score || a.idx-b.idx).slice(0,limit);
    const modern=rows.filter(r=>r.group<=1).sort(priorityOrder).slice(0,limit);
    function evaluate(selected){
      const fixed=selected.filter(r=>r.group===0);
      const remaining=new Map([...monitored].map(([key,v])=>[key,v.before]));
      for(const row of fixed) if(remaining.has(row.key)) remaining.set(row.key,remaining.get(row.key)-1);
      const out=[...remaining.values()].filter(n=>n===0).length;
      return {selected,remaining,out,after:monitored.size-out,urgentLeft:urgent.length-fixed.length,fixed:fixed.length};
    }
    return {monitored, before:monitored.size,urgent:urgent.length,old:evaluate(old),modern:evaluate(modern)};
  }
  return {scanFields,sysFields,labels,weights,csv,parseCSV,rank,simulate};
})();
if(typeof module!=='undefined') module.exports=Engine;

// src/demo.js
// Вымышленные данные. Одинаковое начальное значение даёт воспроизводимую выгрузку.
function makeDemo(){
  let state=7331;
  const random=()=>((state=(Math.imul(state,1664525)+1013904223)>>>0)/4294967296);
  const between=(a,b)=>Math.floor(a+random()*(b-a+1))/10;
  const customers=[
    ['СеверМаркет','KASSA-01','Кассовый сервер','Продажи остановятся','SHOP-02','Интернет-магазин','Покупки станут недоступны'],
    ['Маяк Транс','BOOK-01','Бронирование билетов','Продажа билетов остановится','ROUTE-02','Диспетчерский портал','Остановится выпуск маршрутов'],
    ['Линия Плюс','PAY-01','Платёжный шлюз','Приём платежей остановится','CAB-02','Личный кабинет','Клиенты потеряют доступ к услугам']
  ];
  const descriptions=['Ошибка проверки прав','Нарушение изоляции сеансов','Проблема обработки запросов','Недостаточная проверка данных','Ошибка управления доступом','Раскрытие технических сведений','Устаревший компонент','Ошибка проверки токена','Избыточные права процесса','Недостаточная защита сессии','Ошибка обработки данных','Неверные настройки доступа','Ошибка проверки формата','Нарушение целостности данных','Небезопасные настройки модуля','Неполная проверка разрешений','Утечка служебных данных','Ошибка управления ресурсами','Ошибка обработки исключений','Неполная проверка параметров','Нарушение границ доступа','Дефект контроля сессий','Недостаточная фильтрация данных','Ошибка проверки сертификата','Неверная политика доступа','Нарушение изоляции данных','Ошибка обработки заголовков','Устаревшая библиотека','Ошибка работы с кэшем','Избыточное журналирование'];
  const systems=[],scan=[];
  const yn=b=>b?'да':'нет';
  const services=[
    ['API операций','Веб-шлюз','Сервис сессий','Модуль оплаты'],
    ['Веб-интерфейс','API клиентов','Сервис входа','Шлюз запросов'],
    ['Портал','Форма обратной связи','Сервис поиска','Модуль каталога'],
    ['База данных','Хранилище','Сервис отчётов','Импорт данных'],
    ['Тестовый API','Стенд сборки','Сервис тестов','Веб-сервер'],
    ['Внутренний портал','Файловый сервис','Сервис печати','Планировщик']
  ];
  customers.forEach(([client,id1,p1,d1,id2,p2,d2],c)=>{
    const models=[
      [id1,p1,1,1,1,d1,12],
      [id2,p2,1,c!==1,1,d2,20],
      ['SITE-0'+(c+1),'Справочный сайт',1,c===0,0,'Задержка ответов на обращения',18],
      ['DATA-0'+(c+1),'Внутренняя база заказов',0,1,1,'Сборка заказов остановится',20],
      ['TEST-0'+(c+1),'Учебный стенд',0,0,0,'Перенос внутреннего тестирования',29],
      ['STAFF-0'+(c+1),'Сервисы для сотрудников',0,c===1,0,'Временные неудобства для сотрудников',c===2?16:21]
    ];
    models.forEach(([system_id,purpose,web,pd,biz,downtime,count],k)=>{
      systems.push({client,system_id,purpose,internet:k===5&&c===2?'':yn(web),personal_data:yn(pd),critical:yn(biz),downtime});
      for(let j=0;j<count;j++){
        let score=between(15,94),published=random()<0.23?'да':random()<0.17?'':'нет';
        if(k===0){
          const urgent=[[9.8,8.4,7.7],[9.6,8.1],[9.5,8.7]][c];
          score=urgent[j]??between(16,66); published=j<urgent.length?'да':(j===9?'':'нет');
        } else if(k===1){
          if(j<5){ score=[7.4,6.8,6.5,6.2,6.0][j];published='да'; }
          else if(j===5){score=9.0;published='нет';}
          else score=between(22,76);
        } else if(k===2){
          if(j<3){score=[9.4,8.5,8.2][j];published='да';}
          if(j===5){score=6.8;published='нет';}
        } else if(k===3 && j<4){ score=between(83,95);published='да'; }
        else if(k===4){
          if(j<4){score=[10,9.9,9.7,9.6][j];published='нет';}
          else {score=between(11,70);published=j===10?'да':'нет';}
          if(j===5) score=6.8;
        } else if(k===5 && j===1){score=6.8;published='нет';}
        const n=(j+5*c+3*k)%descriptions.length;
        const service=services[k][(c+k+j)%4];
        scan.push({client,system_id,vuln_id:'SIM-'+String(1001+120*c+models.slice(0,k).reduce((s,m)=>s+m[6],0)+j),
          service:k===2&&j===14?'':service,score:k===3&&j===18?'':score.toFixed(1),published,description:descriptions[n]});
      }
    });
  });
  for(let i=0;i<5;i++) scan.push({client:customers[2][0],system_id:'ARCH-04',vuln_id:'SIM-'+(1356+i),service:i?'Архив':'',score:(7.2+i*.3).toFixed(1),published:'',description:descriptions[i]});
  for(let i=scan.length-1;i>0;i--){const j=Math.floor(random()*(i+1));[scan[i],scan[j]]=[scan[j],scan[i]];}
  for(const row of scan)row.score=row.score.replace('.',',');
  return {scan,systems};
}
if(typeof module!=='undefined') module.exports=makeDemo;

// src/app.js
const $=sel=>document.querySelector(sel);
const esc=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const ic=name=>`<svg class="icon" aria-hidden="true"><use href="#i${name}"></use></svg>`;
const num=value=>value==null?'—':value.toFixed(1).replace('.',',');
const plural=(n,a,b,c)=>n+' '+(n%100>=11&&n%100<=14?c:n%10===1?a:n%10>=2&&n%10<=4?b:c);
const cnt=n=>plural(n,'запись','записи','записей');
const systemsCount=n=>plural(n,'система','системы','систем');
const clientName=r=>r.source.client||'Без клиента';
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
    lines+=`<path d="M 0 ${194+t*110} C 156 ${190+t*210}, 180 ${70+t*175}, 320 ${145+t*72} S 510 ${130-t*175}, 640 ${10+t*180}"/>`;
  }
  return `<svg class="wave" viewBox="0 0 600 240" preserveAspectRatio="none" aria-hidden="true"><defs><linearGradient id="lines"><stop/><stop offset=".48"/><stop offset=".73"/><stop offset="1"/></linearGradient></defs><g>${lines}</g></svg>`;
}
function badge(group){
  const label=['72 часа','Месяц','Принять риск','Уточнить'][group];
  return `<span class="badge g${group}"><i></i>${label}</span>`;
}
function chart(counts){
  let offset=0;
  const n=counts.filter(x=>x).length;
  const point=percent=>{
    const angle=percent*Math.PI/50;
    return `${100+87*Math.sin(angle)} ${100-87*Math.cos(angle)}`;
  };
  return `<div class="donut"><svg viewBox="0 0 200 200" role="img" aria-label="Распределение записей по приоритету">
    ${counts.map((count,i)=>{
      const part=count*100/scoped.length, gap=n>1?Math.min(part*.25,.75):0;
      if(!part)return '';
      // Две дуги позволяют показать и полную окружность при одной группе.
      const d=`M ${point(offset+gap/2)} A 87 87 0 0 1 ${point(offset+part/2)} A 87 87 0 0 1 ${point(offset+part-gap/2)}`;
      offset+=part;
      return `<path class="g${i}" d="${d}" data-group="${i}"><title>${groups[i]} · ${count}</title></path>`;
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

// src/views.js
function comparisonView(){
  const s=simulation;
  function summary(plan,modern){
    return `<article class="card panel ${modern?'modern':''}">
    <h2>${ic(modern?'Layers3':'ListOrdered')} ${modern?'Новая очередь':'По оценке сканера'}</h2>
    <p>${modern?'Сначала срочные, затем плановые.':'Только критические оценки от 9,0.'}</p>
    <div class="big">${s.before} ${ic('MoveRight')} ${plan.after}<small>Вышло из группы: ${plan.out}</small></div>
    <p>Критичные системы в интернете в группе «72 часа»</p>
    <progress class="progress" value="${plan.after}" max="${s.before||1}" aria-hidden="true"></progress>
    <div class="metrics"><span>Взято в работу <b>${plan.selected.length} из ${state.limit}</b></span><span>Из них срочных <b>${plan.fixed}</b></span><span>Осталось срочных <b>${plan.urgentLeft}</b></span></div>
    </article>`;
  }
  function planList(rows){
    return rows.map((r,i)=>`<button class="planrow" data-row="${r.idx}"><span class="muted">${i+1}</span><div><b>${esc(r.source.vuln_id)}</b><span class="sub">${esc(r.source.system_id)} · ${esc(clientName(r))}</span></div><div>${num(r.score)}<span class="sub">сканер</span></div>${badge(r.group)}${ic('ChevronRight')}</button>`).join('')||'<p>Подходящих записей нет.</p>';
  }
  const mon=[...s.monitored];
  $('#body').innerHTML=`<div class="card capacity"><div><h2>Сколько позиций исправим за неделю?</h2><p>Одна задача — одна уникальная находка. В расчёте ${cnt(scoped.filter(r=>r.group!==3).length)}. Вне расчёта ${cnt(scoped.filter(r=>r.group===3).length)}.</p></div>
  <div class="limits">${[5,10,20,50].map(n=>`<button data-limit="${n}" aria-pressed="${state.limit===n}">${n}</button>`).join('')}</div></div>
  ${scoped.every(r=>r.group===3)?'<div class="notice">Нет оценённых записей. Уточните данные, чтобы сравнить планы и оценить число критичных систем.</div>':''}
  <div class="two">${summary(s.old,false)}${summary(s.modern,true)}</div>
  <section class="card panel systemresult"><h2>Сколько срочных уязвимостей останется</h2>
   <p>Считаем только критичные для бизнеса системы с доступом из интернета. Система выходит из группы, когда на ней устранены все срочные позиции.</p>
   ${mon.length?`<div class="scroll"><table><thead><tr><th>Система</th><th>Клиент</th><th>Сейчас</th><th>По сканеру</th><th>По новой очереди</th></tr></thead><tbody>
    ${mon.map(([key,r])=>`<tr><td><strong>${esc(r.source.system_id)}</strong><span class="sub">${esc(r.passport.purpose)}</span></td><td>${esc(r.source.client)}</td><td>${r.before}</td>${[s.old,s.modern].map(plan=>`<td>${plan.remaining.get(key)||'<span class="cleared">0 · Вышла из группы</span>'}</td>`).join('')}</tr>`).join('')}
   </tbody></table></div>`:'<p class="notice">В группе «72 часа» нет таких систем.</p>'}
  </section>
  <div class="two"><section class="card panel"><h2>План по сканеру</h2>${planList(s.old.selected)}</section><section class="card panel"><h2>План по новой очереди</h2>${planList(s.modern.selected)}</section></div>
  <p class="muted">Это модель одной недели. Исходные данные не изменяются. Учитывается выбранный клиент. Поиск и фильтры таблицы на расчёт не влияют. Если подходящих позиций меньше лимита, оставшиеся места свободны.</p>`;
}
function factorKey(){
  return Engine.weights.map(([key,w,yes],i)=>`<div class="keyrow"><span class="factors"><span class="yes f${i}">${ic(factorIcons[i])}</span></span><span>${yes}</span><b>+${w}</b></div>`).join('');
}
function rulesView(){
  const unique=new Map();
  for(const row of scoped){
    if(row.group===3)continue;
    if(!unique.has(row.score))unique.set(row.score,new Map());
    unique.get(row.score).set(row.group,row);
  }
  const examples=unique.get(6.8)?.size>=2?unique.get(6.8):[...unique.values()].sort((a,b)=>b.size-a.size)[0];
  const explainExample=r=>`<button class="example" data-row="${r.idx}"><div><b>${esc(r.source.system_id)}</b><span class="sub">${esc(r.source.vuln_id)} · ${esc(clientName(r))}</span></div><div class="math">${num(r.score)} ${Engine.weights.filter(([k])=>r.flags[k]).map(([,w])=>'+ '+w).join(' ')} = <b>${num(r.total)}</b><span class="sub">${Engine.weights.filter(([k])=>r.flags[k]).map(([,,yes])=>yes).join(' · ')||'Нет подтверждённых повышающих факторов'}</span></div>${badge(r.group)} ${ic('ChevronRight')}</button>`;
  $('#body').innerHTML=`<article class="card panel intro"><h2>Как устроена очередь</h2>
  <p>Берём оценку сканера от 0 до 10. Увеличиваем её за подтверждённые факторы риска, чтобы учитывать доступность сервиса и последствия для клиента. Максимум — 18 баллов. Веса и пороги выбраны для учебного кейса.</p></article>
  <div class="two"><section class="card panel"><h2>Что добавляет баллы</h2>${factorKey()}
  <p>Доступ извне увеличивает число потенциальных точек входа. Учитываем также последствия простоя, известный способ эксплуатации и риск раскрытия данных. Серый значок означает «нет», вопросительный знак — публикация неизвестна и баллов не добавляет.</p></section>
  <section class="card panel"><h2>Куда попадает запись</h2>
  ${['От 13 баллов · устранить в течение 72 часов','От 7 до 13, не включая 13 · устранить за месяц','Менее 7 · зафиксировать и принять риск','Не хватает данных · исключить из оценки'].map((m,i)=>`<div class="threshold">${badge(i)} <span>${m}</span></div>`).join('')}
  <p>Сначала идёт больший итоговый балл, при равенстве — более высокая оценка сканера. Затем сохраняется порядок выгрузки.</p></section></div>
  ${examples?.size>1?`<section class="card panel"><h2>Одна оценка сканера, разные решения</h2><p>У этих записей оценка ${num([...examples.values()][0].score)}. Откройте строку для разбора.</p>${[...examples.values()].map(explainExample).join('')}</section>`:''}
  <section class="card panel copy"><h2>Какие данные нужны</h2>
  <p>Связываем записи сканера с паспортами по точной паре «клиент + ID системы». Готовые приоритеты, как и другие лишние столбцы, игнорируем. Для расчёта нужны клиент, ID системы и уязвимости, сервис, оценка с точностью до десятых, паспорт с известными признаками доступа из интернета, критичности и наличия персональных данных.</p>
  <p>Если хотя бы одного из этих сведений нет, позиция видна только как требующая уточнения и не попадает в недельные планы. Описание, назначение системы и последствия простоя выводятся при наличии. Для сравнения прежний порядок берёт оценённые записи с оценкой сканера от 9,0 по убыванию, новый — группы «72 часа» и «Месяц» по итоговому баллу.</p>
  <p>Совпадение клиента, системы, уязвимости и сервиса проверяем на повтор. Если оценка и признак публикации совпадают, в очередь входит первая запись. При расхождении этих сведений все спорные записи требуют уточнения.</p>
  <button class="link" data-action="import">${ic('Download')} Скачать примеры CSV</button></section>`;
}
function openModal(title,content,wide=false){
  delete modal.dataset.rowIndex;
  modal.className=wide?'wide':'';
  modal.innerHTML=`<div class="dialogtop"><h2 id="modal-title">${esc(title)}</h2><button class="bare" aria-label="Закрыть" data-action="close">${ic('X')}</button></div><div class="dialogbody">${content}</div>`;
  if(!modal.open)modal.showModal();
  modal.scrollTop=0;
}
function reviewHint(r){
  if(r.group!==3)return '';
  const s=r.source;
  const fields=['client','system_id','vuln_id','service'].filter(k=>!s[k]);
  if(r.score===null)fields.push('score');
  const hints=[];
  if(fields.length)hints.push('В выгрузке сканера проверьте '+fields.join(', ')+'.');
  if(r.related)hints.push('Сравните оценку и признак публикации с записью № '+r.related+' в выгрузке сканера.');
  if(!r.passport&&s.client&&s.system_id)hints.push('Сверьте client и system_id с паспортами. Если паспорта нет, запросите его.');
  if(r.passport){
    const missing=['internet','critical','personal_data'].filter(k=>r.flags[k]==null);
    if(missing.length)hints.push('В паспорте системы уточните '+missing.join(', ')+'.');
  }
  return hints.join(' ');
}
function detail(idx){
  const r=scoped.find(a=>a.idx===idx),s=r.source,p=r.passport;
  const facts=Engine.weights.map(([key,w,yes,no],i)=>{
    const flag=r.flags[key];
    return `<div class="keyrow"><span class="factors"><span class="f${i} ${flag?'yes':''}">${ic(factorIcons[i])}</span></span><span>${flag==null?unknown[i]:flag?yes:no}</span><b>${r.group===3||flag==null?'—':flag?'+'+w:'0'}</b></div>`;
  }).join('');
  const recommendation=['Устранить в течение 72 часов','Устранить в течение месяца','Зафиксировать и принять риск','Уточнить данные до оценки'][r.group];
  openModal(s.vuln_id||'Запись №'+(idx+1),`<div class="decision">${badge(r.group)}<b>${recommendation}</b></div>
    ${s.description?`<p>${esc(s.description)}</p>`:''}
    <dl>${[['Клиент',s.client],['Система',s.system_id],['Назначение',p?.purpose],['Сервис',s.service],['При простое',p?.downtime]].map(([k,v])=>`<dt>${k}</dt><dd>${esc(v||'Нет данных')}</dd>`).join('')}</dl>
    ${r.reasons.length?`<div class="notice"><b>Запись сканера № ${idx+1}</b><p>${esc(r.reasons.join('. '))}. ${esc(reviewHint(r))}</p>${r.score===null&&s.score?`<p>Исходная оценка «${esc(s.score)}». Допустимы числа от 0 до 10 с точностью до десятых.</p>`:''}</div>`:''}
    <h3>${r.group===3?'Известные сведения':'Обоснование приоритета'}</h3>
    <div class="keyrow"><span>Оценка сканера</span><b>${num(r.score)}</b></div>${facts}
    ${r.total!==null?`<div class="decision finalscore"><b>Итог из 18 баллов</b><strong>${num(r.total)}</strong></div><p>${['13 баллов и выше','От 7 до 13 баллов, не включая 13','Менее 7 баллов'][r.group]} · место в очереди: ${r.rank}</p>`:''}
    <button class="link space" data-view="rules">Правила оценки ${ic('ArrowRight')}</button>`);
  modal.dataset.rowIndex=String(idx);
}
function filterDialog(){
  const sys=new Map(scoped.map(r=>[r.key,[r.source.system_id||'Без ID',clientName(r)].join(' · ')]));
  openModal('Фильтры очереди',`<form id="filterform"><label>Система<select name="system">${opt('','Все системы')}${[...sys].sort((a,b)=>a[1].localeCompare(b[1],'ru')).map(([key,title])=>opt(key,title,state.filters.system===key)).join('')}</select></label>
    ${Engine.weights.map(([key,,yes])=>`<label>${yes}<select name="${key}">${[['','Все'],['true','Да'],['false','Нет'],['null','Нет данных']].map(([value,label])=>opt(value,label,state.filters[key]===value)).join('')}</select></label>`).join('')}
    <div class="dialogbtn"><button class="btn" type="button" data-action="clearExtra">Сбросить</button><button class="btn blue">Применить</button></div></form>`);
  $('#filterform').onsubmit=e=>{
    e.preventDefault(); state.filters=Object.fromEntries([...new FormData(e.target)].filter(([,v])=>v)); state.page=1;modal.close();table();
  };
}

// src/events.js
function importDialog(){
  openModal('Загрузить данные',`${canLink?`<button class="btn" data-action="link">${ic('Database')} Подключить папку</button>
   <p>Для автообновления выберите папку с файлами «Сканер.csv» и «Паспорта.csv». Приложение только читает эти два файла.</p>`:''}
   <p>Форма ниже загружает разовую копию. После правок её нужно загрузить ещё раз.</p>
   <form id="importform">
   <label>1. Выгрузка сканера<input type="file" id="scan-file" accept=".csv,text/csv" required></label>
   <button class="link" type="button" data-action="scan">${ic('Download')} Пример выгрузки · 360 записей</button>
   <label>2. Паспорта систем<input type="file" id="sys-file" accept=".csv,text/csv" required></label>
   <label class="without"><input type="checkbox" id="no-passports">Нет паспортов. Отправить все записи на уточнение</label>
   <button class="link" type="button" data-action="systems">${ic('Download')} Пример паспортов · 18 систем</button>
   <details><summary>Формат файлов и названия столбцов</summary>
   <p>CSV в UTF-8 или Windows-1251, с заголовками как в примерах. Разделитель — точка с запятой, запятая или табуляция.</p>
   <b>Сканер</b><code>${Engine.scanFields.join(';')}</code>
   <b>Паспорта</b><code>${Engine.sysFields.join(';')}</code>
   <p>Оценка score от 0 до 10. Для published, internet, personal_data и critical используйте да / нет, 1 / 0 или true / false. Неизвестные значения оставьте пустыми. Поле published необязательно. Ключ — client и system_id. В паспортах он должен быть уникальным. Итоговый приоритет вычисляется заново.</p></details>
   <div id="importError" role="alert" hidden></div>
   <div class="dialogbtn"><button class="btn" type="button" data-action="demo">${ic('RotateCcw')} Учебный набор</button><button type="submit" class="btn blue">Построить очередь</button></div>
   </form>`,true);
  $('#no-passports').onchange=e=>{
    $('#sys-file').disabled=e.target.checked;
    $('#sys-file').required=!e.target.checked;
    $('#importError').hidden=true;
  };
  $('#importform').onsubmit=async e=>{
    e.preventDefault();
    const form=e.target,submit=form.querySelector('button[type=submit]'),err=$('#importError');
    const read=async(selector,kind)=>Engine.parseCSV(await readText($(selector).files[0]),kind);
    try{
      submit.disabled=true;
      const [scan,systems]=await Promise.all([read('#scan-file','scan'),$('#no-passports').checked?[]:read('#sys-file','systems')]);
      if(!form.isConnected||!modal.open)return;
      useSnapshot({scan,systems});
      modal.close();window.scrollTo(0,0);
      toast('Загружено: '+cnt(scan.length)+'. Уточнить: '+ranked.filter(r=>r.group===3).length+'.');
    }catch(error){err.textContent=error.message;err.hidden=false;}
    finally{submit.disabled=false;}
  };
}
function exportCSV(){
  const comparison=state.view==='compare';
  const base=(r)=>({
    'Место':r.rank??'','Клиент':r.source.client,'Система':r.source.system_id,'Уязвимость':r.source.vuln_id,
    'Сервис':r.source.service,'Сканер':r.score===null?'':num(r.score),'Итог':r.total===null?'':num(r.total),
    'Приоритет':groups[r.group],'Обоснование':r.explanation,'Описание':r.source.description,
    'Назначение':r.passport?.purpose,'Последствия простоя':r.passport?.downtime,
    'Интернет':r.passport?.internet,'Критичная система':r.passport?.critical,'Персональные данные':r.passport?.personal_data,
    'Способ опубликован':r.source.published,'№ записи сканера':r.idx+1,
    'Исходная оценка':r.source.score,'Где проверить':reviewHint(r)
  });
  const result=comparison?[simulation.old,simulation.modern].flatMap((plan,i)=>plan.selected.map((r,j)=>({
    'План':i?'Новая очередь':'По сканеру','Шаг':j+1,...base(r),
    'Критичных интернет-систем до':simulation.before,'Критичных интернет-систем после':plan.after,
    'Остаток срочных на критичной интернет-системе':plan.remaining.get(r.key)??''
  }))):applyFilters().map(base);
  if(!result.length){toast('Нет записей для экспорта');return;}
  download(comparison?'Планы_на_неделю.csv':state.group===3?'На_уточнение.csv':'Очередь.csv',Engine.csv(result,Object.keys(result[0])));
}
function navigate(view){
  if(modal.open)modal.close();
  if(!db){importDialog();return;}
  state.view=view;render();window.scrollTo(0,0);
}
function scrollTable(){
  const box=$('.listing');
  if(box.getBoundingClientRect().top<0)box.scrollIntoView({block:'start'});
}
$('#client').onchange=e=>{state.client=e.target.value;resetFilters();render();};
modal.addEventListener('click',e=>{
  if(e.target!==modal)return;
  const box=modal.getBoundingClientRect();
  if(e.clientX<box.left||e.clientX>box.right||e.clientY<box.top||e.clientY>box.bottom)modal.close();
});
document.addEventListener('click',e=>{
  const target=e.target.closest('button,[data-row],[data-group]');
  if(!target||target.disabled)return;
  const d=target.dataset;
  if(d.issue!==undefined){
    state.issue=d.issue;state.page=1;table();return;
  }
  if(d.view){navigate(d.view);return;}
  if(d.group!==undefined){
    state.group=+d.group;state.page=1;state.issue='';table();
    if(target.closest('.distribution') && window.innerWidth<760)$('.listing').scrollIntoView();
    return;
  }
  if(d.sort){
    state.direction=d.sort===state.sort?-state.direction:d.sort==='rank'?1:-1;
    state.sort=d.sort;state.page=1;table();return;
  }
  if(d.page){state.page=+d.page;table();scrollTable();return;}
  if(d.limit){state.limit=+d.limit;render();return;}
  const row=target.closest('[data-row]');
  if(row){detail(+row.dataset.row);return;}
  switch(d.action){
    case 'export': exportCSV();break;
    case 'import': importDialog();break;
    case 'close': modal.close();break;
    case 'ten': state.limit=10;navigate('compare');break;
    case 'reset': resetFilters();render();break;
    case 'filters': filterDialog();break;
    case 'clearExtra': modal.close();state.filters={};state.issue='';state.page=1;table();break;
    case 'why': openModal('Факторы приоритета',factorKey()+'<p>Цветной значок обозначает подтверждённый фактор, серый — его отсутствие. Знак вопроса указывает на отсутствие сведений. Откройте запись для подробного расчёта.</p><button class="link space" data-view="rules">Все правила '+ic('ArrowRight')+'</button>');break;
    case 'demo': useDemo();modal.close();window.scrollTo(0,0);toast('Учебный набор восстановлен');break;
    case 'link': chooseFolder();break;
    case 'site': beginLive(null);break;
    case 'refresh': refreshLive(true);break;
    case 'scan': download('Сканер.csv',Engine.csv(makeDemo().scan,Engine.scanFields));break;
    case 'systems': download('Паспорта.csv',Engine.csv(makeDemo().systems,Engine.sysFields));break;
  }
});

// src/sync.js
// Источники данных: папка с разрешением на чтение, CSV рядом с веб-страницей,
// разовый импорт для текущей вкладки или встроенный учебный пример.
const canLink=typeof window.showDirectoryPicker==='function';
const onSite=location.protocol==='http:'||location.protocol==='https:';
const storageKey='rangir:v1:'+location.pathname;
const fileNames=['Сканер.csv','Паспорта.csv'];
const maxSize=8*1024*1024;
let live=null, selection=0, storageWarning='';
const sourceBar=$('#sourcebar');
function sourceStatus(message,failed=false){
  const button=(action,label)=>`<button class="link" data-action="${action}">${label}</button>`;
  const actions=[];
  if(live)actions.push(button('refresh',live.permission?'Разрешить чтение':'Обновить сейчас'));
  if(canLink)actions.push(button('link',live?.folder?'Сменить папку':'Подключить папку'));
  if(onSite&&(!live||live.folder))actions.push(button('site','CSV сайта'));
  if(failed||!canLink&&!live)actions.push(button('import','Загрузить CSV'));
  if(live||sourceName==='Свои данные')actions.push(button('demo','Учебный набор'));
  sourceBar.classList.toggle('failed',failed);
  sourceBar.innerHTML=`<span>${esc(message)} ${esc(storageWarning)}</span><div>${actions.join('')}</div>`;
}
async function readText(file){
  if(file.size>maxSize)throw new Error('Для учебного приложения выберите CSV до 8 МБ.');
  const bytes=await file.arrayBuffer();
  try{return new TextDecoder('utf-8',{fatal:true}).decode(bytes);}
  catch{return new TextDecoder('windows-1251').decode(bytes);}
}
// В IndexedDB хранится только ссылка на папку, без содержимого таблиц.
function folderStore(action,value){
  return new Promise((resolve,reject)=>{
    const req=indexedDB.open('rangir-links',1);
    req.onupgradeneeded=()=>req.result.createObjectStore('folders');
    req.onerror=()=>reject(req.error);
    req.onsuccess=()=>{
      const db=req.result;
      try{
        const tx=db.transaction('folders',action==='get'?'readonly':'readwrite');
        const store=tx.objectStore('folders');
        const op=action==='put'?store.put(value,storageKey):store[action](storageKey);
        tx.oncomplete=()=>resolve(op.result);
        tx.onabort=()=>reject(tx.error);
      }catch(err){reject(err);}
      finally{db.close();}
    };
  });
}
function clearSource(){
  live=null;selection++;storageWarning='';
  try{sessionStorage.removeItem(storageKey);}catch{}
  folderStore('delete').catch(()=>{});
}
function useDemo(){
  clearSource();
  load(makeDemo(),'Учебные данные');
  sourceStatus(canLink?'Встроенный пример. Для обновления оценок из CSV подключите папку с таблицами.':'Встроенный пример. Для чтения изменений загрузите CSV заново.');
}
function useSnapshot(data){
  load(data,'Свои данные');
  clearSource();
  try{sessionStorage.setItem(storageKey,JSON.stringify(data));}
  catch{storageWarning='Браузер не смог сохранить копию для перезагрузки.';}
  sourceStatus('Разовая копия CSV. После правок загрузите файлы повторно.'+(canLink?' Для автообновления подключите папку.':''));
}
async function chooseFolder(){
  try{
    const dir=await window.showDirectoryPicker({mode:'read',id:'rangir-csv'});
    if(modal.open)modal.close();
    beginLive(dir);
  }catch(err){
    if(err.name==='AbortError')return;
    const message='Не удалось открыть папку. Разрешите чтение или выберите файлы вручную.';
    if(modal.open && $('#importError')){
      $('#importError').textContent=message;$('#importError').hidden=false;
    }else sourceStatus(message,true);
  }
}
function beginLive(folder,restore=false){
  if(!restore)clearSource();
  live={folder,previous:null,busy:false,permission:false,persisted:restore};
  sourceStatus('Читаем «Сканер.csv» и «Паспорта.csv»…');
  return refreshLive();
}
async function readSource(folder,name){
  if(folder){
    // Каждое чтение получает новый File, даже если Excel заменил старый файл.
    try{
      const handle=await folder.getFileHandle(name);
      return await readText(await handle.getFile());
    }catch(err){
      if(err.name==='NotFoundError')throw new Error('В папке нет файла «'+name+'». Проверьте имя и расширение.');
      if(err.name==='NotReadableError')throw new Error('Не удалось прочитать «'+name+'». Сохраните изменения и закройте файл в Excel.');
      throw err;
    }
  }
  const url=new URL(name,location.href);
  const response=await fetch(url,{cache:'no-store',mode:'same-origin',redirect:'error',signal:AbortSignal.timeout(9000)});
  if(!response.ok)throw new Error('Сайт не отдал «'+name+'» (HTTP '+response.status+').');
  if(Number(response.headers.get('content-length'))>maxSize)throw new Error('Файл «'+name+'» больше 8 МБ.');
  return readText(await response.blob());
}
async function refreshLive(manual=false){
  const src=live;
  if(!src || src.busy || (!manual && (src.permission||document.hidden)))return;
  src.busy=true;
  const folder=src.folder;
  try{
    if(folder){
      const mode={mode:'read'};
      const access=manual?await folder.requestPermission(mode):await folder.queryPermission(mode);
      if(access!=='granted'){
        src.permission=true;
        throw new Error('Для чтения CSV из папки «'+folder.name+'» нужно разрешение браузера.');
      }
      src.permission=false;
    }
    const pair=await Promise.all(fileNames.map(name=>readSource(folder,name)));
    if(live!==src)return;
    const changed=!src.previous||pair.some((text,i)=>text!==src.previous[i]);
    if(changed){
      const data={scan:Engine.parseCSV(pair[0],'scan'),systems:Engine.parseCSV(pair[1],'systems')};
      const refresh=!!src.previous;
      load(data,folder?'CSV из папки':'CSV сайта',refresh);
      src.previous=pair;
      if(refresh)toast('Оценки и очередь обновлены');
      if(folder&&!src.persisted){
        src.persisted=true;
        try{await folderStore('put',folder);}
        catch{if(live===src)storageWarning='После перезагрузки подключите папку заново.';}
      }
    }
    if(live!==src)return;
    if(manual&&!changed)toast('Проверено. Изменений в CSV нет.');
    if(changed||manual||src.failed||!src.status){
      const label=folder?'Папка «'+folder.name+'»':'Таблицы сайта';
      src.status=label+' · Автообновление каждые '+(folder?'2 секунды':'10 секунд')+' · Данные на '+new Date().toLocaleTimeString('ru-RU');
      sourceStatus(src.status);
    }
    src.failed=false;
  }catch(err){
    if(live!==src)return;
    src.failed=true;
    if(err.name==='NotAllowedError')src.permission=true;
    const what=src.permission?'Разрешите чтение папки или подключите её заново.':
      err.name==='TypeError'||err.name==='TimeoutError'?'Не удалось получить таблицы. Проверьте доступ к файлам.':err.message;
    const message=what+(db?' Показаны предыдущие данные.':' Очередь не загружена.');
    if(src.error!==message||!sourceBar.classList.contains('failed'))sourceStatus(message,true);
    src.error=message;
  }finally{src.busy=false;src.lastCheck=Date.now();}
}
async function startData(){
  const initial=selection;
  try{
    const data=sessionStorage.getItem(storageKey);
    if(data){useSnapshot(JSON.parse(data));return;}
  }catch{}
  let folder;
  if(canLink)try{folder=await folderStore('get');}catch{}
  if(initial!==selection)return;
  if(folder||onSite)return beginLive(folder||null,true);
  useDemo();
}
setInterval(()=>{
  if(live && Date.now()-(live.lastCheck||0)>=(live.folder?1950:9950))refreshLive();
},500);
window.addEventListener('focus',()=>refreshLive());
document.addEventListener('visibilitychange',()=>{if(!document.hidden)refreshLive();});
startData();

// src/icons.svg

document.getElementById('icons').innerHTML = [
  "<symbol id=\"iListOrdered\" viewBox=\"0 0 24 24\"><path d=\"M11 5h10\"/><path d=\"M11 12h10\"/><path d=\"M11 19h10\"/><path d=\"M4 4h1v5\"/><path d=\"M4 9h2\"/><path d=\"M6.5 20H3.4c0-1 2.6-1.925 2.6-3.5a1.5 1.5 0 0 0-2.6-1.02\"/></symbol>",
  "<symbol id=\"iChartNoAxesColumn\" viewBox=\"0 0 24 24\"><path d=\"M5 21v-6\"/><path d=\"M12 21V3\"/><path d=\"M19 21V9\"/></symbol>",
  "<symbol id=\"iBookOpen\" viewBox=\"0 0 24 24\"><path d=\"M12 7v14\"/><path d=\"M3 18a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h5a4 4 0 0 1 4 4 4 4 0 0 1 4-4h5a1 1 0 0 1 1 1v13a1 1 0 0 1-1 1h-6a3 3 0 0 0-3 3 3 3 0 0 0-3-3z\"/></symbol>",
  "<symbol id=\"iUpload\" viewBox=\"0 0 24 24\"><path d=\"M12 3v12\"/><path d=\"m17 8-5-5-5 5\"/><path d=\"M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4\"/></symbol>",
  "<symbol id=\"iBuilding2\" viewBox=\"0 0 24 24\"><path d=\"M10 12h4\"/><path d=\"M10 8h4\"/><path d=\"M14 21v-3a2 2 0 0 0-4 0v3\"/><path d=\"M6 10H4a2 2 0 0 0-2 2v7a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2h-2\"/><path d=\"M6 21V5a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v16\"/></symbol>",
  "<symbol id=\"iChevronDown\" viewBox=\"0 0 24 24\"><path d=\"m6 9 6 6 6-6\"/></symbol>",
  "<symbol id=\"iDownload\" viewBox=\"0 0 24 24\"><path d=\"M12 15V3\"/><path d=\"M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4\"/><path d=\"m7 10 5 5 5-5\"/></symbol>",
  "<symbol id=\"iDatabase\" viewBox=\"0 0 24 24\"><ellipse cx=\"12\" cy=\"5\" rx=\"9\" ry=\"3\"/><path d=\"M3 5V19A9 3 0 0 0 21 19V5\"/><path d=\"M3 12A9 3 0 0 0 21 12\"/></symbol>",
  "<symbol id=\"iChevronRight\" viewBox=\"0 0 24 24\"><path d=\"m9 18 6-6-6-6\"/></symbol>",
  "<symbol id=\"iChevronLeft\" viewBox=\"0 0 24 24\"><path d=\"m15 18-6-6 6-6\"/></symbol>",
  "<symbol id=\"iArrowRight\" viewBox=\"0 0 24 24\"><path d=\"M5 12h14\"/><path d=\"m12 5 7 7-7 7\"/></symbol>",
  "<symbol id=\"iArrowDown\" viewBox=\"0 0 24 24\"><path d=\"M12 5v14\"/><path d=\"m19 12-7 7-7-7\"/></symbol>",
  "<symbol id=\"iArrowUp\" viewBox=\"0 0 24 24\"><path d=\"m5 12 7-7 7 7\"/><path d=\"M12 19V5\"/></symbol>",
  "<symbol id=\"iArrowUpRight\" viewBox=\"0 0 24 24\"><path d=\"M7 7h10v10\"/><path d=\"M7 17 17 7\"/></symbol>",
  "<symbol id=\"iArrowDownRight\" viewBox=\"0 0 24 24\"><path d=\"m7 7 10 10\"/><path d=\"M17 7v10H7\"/></symbol>",
  "<symbol id=\"iSearch\" viewBox=\"0 0 24 24\"><path d=\"m21 21-4.34-4.34\"/><circle cx=\"11\" cy=\"11\" r=\"8\"/></symbol>",
  "<symbol id=\"iSlidersHorizontal\" viewBox=\"0 0 24 24\"><path d=\"M10 5H3\"/><path d=\"M12 19H3\"/><path d=\"M14 3v4\"/><path d=\"M16 17v4\"/><path d=\"M21 12h-9\"/><path d=\"M21 19h-5\"/><path d=\"M21 5h-7\"/><path d=\"M8 10v4\"/><path d=\"M8 12H3\"/></symbol>",
  "<symbol id=\"iX\" viewBox=\"0 0 24 24\"><path d=\"M18 6 6 18\"/><path d=\"m6 6 12 12\"/></symbol>",
  "<symbol id=\"iGlobe\" viewBox=\"0 0 24 24\"><circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20\"/><path d=\"M2 12h20\"/></symbol>",
  "<symbol id=\"iBriefcaseBusiness\" viewBox=\"0 0 24 24\"><path d=\"M12 12h.01\"/><path d=\"M16 6V4a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v2\"/><path d=\"M22 13a18.15 18.15 0 0 1-20 0\"/><rect width=\"20\" height=\"14\" x=\"2\" y=\"6\" rx=\"2\"/></symbol>",
  "<symbol id=\"iFileCode2\" viewBox=\"0 0 24 24\"><path d=\"M4 12.15V4a2 2 0 0 1 2-2h8a2.4 2.4 0 0 1 1.706.706l3.588 3.588A2.4 2.4 0 0 1 20 8v12a2 2 0 0 1-2 2h-3.35\"/><path d=\"M14 2v5a1 1 0 0 0 1 1h5\"/><path d=\"m5 16-3 3 3 3\"/><path d=\"m9 22 3-3-3-3\"/></symbol>",
  "<symbol id=\"iUsersRound\" viewBox=\"0 0 24 24\"><path d=\"M18 21a8 8 0 0 0-16 0\"/><circle cx=\"10\" cy=\"8\" r=\"5\"/><path d=\"M22 20c0-3.37-2-6.5-4-8a5 5 0 0 0-.45-8.3\"/></symbol>",
  "<symbol id=\"iClock3\" viewBox=\"0 0 24 24\"><circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"M12 6v6h4\"/></symbol>",
  "<symbol id=\"iCalendarDays\" viewBox=\"0 0 24 24\"><path d=\"M8 2v4\"/><path d=\"M16 2v4\"/><rect width=\"18\" height=\"18\" x=\"3\" y=\"4\" rx=\"2\"/><path d=\"M3 10h18\"/><path d=\"M8 14h.01\"/><path d=\"M12 14h.01\"/><path d=\"M16 14h.01\"/><path d=\"M8 18h.01\"/><path d=\"M12 18h.01\"/><path d=\"M16 18h.01\"/></symbol>",
  "<symbol id=\"iCircleCheck\" viewBox=\"0 0 24 24\"><circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"m9 12 2 2 4-4\"/></symbol>",
  "<symbol id=\"iCircleHelp\" viewBox=\"0 0 24 24\"><circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3\"/><path d=\"M12 17h.01\"/></symbol>",
  "<symbol id=\"iCircleAlert\" viewBox=\"0 0 24 24\"><circle cx=\"12\" cy=\"12\" r=\"10\"/><line x1=\"12\" x2=\"12\" y1=\"8\" y2=\"12\"/><line x1=\"12\" x2=\"12.01\" y1=\"16\" y2=\"16\"/></symbol>",
  "<symbol id=\"iInfo\" viewBox=\"0 0 24 24\"><circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"M12 16v-4\"/><path d=\"M12 8h.01\"/></symbol>",
  "<symbol id=\"iListFilter\" viewBox=\"0 0 24 24\"><path d=\"M2 5h20\"/><path d=\"M6 12h12\"/><path d=\"M9 19h6\"/></symbol>",
  "<symbol id=\"iArrowLeft\" viewBox=\"0 0 24 24\"><path d=\"m12 19-7-7 7-7\"/><path d=\"M19 12H5\"/></symbol>",
  "<symbol id=\"iRotateCcw\" viewBox=\"0 0 24 24\"><path d=\"M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8\"/><path d=\"M3 3v5h5\"/></symbol>",
  "<symbol id=\"iFileSpreadsheet\" viewBox=\"0 0 24 24\"><path d=\"M6 22a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h8a2.4 2.4 0 0 1 1.704.706l3.588 3.588A2.4 2.4 0 0 1 20 8v12a2 2 0 0 1-2 2z\"/><path d=\"M14 2v5a1 1 0 0 0 1 1h5\"/><path d=\"M8 13h2\"/><path d=\"M14 13h2\"/><path d=\"M8 17h2\"/><path d=\"M14 17h2\"/></symbol>",
  "<symbol id=\"iCheck\" viewBox=\"0 0 24 24\"><path d=\"M20 6 9 17l-5-5\"/></symbol>",
  "<symbol id=\"iCircleDashed\" viewBox=\"0 0 24 24\"><path d=\"M10.1 2.182a10 10 0 0 1 3.8 0\"/><path d=\"M13.9 21.818a10 10 0 0 1-3.8 0\"/><path d=\"M17.609 3.721a10 10 0 0 1 2.69 2.7\"/><path d=\"M2.182 13.9a10 10 0 0 1 0-3.8\"/><path d=\"M20.279 17.609a10 10 0 0 1-2.7 2.69\"/><path d=\"M21.818 10.1a10 10 0 0 1 0 3.8\"/><path d=\"M3.721 6.391a10 10 0 0 1 2.7-2.69\"/><path d=\"M6.391 20.279a10 10 0 0 1-2.69-2.7\"/></symbol>",
  "<symbol id=\"iTrendingDown\" viewBox=\"0 0 24 24\"><path d=\"M16 17h6v-6\"/><path d=\"m22 17-8.5-8.5-5 5L2 7\"/></symbol>",
  "<symbol id=\"iCheckCheck\" viewBox=\"0 0 24 24\"><path d=\"M18 6 7 17l-5-5\"/><path d=\"m22 10-7.5 7.5L13 16\"/></symbol>",
  "<symbol id=\"iLayers3\" viewBox=\"0 0 24 24\"><path d=\"M12.83 2.18a2 2 0 0 0-1.66 0L2.6 6.08a1 1 0 0 0 0 1.83l8.58 3.91a2 2 0 0 0 1.66 0l8.58-3.9a1 1 0 0 0 0-1.83z\"/><path d=\"M2 12a1 1 0 0 0 .58.91l8.6 3.91a2 2 0 0 0 1.65 0l8.58-3.9A1 1 0 0 0 22 12\"/><path d=\"M2 17a1 1 0 0 0 .58.91l8.6 3.91a2 2 0 0 0 1.65 0l8.58-3.9A1 1 0 0 0 22 17\"/></symbol>",
  "<symbol id=\"iServer\" viewBox=\"0 0 24 24\"><rect width=\"20\" height=\"8\" x=\"2\" y=\"2\" rx=\"2\" ry=\"2\"/><rect width=\"20\" height=\"8\" x=\"2\" y=\"14\" rx=\"2\" ry=\"2\"/><line x1=\"6\" x2=\"6.01\" y1=\"6\" y2=\"6\"/><line x1=\"6\" x2=\"6.01\" y1=\"18\" y2=\"18\"/></symbol>",
  "<symbol id=\"iShieldCheck\" viewBox=\"0 0 24 24\"><path d=\"M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z\"/><path d=\"m9 12 2 2 4-4\"/></symbol>",
  "<symbol id=\"iChartNoAxesCombined\" viewBox=\"0 0 24 24\"><path d=\"M12 16v5\"/><path d=\"M16 14v7\"/><path d=\"M20 10v11\"/><path d=\"m22 3-8.646 8.646a.5.5 0 0 1-.708 0L9.354 8.354a.5.5 0 0 0-.707 0L2 15\"/><path d=\"M4 18v3\"/><path d=\"M8 14v7\"/></symbol>",
  "<symbol id=\"iTimer\" viewBox=\"0 0 24 24\"><line x1=\"10\" x2=\"14\" y1=\"2\" y2=\"2\"/><line x1=\"12\" x2=\"15\" y1=\"14\" y2=\"11\"/><circle cx=\"12\" cy=\"14\" r=\"8\"/></symbol>",
  "<symbol id=\"iCircleMinus\" viewBox=\"0 0 24 24\"><circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"M8 12h8\"/></symbol>",
  "<symbol id=\"iEllipsis\" viewBox=\"0 0 24 24\"><circle cx=\"12\" cy=\"12\" r=\"1\"/><circle cx=\"19\" cy=\"12\" r=\"1\"/><circle cx=\"5\" cy=\"12\" r=\"1\"/></symbol>",
  "<symbol id=\"iCircleX\" viewBox=\"0 0 24 24\"><circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"m15 9-6 6\"/><path d=\"m9 9 6 6\"/></symbol>",
  "<symbol id=\"iChevronUp\" viewBox=\"0 0 24 24\"><path d=\"m18 15-6-6-6 6\"/></symbol>",
  "<symbol id=\"iExternalLink\" viewBox=\"0 0 24 24\"><path d=\"M15 3h6v6\"/><path d=\"M10 14 21 3\"/><path d=\"M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6\"/></symbol>",
  "<symbol id=\"iFlaskConical\" viewBox=\"0 0 24 24\"><path d=\"M14 2v6a2 2 0 0 0 .245.96l5.51 10.08A2 2 0 0 1 18 22H6a2 2 0 0 1-1.755-2.96l5.51-10.08A2 2 0 0 0 10 8V2\"/><path d=\"M6.453 15h11.094\"/><path d=\"M8.5 2h7\"/></symbol>",
  "<symbol id=\"iPlay\" viewBox=\"0 0 24 24\"><path d=\"M5 5a2 2 0 0 1 3.008-1.728l11.997 6.998a2 2 0 0 1 .003 3.458l-12 7A2 2 0 0 1 5 19z\"/></symbol>",
  "<symbol id=\"iArrowDownToLine\" viewBox=\"0 0 24 24\"><path d=\"M12 17V3\"/><path d=\"m6 11 6 6 6-6\"/><path d=\"M19 21H5\"/></symbol>",
  "<symbol id=\"iScale\" viewBox=\"0 0 24 24\"><path d=\"M12 3v18\"/><path d=\"m19 8 3 8a5 5 0 0 1-6 0zV7\"/><path d=\"M3 7h1a17 17 0 0 0 8-2 17 17 0 0 0 8 2h1\"/><path d=\"m5 8 3 8a5 5 0 0 1-6 0zV7\"/><path d=\"M7 21h10\"/></symbol>",
  "<symbol id=\"iMoveRight\" viewBox=\"0 0 24 24\"><path d=\"M18 8L22 12L18 16\"/><path d=\"M2 12H22\"/></symbol>",
  "<symbol id=\"iListChecks\" viewBox=\"0 0 24 24\"><path d=\"M13 5h8\"/><path d=\"M13 12h8\"/><path d=\"M13 19h8\"/><path d=\"m3 17 2 2 4-4\"/><path d=\"m3 7 2 2 4-4\"/></symbol>"
].join('');

/*
ISC License

Copyright (c) 2026 Lucide Icons and Contributors

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

---

The following Lucide icons are derived from the Feather project:

airplay, alert-circle, alert-octagon, alert-triangle, aperture, arrow-down-circle, arrow-down-left, arrow-down-right, arrow-down, arrow-left-circle, arrow-left, arrow-right-circle, arrow-right, arrow-up-circle, arrow-up-left, arrow-up-right, arrow-up, at-sign, calendar, cast, check, chevron-down, chevron-left, chevron-right, chevron-up, chevrons-down, chevrons-left, chevrons-right, chevrons-up, circle, clipboard, clock, code, columns, command, compass, corner-down-left, corner-down-right, corner-left-down, corner-left-up, corner-right-down, corner-right-up, corner-up-left, corner-up-right, crosshair, database, divide-circle, divide-square, dollar-sign, download, external-link, feather, frown, hash, headphones, help-circle, info, italic, key, layout, life-buoy, link-2, link, loader, lock, log-in, log-out, maximize, meh, minimize, minimize-2, minus-circle, minus-square, minus, monitor, moon, more-horizontal, more-vertical, move, music, navigation-2, navigation, octagon, pause-circle, percent, plus-circle, plus-square, plus, power, radio, rss, search, server, share, shopping-bag, sidebar, smartphone, smile, square, table-2, tablet, target, terminal, trash-2, trash, triangle, tv, type, upload, x-circle, x-octagon, x-square, x, zoom-in, zoom-out

The MIT License (MIT) (for the icons listed above)

Copyright (c) 2013-present Cole Bemis

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/
