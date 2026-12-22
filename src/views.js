function comparisonView(){
  const s=simulation;
  const assessed=scoped.filter(r=>r.group!==3).length;
  const summary=(plan,modern)=>{
    const metric=(key,n)=>counter((modern?'modern-':'old-')+key,n);
    return `<article class="card plan-overview ${modern?'modern':'baseline'}">
      <div class="plan-title"><span>${ic(modern?'Layers3':'ListOrdered')}</span><h2>${modern?'Новая очередь':'По сканеру'}</h2>
      <span class="plan-tag">${modern?'По итоговому баллу':'Оценка от 9,0'}</span></div>
      <div class="big">${metric('before',s.before)} ${ic('MoveRight')} ${metric('after',plan.after)}
        <small>Вышли из группы · ${metric('out',plan.out)}</small>
      </div>
      <p>Критичные для продаж системы в интернете со срочными задачами</p>
      <div class="progress" aria-hidden="true"><div class="barfill" data-bar="${modern?'new':'old'}" data-fraction="${plan.after/(s.before||1)}"></div></div>
      <div class="metrics"><span>В плане<b>${metric('count',plan.selected.length)} из ${state.limit}</b></span><span>Из них срочных<b>${metric('fixed',plan.fixed)}</b></span><span>Срочных останется<b>${metric('left',plan.urgentLeft)}</b></span></div>
    </article>`;
  };
  const list=(plan,modern)=>{
    const rows=plan.selected;
    const entries=rows.map((r,i)=>`<button class="planrow" data-row="${r.idx}">
      <span class="plan-place">${i+1}</span>
      <span class="plan-id"><b>${esc(r.source.vuln_id)}</b><span class="sub">${esc(r.source.system_id)} · ${esc(clientName(r))}</span></span>
      <span class="plan-score">${num(modern?r.total:r.score)}<span class="sub">${modern?'итог':r.fromCVSS?'CVSS':'сканер'}</span></span>
      ${badge(r.group,r)}${ic('ChevronRight')}</button>`).join('');
    return `<section class="card plan-list ${modern?'new-plan':'old-plan'}">
      <div class="plan-band">${ic(modern?'Layers3':'ListOrdered')}<h2>${modern?'План по новой очереди':'План по сканеру'}</h2><b>${rows.length}</b></div>
      ${entries||'<p class="plan-empty">Нет подходящих задач</p>'}
    </section>`;
  };
  function system([key,r],i){
    const track=(plan,modern)=>{
      const left=plan.remaining.get(key);
      const id=(modern?'q':'s')+i;
      return `<div class="track ${modern?'new-plan':'old-plan'}">
        <span>${modern?'Очередь':'Сканер'}</span>
        <div class="rail" aria-hidden="true"><div class="barfill" data-bar="${id}" data-fraction="${left/r.before}"></div></div>
        <b class="${left?'':'solved'}">${left?'':ic('CircleCheck')}${counter('system-'+id,left)}</b>
      </div>`;
    };
    return `<article class="system-card">
      <div class="system-head">${ic('Server')}<h3>${esc(r.source.system_id)}</h3><span>Сейчас <b>${r.before}</b></span></div>
      <div class="system-info">${esc(r.passport.purpose||'Без названия')} · ${esc(r.source.client)}</div>
      <div class="tracks">${track(s.old,false)}${track(s.modern,true)}</div>
    </article>`;
  }
  $('#body').innerHTML=`<section class="card capacity">
    <div><h2>Лимит исправлений</h2><p>В расчёте ${assessed} · На уточнении ${scoped.length-assessed}</p></div>
    <div class="limits" aria-label="Исправлений за неделю">${[5,10,20,50].map(n=>`<button data-limit="${n}" aria-pressed="${state.limit===n}">${n}</button>`).join('')}</div>
  </section>
  ${!assessed?'<div class="notice">Нет оценённых записей. Все задачи на уточнении.</div>':''}
  <div class="two compare-cards">${summary(s.old,false)}${summary(s.modern,true)}</div>
  <section class="card systemresult">
    <div class="result-head"><h2>Остаток срочных задач по системам</h2>
    <span>${ic('Globe')} Критичные для продаж системы с доступом из интернета</span></div>
    ${s.monitored.size?`<div class="system-grid">${[...s.monitored].map(system).join('')}</div>`:
      '<p class="plan-empty">В группе «72 часа» нет таких систем.</p>'}
  </section>
  <div class="two plans">${list(s.old,false)}${list(s.modern,true)}</div>`;
}
function pairBonusRow(points){
  return `<div class="keyrow pair-bonus"><span class="factors"><span class="yes">${ic('Layers3')}</span></span>
    <span>За сочетание факторов<span class="sub">${Engine.pairRule.label}</span></span><b>+${points}</b></div>`;
}
function factorKey(){
  return Engine.weights.map(([key,w,yes],i)=>`<div class="keyrow"><span class="factors"><span class="yes f${i}">${ic(factorIcons[i])}</span></span><span>${yes}</span><b>+${w}</b></div>`).join('')+pairBonusRow(Engine.pairRule.points);
}
function rulesView(){
  const unique=new Map();
  for(const row of scoped){
    if(row.group===3)continue;
    if(!unique.has(row.score))unique.set(row.score,new Map());
    unique.get(row.score).set(row.group,row);
  }
  const examples=unique.get(6.8)?.size>=2?unique.get(6.8):[...unique.values()].sort((a,b)=>b.size-a.size)[0];
  const explainExample=r=>{
    const terms=Engine.weights.filter(([key])=>r.flags[key]).map(([,points,label])=>({points,label}));
    if(r.pairBonus)terms.push({points:r.pairBonus,label:'Надбавка за сочетание факторов'});
    return `<button class="example" data-row="${r.idx}">
    <span><b>${esc(r.source.system_id)}</b><span class="sub">${esc(r.source.vuln_id)} · ${esc(clientName(r))}</span></span>
    <span class="math">${num(r.score)} ${terms.map(t=>'+ '+t.points).join(' ')} = <b>${num(r.total)}</b>
      <span class="sub">${terms.map(t=>t.label).join(' · ')||'Без надбавок'}</span>
    </span>${badge(r.group,r)} ${ic('ChevronRight')}</button>`;
  };
  $('#body').innerHTML=`<article class="card formula" aria-label="Формула приоритета">
    <div><span>Базовая оценка</span><strong>0–10</strong></div><b>+</b>
    <div><span>Факторы риска</span><strong>0–${Engine.maxBonus}</strong></div><b>=</b>
    <div><span>Итоговый балл</span><strong>0–${Engine.maxTotal}</strong></div>
  </article>
  <div class="two rule-cards">
    <section class="card panel"><h2>Факторы риска</h2>${factorKey()}</section>
    <section class="card panel"><h2>Сроки и решения</h2>
      ${[`13–${Engine.maxTotal} балла`,'7–12,9 балла','Менее 7 баллов','Не хватает данных'].map((m,i)=>`<div class="threshold">${badge(i)} <span>${m}</span></div>`).join('')}
    </section>
  </div>
  ${examples?.size>1?`<section class="card panel examples"><h2>Оценка сканера ${num([...examples.values()][0].score)} · разные приоритеты</h2>
    ${[...examples.values()].map(explainExample).join('')}</section>`:''}
  <details class="card rule-notes"><summary>Порядок расчёта и требования к данным</summary>
    <dl><dt>Очередь</dt><dd>Сначала больший итоговый балл, при равенстве — оценка сканера, затем порядок строк в CSV.</dd>
    <dt>Связь файлов</dt><dd>Клиент и ID системы. Приоритет из файла игнорируется.</dd>
    <dt>Сочетание факторов</dt><dd>Если система доступна из интернета и способ эксплуатации этой уязвимости опубликован, к баллам за оба признака один раз добавляем ещё ${Engine.pairRule.points} балла.</dd>
    <dt>БДУ и CVSS</dt><dd>Справочник содержит ${Bdu.entries.length} пар BDU и CVE. Для совпадения нужен точный код. Балл CVSS характеризует уязвимость, итог учитывает и систему. Для расчёта берём score, а при пустом поле — CVSS с указанной версией. Две оценки не складываются.</dd>
    <dt>Для оценки</dt><dd>ID уязвимости, сервис, оценка и паспорт с тремя признаками — доступ из интернета, критичность для продаж и персональные данные. Неизвестная публикация даёт 0 баллов.</dd>
    <dt>Повторы</dt><dd>Для одной системы, уязвимости и сервиса учитывается первая совпавшая запись. Разные оценки или сведения о публикации требуют уточнения.</dd>
    <dt>Планы</dt><dd>Сканер берёт оценки от 9,0. Новая очередь берёт срочные задачи, затем плановые. На оба плана влияет выбранный клиент. Поиск и фильтры таблицы действуют только в очереди.</dd>
    <dt>Системы</dt><dd>Система выходит из группы «72 часа», когда в плане учтены все её срочные задачи.</dd></dl>
    <button class="link" data-action="import">${ic('FileSpreadsheet')} Примеры CSV</button>
  </details>`;
}
function openModal(title,content,wide=false,icon='Info'){
  Menus.close();
  modal.onkeydown=null;
  delete modal.dataset.rowIndex;
  modal.className=wide?'wide':'';
  modal.innerHTML=`<div class="dialogtop"><span class="dialog-icon">${ic(icon)}</span><h2 id="modal-title">${esc(title)}</h2><button class="bare" aria-label="Закрыть" data-action="close">${ic('X')}</button></div><div class="dialogbody">${content}</div>`;
  if(!modal.open)modal.showModal();
  modal.scrollTop=0;
}
function reviewHint(r){
  if(r.group!==3)return '';
  const s=r.source;
  const fields=['client','system_id','vuln_id','service'].filter(k=>!s[k]);
  if(r.score===null)fields.push('score');
  const hints=[];
  if(r.ref.error)hints.push('Сверьте bdu_id, cve_id, cvss_score и cvss_version с источником.');
  if(fields.length)hints.push('В выгрузке сканера проверьте '+fields.join(', ')+'.');
  if(r.related)hints.push('Сравните оценку и признак публикации с записью № '+r.related+' в выгрузке сканера.');
  if(!r.passport&&s.client&&s.system_id)hints.push('Сверьте client и system_id с паспортами. Если паспорта нет, запросите его.');
  if(r.passport){
    const missing=['internet','critical','personal_data'].filter(k=>r.flags[k]==null);
    if(missing.length)hints.push('В паспорте системы уточните '+missing.join(', ')+'.');
  }
  return hints.join(' ');
}
function referencePanel(r){
  const ref=r.ref;
  if(!ref.bdu&&!ref.cve&&ref.score===null&&!ref.error)return '';
  const link=(url,title)=>`<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(title)} ↗</a>`;
  const meta=ref.score===null?'Нет оценки':`CVSS ${ref.version} <strong>${num(ref.score)}</strong> из 10`;
  const info=ref.error?'Проверьте исходные поля CSV.':r.fromCVSS?'Поле score пустое. В расчёте использован CVSS.':
    r.score!==null&&ref.score!==null&&r.score!==ref.score?'В расчёте используется оценка сканера '+num(r.score)+'.':'';
  const raw=ref.error?[r.source.bdu_id,r.source.cve_id,r.source.cvss_score,r.source.cvss_version].filter(Boolean).join(' · '):'';
  return `<section class="reference" aria-label="Данные об уязвимости">
    <div class="reference-head"><b>${esc(ref.product||'Уязвимость')}</b><span>${meta}</span></div>
    <div class="reference-links">
      ${ref.card?link(ref.card,ref.bdu+' · ФСТЭК'):''}
      ${ref.cve?link('https://www.cve.org/CVERecord?id='+ref.cve,ref.cve):''}
    </div>
    ${ref.source?`<p>Источник · ${ref.url?link(ref.url,ref.source):esc(ref.source)}${ref.cveSource?' · '+link(ref.cveSource,'НКЦКИ'):''}</p>`:''}
    ${!ref.product&&(ref.cve||ref.bdu)?'<p>Совпадений в локальном справочнике нет.</p>':''}
    ${info?`<p>${esc(info)} ${esc(raw)}</p>`:''}
  </section>`;
}
function detail(idx){
  const r=scoped.find(a=>a.idx===idx),s=r.source,p=r.passport;
  const facts=Engine.weights.map(([key,w,yes,no],i)=>{
    const flag=r.flags[key];
    return `<div class="keyrow"><span class="factors"><span class="f${i} ${flag?'yes':''}">${ic(factorIcons[i])}</span></span><span>${flag==null?unknown[i]:flag?yes:no}</span><b>${r.group===3||flag==null?'—':flag?'+'+w:'0'}</b></div>`;
  }).join('');
  const recommendation=['Устранить в течение 72 часов','Устранить в течение месяца',groups[2],'Уточнить данные до оценки'][r.group];
  openModal(s.vuln_id||'Запись №'+(idx+1),`<div class="decision verdict g${r.group}">
    ${ic(['Clock3','CalendarDays','ShieldCheck','CircleHelp'][r.group])}
    <div><b>${recommendation}</b>${s.description?`<p>${esc(s.description)}</p>`:''}</div></div>
    ${referencePanel(r)}
    <dl>${[['Клиент',s.client],['Система',s.system_id],['Назначение',p?.purpose],['Сервис',s.service],['При простое',p?.downtime]].map(([k,v])=>`<dt>${k}</dt><dd>${esc(v||'Нет данных')}</dd>`).join('')}</dl>
    ${r.reasons.length?`<div class="notice"><b>Запись сканера № ${idx+1}</b><p>${esc(r.reasons.join('. '))}. ${esc(reviewHint(r))}</p>${r.score===null&&s.score?`<p>Исходная оценка «${esc(s.score)}». Допустимы числа от 0 до 10 с точностью до десятых.</p>`:''}</div>`:''}
    <div class="breakdown"><h3>${r.group===3?'Известные сведения':'Расчёт балла'}</h3>
    <div class="keyrow"><span>${r.fromCVSS?'Базовая оценка CVSS '+r.ref.version:'Оценка сканера'}</span><b>${num(r.score)}</b></div>${facts}
    ${r.pairBonus?pairBonusRow(r.pairBonus):''}
    ${r.total!==null?`<div class="decision finalscore g${r.group}"><div><b>Итог из ${Engine.maxTotal} баллов</b><p>${['От 13 баллов','От 7 до 12,9 балла','Менее 7 баллов'][r.group]} · место № ${r.rank}</p></div><strong>${num(r.total)}</strong></div>`:''}
    </div><button class="link space" data-view="rules">Правила оценки ${ic('ArrowRight')}</button>`,false,'ShieldCheck');
  modal.dataset.rowIndex=String(idx);
}
function filterDialog(){
  const sys=new Map(scoped.map(r=>[r.key,[r.source.system_id||'Без ID',clientName(r)].join(' · ')]));
  openModal('Фильтры очереди',`<form id="filterform"><div class="system-field"><label for="system-select-trigger">Система</label><select id="system-select" aria-label="Система" name="system">${opt('','Все системы')}${[...sys].sort((a,b)=>a[1].localeCompare(b[1],'ru')).map(([key,title])=>opt(key,title,state.filters.system===key)).join('')}</select></div>
    ${Engine.weights.map(([key,,yes])=>`<fieldset><legend>${yes}</legend><div class="choices">${[['','Все'],['true','Да'],['false','Нет'],['null','Нет данных']].map(([value,label])=>`<label><input type="radio" name="${key}" value="${value}" ${(state.filters[key]??'')===value?'checked':''}><span>${label}</span></label>`).join('')}</div></fieldset>`).join('')}
    <div class="dialogbtn"><button class="btn danger" type="button" data-action="clearExtra">${ic('RotateCcw')} Снять фильтры</button><button class="btn blue" type="submit">Применить</button></div></form>`,false,'SlidersHorizontal');
  const form=$('#filterform');
  Menus.bind($('#system-select'),'system');
  const selected=()=>Object.fromEntries([...new FormData(form)].filter(([,v])=>v));
  form.onchange=()=>{
    form.querySelector('button.blue').textContent='Показать · '+applyFilters(false,selected()).length;
  };
  form.onchange();
  form.onsubmit=e=>{
    e.preventDefault(); state.filters=selected(); state.page=1;modal.close();table();
  };
}
