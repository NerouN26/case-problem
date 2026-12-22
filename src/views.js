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
