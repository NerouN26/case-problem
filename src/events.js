function importDialog(){
  openModal('Загрузка CSV',`${canLink?`<button class="link folder-link" data-action="link">${ic('Database')} Подключить папку</button>`:''}
   <div class="sample-links"><span>Пример с CVSS</span>
     <button class="link" data-action="bdu-scan">Сканер.csv</button>
     <button class="link" data-action="bdu-systems">Паспорта.csv</button>
   </div>
   <form id="importform">
   <div class="filepair">
     <label>Выгрузка сканера<input type="file" id="scan-file" accept=".csv,text/csv" required></label>
     <button class="link" type="button" data-action="scan">${ic('Download')} Пример · 360 записей</button>
     <label>Паспорта систем<input type="file" id="sys-file" accept=".csv,text/csv" required></label>
     <button class="link" type="button" data-action="systems">${ic('Download')} Пример · 18 систем</button>
   </div>
   <label class="without"><input type="checkbox" id="no-passports">Без паспортов · все записи на уточнение</label>
   <details><summary>Формат CSV</summary>
   <p>UTF-8 или Windows-1251. Разделитель — точка с запятой, запятая или табуляция.</p>
   <b>Сканер</b><code>${Engine.scanFields.join(';')}</code>
   <p>Дополнительно можно указать bdu_id, cve_id, cvss_score и cvss_version. Для поиска по справочнику достаточно одного BDU или CVE, в том числе в vuln_id. Если score пуст, берём подтверждённый или указанный в CSV балл CVSS с версией. Ссылку на ФСТЭК создаём по коду BDU.</p>
   <b>Паспорта</b><code>${Engine.sysFields.join(';')}</code>
   <p>В поле critical укажите, критична ли система для продаж.</p>
   <p>score от 0 до 10, до одной цифры после запятой. Признаки — да / нет, 1 / 0 или true / false. Неизвестные значения остаются пустыми. Поле published необязательно. Пара client и system_id уникальна в паспортах.</p>
   <p>Подключение папки требует файлов «Сканер.csv» и «Паспорта.csv». Разовая загрузка обновляется вручную.</p></details>
   <div id="importError" role="alert" hidden></div>
   <div class="dialogbtn"><button class="btn" type="button" data-action="demo">${ic('RotateCcw')} Демо</button><button type="submit" class="btn blue">Построить очередь</button></div>
   </form>`,true,'FileSpreadsheet');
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
    'Сервис':r.source.service,'Сканер':r.fromCVSS||r.score===null?'':num(r.score),'Итог':r.total===null?'':num(r.total),
    'BDU':r.ref.bdu,'CVE':r.ref.cve,'CVSS':r.ref.score===null?'':num(r.ref.score),
    'Версия CVSS':r.ref.version,'Карточка ФСТЭК':r.ref.card,'Источник CVSS':r.ref.url||r.ref.source,
    'Источник пары BDU и CVE':r.ref.cveSource||r.ref.url||r.ref.source,
    'Основа расчёта':r.score===null?'':r.fromCVSS?'CVSS':'Сканер',
    'Значение для расчёта':r.score===null?'':num(r.score),
    'BDU в CSV':r.source.bdu_id,'CVE в CSV':r.source.cve_id,
    'CVSS в CSV':r.source.cvss_score,'Версия в CSV':r.source.cvss_version,
    'Приоритет':groups[r.group],'Обоснование':r.explanation,'Описание':r.source.description,
    'Назначение':r.passport?.purpose,'Последствия простоя':r.passport?.downtime,
    'Доступно из интернета':r.passport?.internet,'Критично для продаж':r.passport?.critical,'Есть персональные данные':r.passport?.personal_data,
    'Способ эксплуатации опубликован':r.source.published,
    'Надбавка за сочетание факторов':r.pairBonus??'','№ записи сканера':r.idx+1,
    'Исходная оценка':r.source.score,'Где проверить':reviewHint(r)
  });
  const result=comparison?[simulation.old,simulation.modern].flatMap((plan,i)=>plan.selected.map((r,j)=>({
    'План':i?'Новая очередь':'По сканеру','Шаг':j+1,...base(r),
    'Критичных для продаж систем с доступом из интернета до':simulation.before,'Критичных для продаж систем с доступом из интернета после':plan.after,
    'Остаток срочных задач на критичной для продаж системе с доступом из интернета':plan.remaining.get(r.key)??''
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
  if(d.remove!==undefined){
    delete state.filters[d.remove];state.page=1;table();return;
  }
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
  if(d.limit){
    if(+d.limit===state.limit)return;
    const focus=target.matches(':focus-visible');
    state.limit=+d.limit;render();
    if(focus) document.querySelector('[data-limit="'+state.limit+'"]').focus({preventScroll:true});
    return;
  }
  const row=target.closest('[data-row]');
  if(row){detail(+row.dataset.row);return;}
  switch(d.action){
    case 'bdu':
      if(sourceName==='БДУ ФСТЭК')leaveBdu();else showBdu();
      window.scrollTo(0,0);break;
    case 'bdu-scan': download('Сканер БДУ.csv',Engine.csv(Bdu.example().scan,Engine.extendedFields));break;
    case 'bdu-systems': download('Паспорта БДУ.csv',Engine.csv(Bdu.example().systems,Engine.sysFields));break;
    case 'catalog': {
      const entries=Bdu.catalog();
      download('Справочник.csv',Engine.csv(entries,Object.keys(entries[0])));break;
    }
    case 'summary':
      summaryExpanded=!summaryExpanded;
      target.setAttribute('aria-expanded',String(summaryExpanded));
      break;
    case 'export': exportCSV();break;
    case 'guide': openGuide();break;
    case 'import': importDialog();break;
    case 'close': modal.close();break;
    case 'ten': state.limit=10;navigate('compare');break;
    case 'reset': resetFilters();render();break;
    case 'filters': filterDialog();break;
    case 'clearExtra': modal.close();state.filters={};state.issue='';state.page=1;table();break;
    case 'why': openModal('Факторы приоритета',factorKey()+'<p>Цветной значок — фактор подтверждён. Серый — отсутствует. Знак вопроса — нет сведений.</p><button class="link space" data-view="rules">Все правила '+ic('ArrowRight')+'</button>');break;
    case 'demo': useDemo();modal.close();window.scrollTo(0,0);toast('Учебный набор восстановлен');break;
    case 'link': chooseFolder();break;
    case 'site': beginLive(null);break;
    case 'refresh': refreshLive(true);break;
    case 'scan': download('Сканер.csv',Engine.csv(makeDemo().scan,Engine.scanFields));break;
    case 'systems': download('Паспорта.csv',Engine.csv(makeDemo().systems,Engine.sysFields));break;
  }
});
