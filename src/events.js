function importDialog(){
  openModal('Загрузить данные',`<p>Выберите две таблицы. Файлы обрабатываются в браузере и действуют до обновления страницы.</p>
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
    const read=async(selector,kind)=>{
      const file=$(selector).files[0];
      if(file.size>8*1024*1024)throw new Error('Для учебного приложения выберите CSV до 8 МБ.');
      const bytes=await file.arrayBuffer();
      let text;
      try{text=new TextDecoder('utf-8',{fatal:true}).decode(bytes);}
      catch{text=new TextDecoder('windows-1251').decode(bytes);}
      return Engine.parseCSV(text,kind);
    };
    try{
      submit.disabled=true;
      const [scan,systems]=await Promise.all([read('#scan-file','scan'),$('#no-passports').checked?[]:read('#sys-file','systems')]);
      if(!form.isConnected||!modal.open)return;
      load({scan,systems},'Свои данные');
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
    case 'demo': load(makeDemo(),'Учебные данные');modal.close();window.scrollTo(0,0);toast('Учебный набор восстановлен');break;
    case 'scan': download('Сканер.csv',Engine.csv(makeDemo().scan,Engine.scanFields));break;
    case 'systems': download('Паспорта.csv',Engine.csv(makeDemo().systems,Engine.sysFields));break;
  }
});
load(makeDemo(),'Учебные данные');
