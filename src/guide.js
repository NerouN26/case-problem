// Снимки сделаны на учебных данных и встроены в сборку.
const guideSteps=[
  ['Загрузите данные','Выберите «БДУ ФСТЭК» для примера с CVSS или «Загрузить CSV» для своих таблиц. Для автообновления в Chrome или Edge подключите папку с двумя файлами.','Поля загрузки сканера и паспортов'],
  ['Выберите группу','Нажмите на сектор диаграммы или строку справа. В группе «Уточнить» собраны записи с неполными данными.','Группы приоритета и число записей'],
  ['Отберите записи','Выберите клиента, затем откройте «Фильтры». Число на кнопке «Показать» меняется вместе с условиями.','Система и условия фильтрации'],
  ['Проверьте балл','В карточке видны факторы риска. Для записей БДУ можно сверить CVE, оценку и версию CVSS по ссылкам. Если score пуст, основой служит CVSS.','Расчёт оценки для кассового сервера'],
  ['Сравните планы','В «Сравнении» задайте недельный лимит. Ноль на шкале системы означает, что все её срочные задачи вошли в план.','Остаток срочных задач по двум планам'],
  ['Сохраните результат','«Экспорт CSV» выгружает все страницы с учётом фильтров. «Планы в CSV» сохраняет оба плана для выбранного клиента.','Выбор клиента и экспорт очереди']
];
function guideImage(i){
  return document.documentElement.dataset.theme==='dark'?DARK_GUIDE_IMAGES[i]:GUIDE_IMAGES[i];
}
function enlargeStep(i){
  const [title,,alt]=guideSteps[i];
  const viewer=document.createElement('dialog');
  viewer.className='image-viewer';
  viewer.setAttribute('aria-label',title);
  viewer.innerHTML=`<div class="dialogtop"><h2>${title}</h2><button class="bare" autofocus aria-label="Вернуться к шагу">${ic('X')}</button></div>
    <div class="pan-image" tabindex="0"><img src="${guideImage(i)}" alt="${alt}"></div>`;
  document.body.append(viewer);
  viewer.addEventListener('close',()=>viewer.remove(),{once:true});
  viewer.addEventListener('click',e=>{
    if(e.target===viewer||e.target.closest('button'))viewer.close();
  });
  viewer.showModal();
}
function openGuide(){
  openModal('Справка',`<div class="guide-screen" aria-live="polite"></div>
    <div class="guide-actions">
      <button type="button" class="btn prev">${ic('ArrowLeft')} Назад</button>
      <div class="steps">${guideSteps.map((step,i)=>`<button type="button" aria-label="Шаг ${i+1}" data-step="${i}"></button>`).join('')}</div>
      <button type="button" class="btn blue next"></button>
    </div>`,true,'CircleHelp');
  modal.classList.add('guide');
  let i=0;
  const prev=$('.guide-actions .prev'), next=$('.guide-actions .next');
  function show(step){
    i=Math.max(0,Math.min(guideSteps.length-1,step));
    const [title,copy,alt]=guideSteps[i];
    $('.guide-screen').innerHTML=`<button class="guide-preview" type="button" aria-label="Увеличить изображение · ${alt}"><img src="${guideImage(i)}" alt="${alt}"><span>${ic('Search')}</span></button>
      <div class="guide-step">Шаг ${i+1} из ${guideSteps.length}</div><h3>${title}</h3><p>${copy}</p>`;
    $('.guide-preview').onclick=()=>enlargeStep(i);
    prev.disabled=i===0;
    next.innerHTML=i===guideSteps.length-1?'Готово '+ic('Check'):'Далее '+ic('ArrowRight');
    modal.querySelectorAll('[data-step]').forEach((el,k)=>el.setAttribute('aria-current',k===i?'step':'false'));
    modal.scrollTop=0;
  }
  prev.onclick=()=>show(i-1);
  next.onclick=()=>i===guideSteps.length-1?modal.close():show(i+1);
  modal.querySelectorAll('[data-step]').forEach(el=>el.onclick=()=>show(+el.dataset.step));
  modal.onkeydown=e=>{
    if(e.key==='ArrowRight'||e.key==='ArrowLeft'){
      e.preventDefault();show(i+(e.key==='ArrowRight'?1:-1));
    }
  };
  show(0);
}
