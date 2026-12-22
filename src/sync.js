// Источники данных: папка с разрешением на чтение, CSV рядом с веб-страницей,
// разовый импорт для текущей вкладки или встроенный учебный пример.
const canLink=typeof window.showDirectoryPicker==='function';
const onSite=location.protocol==='http:'||location.protocol==='https:';
const storageKey='rangir:v1:'+location.pathname;
const fileNames=['Сканер.csv','Паспорта.csv'];
const maxSize=8*1024*1024;
let live=null, selection=0, storageWarning='';
let previousSource=null;
const exampleKey=storageKey+':bdu';
const sourceBar=$('#sourcebar');
function sourceStatus(message,failed=false){
  const button=(action,label)=>`<button class="link" data-action="${action}">${label}</button>`;
  const actions=[];
  if(failed&&!db)actions.push(button('bdu','БДУ ФСТЭК'));
  if(live)actions.push(button('refresh',live.permission?'Разрешить чтение':'Обновить сейчас'));
  if(canLink)actions.push(button('link',live?.folder?'Сменить папку':'Подключить папку'));
  if(onSite&&(!live||live.folder))actions.push(button('site','CSV сайта'));
  if(failed||!canLink&&!live)actions.push(button('import','Загрузить CSV'));
  if(live||sourceName==='Свои данные')actions.push(button('demo','Учебный набор'));
  sourceBar.classList.toggle('failed',failed);
  const brief=!failed&&!storageWarning&&!live&&sourceName==='Учебные данные';
  $('#quick-folder').hidden=!(brief && canLink && !onSite);
  sourceBar.hidden=brief && !onSite;
  sourceBar.innerHTML=sourceBar.hidden?'':`<span>${esc(message)} ${esc(storageWarning)}</span><div>${actions.join('')}</div>`;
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
  previousSource=null;
  try{sessionStorage.removeItem(exampleKey);}catch{}
  try{sessionStorage.removeItem(storageKey);}catch{}
  folderStore('delete').catch(()=>{});
}
function useDemo(){
  clearSource();
  load(makeDemo(),'Учебные данные');
  sourceStatus('Учебный набор');
}
// Просмотр примера не стирает разовый импорт или сохранённый доступ к папке.
function showBdu(){
  if(sourceName==='БДУ ФСТЭК')return;
  if(db)previousSource={db,sourceName,live,storageWarning,view:{...state,filters:{...state.filters}}};
  live=null;selection++;storageWarning='';
  const data=Bdu.example();
  load(data,'БДУ ФСТЭК');
  try{sessionStorage.setItem(exampleKey,'1');}catch{}
  $('#quick-folder').hidden=true;
  sourceBar.hidden=false;
  sourceBar.classList.remove('failed');
  sourceBar.innerHTML=`<span><b>Примеры БДУ</b> · ${cnt(data.scan.length)} с реальными CVE и CVSS 3.1. Системы учебные. Источники в карточках.</span>
    <div><button class="link" data-action="catalog">Справочник.csv</button>
    <button class="link" data-action="bdu-scan">Сканер.csv</button>
    <button class="link" data-action="bdu-systems">Паспорта.csv</button></div>`;
}
function leaveBdu(){
  try{sessionStorage.removeItem(exampleKey);}catch{}
  const prev=previousSource;
  previousSource=null;
  if(!prev){
    sourceName='';db=null;
    sourceBar.textContent='Восстанавливаем источник данных…';
    $('.pagehead').hidden=true;$('#body').replaceChildren();$('#foot').textContent='';
    return startData(false);
  }
  live=prev.live;storageWarning=prev.storageWarning;
  load(prev.db,prev.sourceName);
  Object.assign(state,prev.view);
  $('#client').value=state.client;render();
  if(live){
    sourceStatus(live.failed?live.error:live.status||'Проверяем CSV…',live.failed);
    refreshLive();
  }else sourceStatus(sourceName==='Учебные данные'?'Учебный набор':'Копия CSV · без автообновления');
}
function useSnapshot(data){
  load(data,'Свои данные');
  clearSource();
  try{sessionStorage.setItem(storageKey,JSON.stringify(data));}
  catch{storageWarning='Браузер не смог сохранить копию для перезагрузки.';}
  sourceStatus('Копия CSV · без автообновления');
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
      src.status=label+' · Обновление каждые '+(folder?'2 секунды':'10 секунд')+' · '+new Date().toLocaleTimeString('ru-RU');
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
async function startData(restoreExample=true){
  const initial=selection;
  try{
    if(restoreExample&&sessionStorage.getItem(exampleKey)==='1'){showBdu();return;}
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
