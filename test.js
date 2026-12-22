// Запуск: node test.js
const {test}=require('node:test');
const assert=require('node:assert/strict');
const E=require('./src/engine');
const demo=require('./src/demo')();
const ranked=E.rank(demo.scan,demo.systems);
const scan={client:'A',system_id:'X',vuln_id:'001',score:'7.0',service:'web',published:'нет'};
const passport={client:'A',system_id:'X',internet:'нет',critical:'нет',personal_data:'нет'};
const single=(s={},p={})=>E.rank([{...scan,...s}],[{...passport,...p}])[0];
test('Набор и приоритеты',()=>{
  assert.equal(demo.systems.length,18);
  assert.equal(new Set(ranked.map(r=>r.key)).size,19);
  assert.equal(new Set(ranked.map(r=>r.source.vuln_id)).size,360);
  assert.deepEqual(E.labels.map((_,g)=>ranked.filter(r=>r.group===g).length),[106,128,99,27]);
  assert.equal(ranked.filter(r=>r.pairBonus===2).length,49);
  assert.ok(ranked.every(r=>r.explanation.length));
  assert.deepEqual([...new Set(ranked.filter(r=>r.score===6.8&&r.group<3).map(r=>r.group))],[0,1,2]);
});
test('Все 16 сочетаний факторов, их названия и оценка в очереди',()=>{
  const factors=[
    ['critical',3,'Критично для продаж'],
    ['internet',2,'Доступно из интернета'],
    ['personal_data',4,'Есть персональные данные'],
    ['published',2,'Способ эксплуатации опубликован']
  ];
  assert.equal(E.labels[2],'Зафиксированный риск');
  for(let mask=0;mask<16;mask++){
    const sys={},scanData={score:'6,8'};
    let bonus=0;
    for(const [i,[key,w]] of factors.entries()){
      const enabled=Boolean(mask & (1<<i));
      (key==='published'?scanData:sys)[key]=enabled?'да':'нет';
      if(enabled)bonus+=w;
    }
    const r=single(scanData,sys);
    const extra=sys.internet==='да' && scanData.published==='да' ? 2 : 0;
    bonus+=extra;
    assert.equal(r.pairBonus,extra);
    assert.equal(r.total,6.8+bonus);
    assert.equal(r.group,bonus>=7?0:bonus?1:2);
    for(const [i,[,,name]] of factors.entries())
      if(mask & (1<<i)) assert.ok(r.explanation.includes(name),name);
  }
  assert.equal(E.maxBonus,13);
  assert.equal(E.maxTotal,23);
});
test('Надбавка за сочетание срабатывает один раз и может изменить срок',()=>{
  const web={internet:'да'};
  const pair=single({score:'7',published:'да'},web);
  assert.deepEqual([pair.pairBonus,pair.total,pair.group],[2,13,0]);
  assert.match(pair.explanation,/За сочетание.*\+2/);
  assert.equal(single({score:'6,9',published:'1'},web).total,12.9);
  assert.equal(single({score:'1',published:'yes'},web).group,1);
  assert.equal(single({score:'0,9',published:'TRUE'},web).group,2);
  for(const published of ['нет','',undefined,'?']){
    const r=single({published},web);
    assert.deepEqual([r.pairBonus,r.total],[0,9]);
    assert.doesNotMatch(r.explanation,/За сочетание/);
  }
  assert.equal(single({published:'да'}).total,9);
  const incomplete=single({published:'да'},{internet:''});
  assert.deepEqual([incomplete.pairBonus,incomplete.total,incomplete.group],[null,null,3]);
  const cvss=single({score:'',vuln_id:'CVE-2024-40591',published:'да'},web);
  assert.deepEqual([cvss.fromCVSS,cvss.pairBonus,cvss.total],[true,2,14.8]);
});
test('Пороги, десятичная запятая и точность',()=>{
  const flags={internet:'1',critical:'TRUE',personal_data:'да'};
  for(const [score,p,group] of [['0',{},2],['6,9',{},2],['7.0',{},1],['3.9',flags,1],['4.0',flags,0],['10',flags,0],['10.1',{},3],['-1',{},3],['1.23',{},3],['',{},3],['пять',{},3]]){
    assert.equal(single({score},p).group,group);
  }
  assert.equal(single({score:'10',published:'yes'},flags).total,23);
});
test('Данные не подставляются, необязательный признак не трактуется как «нет»',()=>{
  for(const key of ['internet','critical','personal_data']){
    for(const val of ['','?',undefined,'не знаю']){
      const r=single({},{[key]:val});assert.equal(r.group,3); assert.equal(r.total,null);
    }
  }
  for(const k of ['client','system_id','service','vuln_id','score'])assert.equal(single({[k]:''}).group,3);
  assert.equal(single({published:''}).flags.published,null);
  assert.doesNotMatch(single({published:''}).explanation,/опубликован/);
  assert.equal(E.rank([scan],[])[0].group,3);
  assert.throws(()=>E.rank([scan],[passport,passport]),/Повтор/);
});
test('Система выходит только после последней срочной позиции, учитывается клиент',()=>{
  const systems=['A','B'].map(client=>({...passport,client,internet:'да',critical:'да'}));
  const rows=E.rank(['A','A','B'].map((client,i)=>({...scan,client,score:'9.0',vuln_id:String(i)})),systems);
  assert.equal(E.simulate(rows,1).before,2);
  assert.equal(E.simulate(rows,1).modern.after,2);
  assert.equal(E.simulate(rows,2).modern.after,1);
  assert.equal(E.simulate(rows,10).modern.after,0);
  assert.equal(E.simulate(rows,10).old.after,0);
  assert.equal(E.simulate(rows,10).modern.selected.length,3);
  assert.equal(E.simulate([single({score:'1'}),single({service:'',score:'10'})]).modern.selected.length,0);
  assert.equal(E.simulate([single({score:'10',service:''})]).old.selected.length,0);
});
test('Неделя рассчитана повторным независимым подсчётом остатка',()=>{
  for(const rows of [ranked,...[...new Set(ranked.map(r=>r.source.client))].map(c=>ranked.filter(r=>r.source.client===c))]){
    for(const limit of [5,10,20,50]){
      const s=E.simulate(rows,limit);
      for(const plan of [s.old,s.modern]){
        const left=rows.filter(r=>!plan.selected.includes(r)&&r.group===0);
        const unique=new Set(left.filter(r=>r.passport.critical==='да'&&r.passport.internet==='да').map(r=>r.key));
        assert.equal(plan.after,unique.size);
        assert.equal(plan.urgentLeft,left.length);
        assert.ok(plan.selected.length<=limit);
        assert.ok(plan.selected.every(r=>r.group<2));
      }
    }
  }
  const s=E.simulate(ranked);
  assert.deepEqual([s.before,s.old.after,s.modern.after,s.old.fixed,s.modern.fixed],[6,6,6,1,10]);
  assert.deepEqual([s.old.urgentLeft,s.modern.urgentLeft,s.modern.out],[105,96,0]);
  assert.deepEqual(ranked.slice(0,3).map(r=>r.total),[22.8,22.6,22.5]);
  assert.ok([...s.monitored.keys()].every(key=>s.modern.remaining.get(key)>0));
});
test('Обмен CSV, BOM, переносы, кавычки и формулы',()=>{
  assert.deepEqual(E.parseCSV(E.csv(demo.scan,E.scanFields),'scan'),demo.scan);
  assert.deepEqual(E.parseCSV(E.csv(demo.systems,E.sysFields),'systems'),demo.systems);
  const x={...scan,description:'тест;\n"кавычки"'};
  assert.equal(E.parseCSV(E.csv([x],E.scanFields),'scan')[0].description,x.description);
  assert.ok(E.csv([{name:'=1+1'}],['name']).includes("'=1+1"));
  assert.throws(()=>E.parseCSV('test,123','scan'),/столбцов/);
  assert.throws(()=>E.parseCSV('client,system_id,vuln_id,score\nA,X,1,"7','scan'),/кавычки/);
  assert.throws(()=>E.parseCSV('client,system_id,vuln_id,score\nA,X,1','scan'),/полей/);
});
test('Готовый приоритет и неподдерживаемые колонки игнорируются',()=>{
  const rows=E.parseCSV('client,system_id,vuln_id,score,service,priority,total,group\nA,X,123,"6,8",web,urgent,18,0','scan');
  assert.equal(E.rank(rows,[passport])[0].group,2);
  assert.equal('priority' in rows[0],false);
});
test('Одна оценка без остальных столбцов попадает на уточнение',()=>{
  const rows=E.parseCSV('score\r\n8,2\r\n10\r\n','scan');
  const result=E.rank(rows,[]);
  assert.deepEqual(result.map(r=>r.score),[8.2,10]);
  assert.ok(result.every(r=>r.group===3 && r.total===null));
  assert.equal(E.simulate(result).old.selected.length,0);
  assert.equal(E.simulate(result).modern.selected.length,0);
});
test('Пустой последний столбец TSV, подсказка Excel и пустая строка',()=>{
  const tsv='client\tsystem_id\tvuln_id\tscore\tservice\tpublished\r\nA\tX\t001\t7\tweb\t\r\n';
  assert.equal(E.parseCSV(tsv,'scan')[0].published,'');
  assert.equal(E.parseCSV('\ufeffsep=;\n\nclient;system_id;vuln_id;score\nA;X;001;7','scan')[0].vuln_id,'001');
  assert.throws(()=>E.parseCSV('score;service\n"7"oops;web','scan'),/кавычек/);
});
test('Если нет столбца internet, программа не придумывает значение',()=>{
  const sys=E.parseCSV('client;system_id;personal_data;critical\nA;X;нет;да','systems');
  const row=E.rank([scan],sys)[0];
  assert.equal(row.group,3);
  assert.deepEqual(row.reasons,['Неизвестен доступ из интернета']);
  assert.throws(()=>E.parseCSV('client;system_id;vuln_id;score\nA;X;V;9','systems'),/паспорт/i);
});
test('Повтор одной находки не занимает два места. Разные сервисы различаются',()=>{
  const urgent={...scan,score:'9.0',published:'да'};
  const sys={...passport,internet:'да',critical:'да'};
  const rows=E.rank([urgent,{...urgent,score:'9,0'},{...urgent,service:'api'}],[sys]);
  assert.deepEqual(rows.map(r=>r.group),[0,0,3]);
  assert.match(rows[2].explanation,/Повтор/);
  const s=E.simulate(rows,2);
  assert.equal(s.modern.after,0); assert.equal(s.old.after,0);
  assert.deepEqual(s.modern.selected.map(r=>r.idx),[0,2]);
});
test('Противоречащие друг другу оценки одной находки требуют проверки',()=>{
  const rows=E.rank([scan,{...scan,score:'10'},scan],[passport]);
  assert.ok(rows.every(r=>r.group===3 && /Расхождение/.test(r.explanation)));
  assert.equal(E.simulate(rows).old.selected.length,0);
});
test('Порядок отображения не меняет порядок исправлений',()=>{
  const shuffled=ranked.slice().reverse();
  const before=E.simulate(ranked);
  const after=E.simulate(shuffled);
  for(const plan of ['old','modern'])assert.deepEqual(after[plan].selected.map(x=>x.idx),before[plan].selected.map(x=>x.idx));
  assert.equal(shuffled[0].idx,ranked.at(-1).idx);
});
test('Контроль всех 360 строк и пересекающихся причин пропуска',()=>{
  const missing=ranked.filter(x=>x.group===3);
  assert.equal(missing.length,27);
  assert.equal(missing.filter(x=>!x.passport).length,5);
  assert.equal(missing.filter(x=>x.flags.internet===null && x.passport).length,16);
  assert.equal(missing.filter(x=>!x.source.service).length,4);
  assert.equal(missing.filter(x=>x.score===null).length,3);
  assert.equal(missing.filter(x=>x.reasons.length>1).length,1);
  assert.equal(ranked.filter(x=>x.group!==3&&x.flags.published===null).length,23);
  assert.equal(new Set(ranked.map(x=>x.idx)).size,360);
});

// Имитируем только окружение браузера. Парсер, пересчёт и код обновления настоящие.
function syncFixture(){
  const vm=require('node:vm');
  const code=require('node:fs').readFileSync(require.resolve('./src/sync.js'),'utf8');
  const bar={classList:{toggle(){},contains(){return false;}}};
  const files={'Сканер.csv':E.csv([scan],E.scanFields),'Паспорта.csv':E.csv([passport],E.sysFields)};
  const folder={
    name:'Тест',queryPermission:async()=>'granted',
    getFileHandle:async name=>({getFile:async()=>new Blob([files[name]])})
  };
  const ctx=vm.createContext({
    window:{addEventListener(){}},document:{hidden:false,addEventListener(){}},
    location:{protocol:'file:',pathname:'/test'},sessionStorage:{removeItem(){}},
    $:()=>bar,esc:String,Engine:E,TextDecoder,makeDemo:()=>demo,sourceName:'',db:null,
    setInterval(){},toast(){},runs:0,
    load(data,name){ctx.rows=E.rank(data.scan,data.systems);ctx.db=data;ctx.sourceName=name;ctx.runs++;}
  });
  vm.runInContext(code,ctx);
  return {ctx,files,bar,folder};
}
test('Новая оценка в CSV сразу меняет приоритет, одинаковый размер файла не мешает',async()=>{
  const {ctx,files,folder}=syncFixture();
  await ctx.beginLive(folder,true);
  assert.equal(ctx.rows[0].group,1);
  const before=ctx.runs;
  await ctx.refreshLive();assert.equal(ctx.runs,before);
  files['Сканер.csv']=E.csv([{...scan,score:'2.0'}],E.scanFields);
  await ctx.refreshLive();
  assert.equal(ctx.rows[0].total,2);
  assert.equal(ctx.rows[0].group,2);
  files['Паспорта.csv']=E.csv([{...passport,internet:'да',critical:'да'}],E.sysFields);
  await ctx.refreshLive();
  assert.equal(ctx.rows[0].total,7);
  assert.equal(ctx.rows[0].group,1);
});
test('Ошибка чтения не подменяет оценки. Восстановление и отключение папки',async()=>{
  const {ctx,files,folder,bar}=syncFixture();
  await ctx.beginLive(folder,true);
  files['Сканер.csv']='';
  await ctx.refreshLive();
  assert.match(bar.innerHTML,/Показаны предыдущие данные/);
  assert.equal(ctx.rows[0].score,7);
  files['Сканер.csv']=E.csv([{...scan,score:'9,9'}],E.scanFields);
  await ctx.refreshLive();
  assert.equal(ctx.rows[0].score,9.9);
  assert.doesNotMatch(bar.innerHTML,/Показаны предыдущие данные/);
  ctx.useDemo();
  await ctx.refreshLive();
  assert.equal(ctx.rows.length,360);
});

const B=require('./src/bdu');
test('Встроенный пример и справочник содержат одни и те же 15 пар BDU и CVE',()=>{
  const d=B.example(),all=B.catalog();
  const imported=E.parseCSV(E.csv(d.scan,E.extendedFields),'scan');
  const rows=E.rank(imported,d.systems);
  assert.equal(rows.length,15);
  assert.equal(new Set(all.map(x=>x.bdu_id)).size,15);
  assert.equal(new Set(all.map(x=>x.cve_id)).size,15);
  for(const item of all){
    const r=rows.find(x=>x.ref.cve===item.cve_id);
    assert.equal(r.ref.bdu,item.bdu_id);
    assert.equal(r.ref.score,Number(item.cvss_score.replace(',','.')));
    assert.equal(r.score,r.ref.score);
    assert.equal(r.ref.version,'3.1');
    assert.equal(r.ref.card,item.bdu_url);
    assert.match(r.ref.url,/^https:\/\//);
    assert.ok(!r.reasons.length);
  }
  assert.equal(E.simulate(rows).modern.selected.length,10);
  assert.ok(ranked.every(r=>r.ref.score===null&&!r.ref.cve&&!r.ref.bdu));
});
test('Поиск по одному коду в CSV и защита от подмены ссылки',()=>{
  for(const [field,id] of [['vuln_id','CVE-2024-40591'],['BDU','БДУ:2025-01611'],['cve_id','cve-2024-40591'],['bdu_id','2025-01611']]){
    const raw=`client;system_id;service;${field};bdu_url;priority\nA;X;web;${id};https://example.org;18`;
    const row=E.rank(E.parseCSV(raw,'scan'),[passport])[0];
    assert.deepEqual([row.ref.bdu,row.ref.cve,row.score,row.ref.version,row.total,row.fromCVSS],
      ['BDU:2025-01611','CVE-2024-40591',8.8,'3.1',8.8,true]);
    assert.equal(row.ref.card,'https://bdu.fstec.ru/vul/2025-01611');
  }
  assert.equal(B.card('BDU:2025-01611/other'),'');
  assert.equal(single({description:'BDU:2025-01611'}).ref.score,null);
});
test('Сканер и CVSS не складываются, ноль и некорректный score не подменяются',()=>{
  for(const [score,total] of [['2,1',7.1],['0',5],['',14.8],['12',null]]){
    const r=single({vuln_id:'CVE-2025-1974',score},{internet:'да',critical:'да'});
    assert.equal(r.ref.score,9.8);assert.equal(r.total,total);
    assert.equal(r.fromCVSS,score==='');
  }
});
test('Расхождения в идентификаторах или оценке одной версии требуют уточнения',()=>{
  for(const fields of [
    {bdu_id:'BDU:2025-03219',cve_id:'CVE-2024-40591'},
    {vuln_id:'CVE-2024-40591',cve_id:'CVE-2025-1974'},
    {bdu_id:'BDU:2025-01611',cvss_score:'9.5',cvss_version:'3.1'},
    {bdu_id:'BDU:2025-01611?redirect=bad'},{cvss_score:'8.6'},{cvss_score:'10.1',cvss_version:'3.1'}
  ]){
    const row=single(fields);
    assert.equal(row.group,3);assert.equal(row.total,null);assert.ok(row.ref.error);
    assert.equal(E.simulate([row]).modern.selected.length,0);
  }
});
test('Незнакомые коды и альтернативные версии сохраняют источник из CSV',()=>{
  const missing=single({vuln_id:'CVE-2099-99999',score:''});
  assert.equal(missing.group,3);assert.equal(missing.ref.card,'');
  const imported=single({cve_id:'CVE-2099-99999',score:'',cvss_version:'4.0',cvss_score:'7,6'});
  assert.equal(imported.score,7.6);assert.equal(imported.ref.source,'Данные CSV');
  const alternate=single({bdu_id:'BDU:2025-01611',score:'',cvss_version:'3.0',cvss_score:'8.5'});
  assert.equal(alternate.ref.version,'3.0');assert.equal(alternate.ref.url,'');
  assert.equal(alternate.score,8.5);assert.equal(alternate.ref.cve,'CVE-2024-40591');
});
test('CVE и соответствующий BDU одного сервиса занимают одно место',()=>{
  const same=['BDU:2025-03219','CVE-2025-1974'].map(vuln_id=>({...scan,vuln_id,score:''}));
  const rows=E.rank(same,[passport]);
  assert.equal(E.simulate(rows).modern.selected.length,1);
  assert.ok(rows[1].reasons.includes('Повтор записи сканера'));
});
test('После изменения кода в подключённой папке обновляются ссылка, CVSS и приоритет',async()=>{
  const {ctx,files,folder}=syncFixture();
  files['Сканер.csv']=E.csv([{...scan,score:'',vuln_id:'CVE-2024-40591'}],E.scanFields);
  await ctx.beginLive(folder,true);
  assert.equal(ctx.rows[0].ref.bdu,'BDU:2025-01611');
  files['Сканер.csv']=E.csv([{...scan,score:'',vuln_id:'CVE-2025-1974'}],E.scanFields);
  await ctx.refreshLive();
  assert.equal(ctx.rows[0].ref.card,'https://bdu.fstec.ru/vul/2025-03219');
  assert.equal(ctx.rows[0].total,9.8);
});
