// Вычисления не зависят от интерфейса и входных полей с готовым приоритетом.
const Engine = (() => {
  const registry = typeof Bdu!=='undefined' ? Bdu : require('./bdu');
  const scanFields = ['client','system_id','vuln_id','service','score','published','description'];
  const extendedFields = [...scanFields,...registry.fields,'bdu_url'];
  const sysFields = ['client','system_id','purpose','internet','personal_data','critical','downtime'];
  const labels = ['До 72 часов','В течение месяца','Зафиксированный риск','Требуют уточнения'];
  const weights = [
    ['internet',2,'Доступно из интернета','Нет доступа из интернета'],
    ['critical',3,'Критично для продаж','Не критично для продаж'],
    ['published',2,'Способ эксплуатации опубликован','Нет опубликованного способа'],
    ['personal_data',4,'Есть персональные данные','Нет персональных данных']
  ];
  // Надбавка вычисляется по двум признакам одной находки, отдельного поля CSV нет.
  const pairRule = {
    points:2,
    label:'Доступ из интернета и опубликованный способ эксплуатации',
    applies:flags=>flags.internet===true && flags.published===true
  };
  const maxBonus = weights.reduce((sum,[,points])=>sum+points,0) + pairRule.points;
  const maxTotal = 10 + maxBonus;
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
            const aliases=new Map([['bdu','bdu_id'],['cve','cve_id'],['cvss','cvss_score']]);
            keys=row.map(k=>k.toLowerCase()).map(k=>scanner ? aliases.get(k)||k : k);
            if(scanner && !['score','vuln_id','cve_id','bdu_id','cvss_score'].some(k=>keys.includes(k)))
              error('нет столбцов score, vuln_id, cve_id, bdu_id или cvss_score. Проверьте выгрузку сканера.');
            if(!scanner && (!keys.includes('client') || !keys.includes('system_id') ||
                (!sysFields.slice(2).some(k=>keys.includes(k)) && (keys.includes('vuln_id')||keys.includes('score')))))
              error('для паспортов нужны столбцы client и system_id. Проверьте порядок файлов.');
            if(new Set(keys).size!==keys.length) error('повторяются заголовки столбцов.');
          } else {
            if(row.length!==keys.length) error('запись '+(rows.length+1)+', ожидалось полей: '+keys.length+', получено: '+row.length+'.');
            const data=Object.fromEntries(fields.map(k=>[k,row[keys.indexOf(k)]??'']));
            if(scanner){
              for(const k of registry.fields)if(keys.includes(k))data[k]=row[keys.indexOf(k)];
              if(!data.vuln_id)data.vuln_id=data.cve_id||data.bdu_id||'';
            }
            rows.push(data);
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
      const ref=registry.resolve(s);
      if(ref.error)reasons.push(ref.error);
      const raw=String(s.score??'').trim();
      const fromCVSS=!raw && !ref.error && ref.score!==null;
      const score=fromCVSS?ref.score:registry.scoreOf(raw);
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
        if(flags.critical===null) reasons.push('Неизвестна критичность для продаж');
        if(flags.personal_data===null) reasons.push('Нет сведений о персональных данных');
      }
      if(s.client && s.system_id && s.vuln_id && s.service && score!==null){
        const id=JSON.stringify([s.client,s.system_id,ref.bdu||ref.cve||s.vuln_id,s.service]);
        const signature=JSON.stringify([score,flags.published,ref.cve,ref.score,ref.version,ref.error]);
        if(!seen.has(id))seen.set(id,{signature,indices:[],conflict:false});
        const item=seen.get(id);
        item.indices.push(idx);
        if(signature!==item.signature)item.conflict=true;
      }
      return {idx,source:s,passport,key,flags,score,reasons,ref,fromCVSS};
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
      const pairBonus=reasons.length ? null : pairRule.applies(flags) ? pairRule.points : 0;
      const total=reasons.length ? null : Math.round(score*10+(points+pairBonus)*10)/10;
      const group=total===null?3:total>=13?0:total>=7?1:2;
      const facts=weights.flatMap(([k,,yes,no])=>flags[k]===true?[yes]:flags[k]===false?[no]:[]);
      if(pairBonus)facts.push('За сочетание доступа из интернета и публикации способа эксплуатации +'+pairBonus);
      const display=n=>n.toFixed(1).replace('.',',');
      const explanation=reasons.length?reasons.join('. ')+(row.related?'. Сравните с записью № '+row.related:''):
        [(row.fromCVSS?'CVSS '+row.ref.version+' · ':'Оценка ')+display(score),...facts,'Итог '+display(total)].join('. ');
      return {...row,group,total,pairBonus,explanation};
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
  return {scanFields,extendedFields,sysFields,labels,weights,pairRule,maxBonus,maxTotal,csv,parseCSV,rank,simulate};
})();
if(typeof module!=='undefined') module.exports=Engine;
