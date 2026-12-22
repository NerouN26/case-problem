// Справочник проверенных пар. Системы учебного стенда задаются отдельно ниже.
// Источник балла указан для каждой записи. Онлайн-проверка при импорте не нужна.
const Bdu = (() => {
  const entries = [
    { bdu:'BDU:2025-03219', cve:'CVE-2025-1974', score:9.8, version:'3.1', product:'Kubernetes ingress-nginx',
      source:'Методика ФСТЭК, пример 2', url:'https://www.garant.ru/products/ipo/prime/doc/412283948/',
      cveSource:'https://www.cert.gov.ru/upload/iblock/ff8/lyn88rvetoccpm8qj1p7fobf434sraav/VULN.2025_03_26.1.pdf#page=7' },
    { bdu:'BDU:2025-01611', cve:'CVE-2024-40591', score:8.8, version:'3.1', product:'FortiOS',
      source:'Методика ФСТЭК, пример 1', url:'https://www.garant.ru/products/ipo/prime/doc/412283948/',
      cveSource:'https://cert.gov.ru/upload/iblock/85b/xoh0fkdi1otp0ey8uaw7bt7tmkczgued/VULN.2025_03_03.1.pdf#page=7' },
    { bdu:'BDU:2023-00040', cve:'CVE-2022-39947', score:8.8, version:'3.1', product:'FortiADC',
      source:'НКЦКИ · VULN-20230130.2', url:'https://www.cert.gov.ru/upload/iblock/c2d/k4qjkh1zeq4t79tmlxl6pyjj380glqmy.pdf' },
    { bdu:'BDU:2023-00575', cve:'CVE-2023-22303', score:9.8, version:'3.1', product:'TP-Link TL-SG105PE',
      source:'НКЦКИ · VULN-20230207.3', url:'https://cert.gov.ru/upload/iblock/b06/690q8jiu2rgdls4ol9hbfmwveriugj9f.pdf' },
    { bdu:'BDU:2023-00211', cve:'CVE-2023-20010', score:8.1, version:'3.1', product:'Cisco Unified Communications Manager',
      source:'НКЦКИ · VULN-20230207.2', url:'https://www.cert.gov.ru/upload/iblock/ca0/7ihg9maxut0dt9m5gqwyc8s55oaae5pf.pdf' },
    { bdu:'BDU:2022-01631', cve:'CVE-2022-22965', score:9.8, version:'3.1', product:'Spring Framework',
      source:'НКЦКИ · VULN-20230210.1', url:'https://cert.gov.ru/upload/iblock/8b0/gdstpa04sw8bo4etd0cchgtn7pl1flqd.pdf' },
    { bdu:'BDU:2023-00528', cve:'CVE-2023-23477', score:8.1, version:'3.1', product:'IBM WebSphere',
      source:'НКЦКИ · VULN-20230210.3', url:'https://cert.gov.ru/upload/iblock/606/kciwbloj40r7m1vyfxdw76bu02wxkt31.pdf' },
    { bdu:'BDU:2023-00014', cve:'CVE-2022-3157', score:8.6, version:'3.1', product:'CompactLogix 5370',
      source:'НКЦКИ · VULN-20230111.3', url:'https://www.cert.gov.ru/upload/iblock/98b/wyouwyeymes501b0mbcdlq784qf207ra.pdf' },
    { bdu:'BDU:2025-15596', cve:'CVE-2025-11375', score:6.5, version:'3.1', product:'Consul',
      source:'КиберОснова · копия БДУ', url:'https://sgrc.cyberosnova.ru/instrumenty/bdu-reestr/BDU-2025-15596/' },
    { bdu:'BDU:2026-07148', cve:'CVE-2026-1965', score:6.5, version:'3.1', product:'curl',
      source:'КиберОснова · копия БДУ', url:'https://sgrc.cyberosnova.ru/instrumenty/bdu-reestr/BDU-2026-07148/' },
    { bdu:'BDU:2024-09682', cve:'CVE-2024-10977', score:3.1, version:'3.1', product:'PostgreSQL · libpq',
      source:'КиберОснова · копия БДУ', url:'https://sgrc.cyberosnova.ru/instrumenty/bdu-reestr/BDU-2024-09682/' },
    { bdu:'BDU:2025-09827', cve:'CVE-2025-8713', score:3.1, version:'3.1', product:'PostgreSQL · сервер',
      source:'КиберОснова · копия БДУ', url:'https://sgrc.cyberosnova.ru/instrumenty/bdu-reestr/BDU-2025-09827/' },
    { bdu:'BDU:2025-13879', cve:'CVE-2025-8277', score:3.1, version:'3.1', product:'libssh',
      source:'КиберОснова · копия БДУ', url:'https://sgrc.cyberosnova.ru/instrumenty/bdu-reestr/BDU-2025-13879/' },
    { bdu:'BDU:2026-07403', cve:'CVE-2026-7909', score:3.1, version:'3.1', product:'Chrome · ServiceWorker',
      source:'КиберОснова · копия БДУ', url:'https://sgrc.cyberosnova.ru/instrumenty/bdu-reestr/BDU-2026-07403/' },
    { bdu:'BDU:2026-05506', cve:'CVE-2026-6312', score:3.1, version:'3.1', product:'Chrome · Passwords',
      source:'КиберОснова · копия БДУ', url:'https://sgrc.cyberosnova.ru/instrumenty/bdu-reestr/BDU-2026-05506/' }
  ];
  const byId = new Map();
  for (const entry of entries) {
    for (const id of [entry.bdu, entry.cve]) {
      if (byId.has(id)) throw new Error('В справочнике повторяется '+id);
      byId.set(id, entry);
    }
  }

  const fields = ['bdu_id','cve_id','cvss_score','cvss_version'];
  const text = v => String(v ?? '').trim();
  const bduId = v => {
    const m = text(v).toUpperCase().match(/^(?:(?:BDU|БДУ)\s*[:-]\s*)?(\d{4}-\d{5,})$/);
    return m ? 'BDU:'+m[1] : '';
  };
  const cveId = v => {
    const m = text(v).toUpperCase().match(/^CVE-(\d{4}-\d{4,})$/);
    return m ? 'CVE-'+m[1] : '';
  };
  const card = id => bduId(id) ? 'https://bdu.fstec.ru/vul/'+bduId(id).slice(4) : '';
  function scoreOf(v) {
    const raw = text(v).replace(',','.');
    return /^\d+(?:\.\d)?$/.test(raw) && +raw<=10 ? +raw : null;
  }

  // Доверяем только точно совпавшим кодам. Ссылки из внешних CSV не исполняются.
  function resolve(row) {
    const local = text(row.vuln_id);
    const fromBdu = /^(BDU|БДУ)\s*[:-]/i.test(local) ? bduId(local) : '';
    const fromCve = cveId(local);
    const bdu = bduId(row.bdu_id) || fromBdu;
    const cve = cveId(row.cve_id) || fromCve;
    const raw = text(row.cvss_score);
    const version = text(row.cvss_version).replace(',','.');
    const empty = {bdu:'',cve:'',version:'',score:null,card:'',source:'',url:'',product:'',error:''};
    const invalid = error => ({...empty,error});
    if ((text(row.bdu_id) && !bduId(row.bdu_id)) || (text(row.cve_id) && !cveId(row.cve_id)) ||
        (/^(?:BDU|БДУ|CVE)\s*[:-]/i.test(local) && !fromBdu && !fromCve))
      return invalid('Неверный формат BDU или CVE');
    const known = byId.get(bdu) || byId.get(cve);
    if ((fromBdu && fromBdu!==bdu) || (fromCve && fromCve!==cve) ||
        (known && ((cve && cve!==known.cve) || (bdu && bdu!==known.bdu))))
      return invalid('Идентификаторы BDU и CVE противоречат друг другу');
    const ref = known ? {...empty,...known,card:card(known.bdu)} :
      {...empty,bdu,cve,card:card(bdu),source:bdu||cve||raw||version?'Данные CSV':''};
    if (!raw && !version) return ref;
    if ((raw && scoreOf(raw)===null) || (version && !['2.0','3.0','3.1','4.0'].includes(version)))
      return {...ref,error:'Некорректная оценка или версия CVSS'};
    if (known && (!version || version===known.version)) {
      if (raw && scoreOf(raw)!==known.score)
        return {...ref,error:'Оценка CVSS в CSV расходится со справочником'};
      return ref;
    }
    if (!raw || !version) return {...ref,error:'Укажите вместе оценку и версию CVSS'};
    return {...ref,score:scoreOf(raw),version,source:'Данные CSV',url:'',cveSource:''};
  }

  function catalog() {
    return entries.map(e=>({
      bdu_id:e.bdu,cve_id:e.cve,product:e.product,
      cvss_score:e.score.toFixed(1).replace('.',','),cvss_version:e.version,
      bdu_url:card(e.bdu),source:e.source,source_url:e.url,cve_source_url:e.cveSource||''
    }));
  }

  // Пример импорта. Системы, их назначение и факторы риска заданы для демонстрации.
  function example() {
    const client='Учебный стенд';
    const systems=[
      ['EDGE-01','Входной шлюз','да','да','нет','Недоступны внешние сервисы'],
      ['NET-02','Сеть офиса','нет','да','нет','Прерывается работа офиса'],
      ['APP-03','Клиентский портал','да','да','да','Приостановлен приём заявок'],
      ['DATA-04','Хранилище данных','нет','да','да','Недоступны отчёты'],
      ['LAB-05','Тестовая среда','нет','нет','нет','Отложены проверки'],
      ['PC-06','Рабочее место','нет','нет','да','Недоступен клиентский кабинет']
    ].map(([system_id,purpose,internet,critical,personal_data,downtime])=>
      ({client,system_id,purpose,internet,critical,personal_data,downtime}));
    const placements={
      'EDGE-01':['2025-03219','2025-01611','2023-00040'],
      'NET-02':['2023-00575','2023-00211'],
      'APP-03':['2022-01631','2023-00528','2025-15596'],
      'DATA-04':['2024-09682','2025-09827','2026-07148'],
      'LAB-05':['2023-00014','2025-13879'],
      'PC-06':['2026-07403','2026-05506']
    };
    const scan=Object.entries(placements).flatMap(([system_id,ids])=>ids.map(id=>{
      const e=byId.get('BDU:'+id);
      const score=e.score.toFixed(1).replace('.',',');
      return {client,system_id,vuln_id:e.cve,service:e.product,score,published:'',description:'',
        bdu_id:e.bdu,cve_id:e.cve,cvss_score:score,cvss_version:e.version,bdu_url:card(e.bdu)};
    }));
    return {scan,systems};
  }
  return {fields,entries,resolve,scoreOf,example,card,catalog};
})();
if(typeof module!=='undefined') module.exports=Bdu;
