// Сборка для локального запуска и размещения на веб-сервере.
const fs = require('node:fs');
const path = require('node:path');
const target = path.join(__dirname, 'dist');
const read = name => fs.readFileSync(path.join(__dirname, 'src', name), 'utf8');
const out = (name, body) => fs.writeFileSync(path.join(target, name), body);
fs.mkdirSync(target, { recursive: true });

// Ранний запуск только для проверенного кода темы, без unsafe-inline.
const theme=read('theme.js').replace(/\r\n?/g,'\n').trim();
const themeHash=require('node:crypto').createHash('sha256').update(theme).digest('base64');
out('Ранжир.html',read('index.tpl').replace('{{THEME_HASH}}',themeHash).replace('{{THEME_INIT}}',()=>theme));
// Шрифт и снимки интерфейса встраиваются в сборку. Сетевых запросов нет.
const asset = name => fs.readFileSync(path.join(__dirname, 'src', name)).toString('base64');
const licenseNote = name => '/*\n'+read('vendor/'+name).trimEnd()+'\n*/';
const font = (set, range) => `@font-face {
  font-family: "Google Sans"; font-weight:400 700; font-style:normal; font-display:swap;
  src:url("data:font/woff2;base64,${asset('vendor/google-sans-5.3.5/google-sans-'+set+'-wght-normal.woff2')}") format("woff2");
  unicode-range:${range};
}`;
// Из Open Props берём только кривые, используемые в интерфейсе.
const curves = read('vendor/open-props-1.7.23/open-props.min.css')
  .match(/--ease-(?:out|in-out)-[234]:[^;}]+/g);
out('Ранжир.css', [
  licenseNote('google-sans-5.3.5/LICENSE'),
  font('latin','U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+0304,U+0308,U+0329,U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD'),
  font('cyrillic','U+0301,U+0400-045F,U+0490-0491,U+04B0-04B1,U+2116'),
  licenseNote('open-props-1.7.23/LICENSE'), ':root{'+curves.join(';')+'}',
  ...['style.css','responsive.css','interface.css','dashboard.css','theme.css','bdu.css'].map(read)
].join('\n'));
const libraries = [
  'floating-core-1.8.1/floating-ui.core.umd.min.js',
  'floating-dom-1.8.1/floating-ui.dom.umd.min.js',
  'animejs-5.1.0/anime.umd.min.js'
].map(file=>licenseNote(file.split('/')[0]+'/LICENSE'+(file.startsWith('anime')?'.md':''))+'\n'+read('vendor/'+file)+'\n;');
const previews = dir => ['upload','priority','filters','score','plans','export'].map(name=>
  process.argv.includes('--preview') ? '' : 'data:image/png;base64,'+asset('guide/'+dir+name+'.png')
);

// Обычный скрипт с defer работает и при открытии HTML с диска.
const modules = [
  'bdu.js',     // Справочник BDU, CVE и CVSS
  'engine.js',  // Чтение CSV и расчёт приоритетов
  'demo.js',    // Учебный набор
  'motion.js',  // Переходы и числовые показатели
  'app.js',     // Очередь и диаграмма
  'controls.js', // Выпадающие списки и подсказки
  'guide.js',    // Пошаговая справка
  'views.js',   // Сравнение, правила и карточки
  'events.js',  // Обработка действий
  'sync.js'     // Загрузка и обновление данных
];
const code = modules.map(name => `// src/${name}\n${read(name).trimEnd()}`);

// Браузеру не требуется отдельный запрос к локальному файлу SVG.
const icons = read('icons.svg').trim().split(/(?=<symbol\b)/)
  .map(symbol => '  ' + JSON.stringify(symbol))
  .join(',\n');
const sprite = `document.getElementById('icons').innerHTML = [\n${icons}\n].join('');`;
const license = `/*\n${read('LICENSE-lucide.txt').trimEnd()}\n*/`;
out('Ранжир.js', [
  "'use strict';",
  ...libraries,
  'const GUIDE_IMAGES = '+JSON.stringify(previews(''))+';',
  'const DARK_GUIDE_IMAGES = '+JSON.stringify(previews('dark/'))+';',
  ...code,
  '// src/icons.svg',
  sprite,
  license
].join('\n\n') + '\n');

// Сохраняем изменения в таблицах при повторной сборке.
for (const name of ['Сканер.csv', 'Паспорта.csv']) {
  const dest = path.join(target, name);
  if (!fs.existsSync(dest)) fs.copyFileSync(path.join(__dirname, name), dest);
}

// Примеры с реальными идентификаторами размещаются отдельно от исходного кейса.
const bdu = require('./src/bdu');
const reference = bdu.example();
const catalog = bdu.catalog();
const engine = require('./src/engine');
const sampleDir = path.join(target, 'Пример БДУ');
fs.mkdirSync(sampleDir, {recursive:true});
for (const [file,rows,keys] of [
  ['Сканер.csv', reference.scan, engine.extendedFields],
  ['Паспорта.csv', reference.systems, engine.sysFields],
  ['Справочник.csv', catalog, Object.keys(catalog[0])]
]) {
  const dest = path.join(sampleDir, file);
  if (!fs.existsSync(dest)) fs.writeFileSync(dest, engine.csv(rows, keys));
}
