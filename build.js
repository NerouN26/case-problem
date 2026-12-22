// Сборка для локального запуска и размещения на веб-сервере.
const fs = require('node:fs');
const path = require('node:path');
const target = path.join(__dirname, 'dist');
const read = name => fs.readFileSync(path.join(__dirname, 'src', name), 'utf8');
const out = (name, body) => fs.writeFileSync(path.join(target, name), body);
fs.mkdirSync(target, { recursive: true });

out('Ранжир.html', read('index.tpl'));
out('Ранжир.css', ['style.css', 'responsive.css'].map(read).join('\n'));

// Обычный скрипт с defer работает и при открытии HTML с диска.
const modules = [
  'engine.js',  // Чтение CSV и расчёт приоритетов
  'demo.js',    // Учебный набор
  'app.js',     // Очередь и диаграмма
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
