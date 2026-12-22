// Сборка автономного HTML без внешних зависимостей.
const fs=require('node:fs'), path=require('node:path');
const read=name=>fs.readFileSync(path.join(__dirname,'src',name),'utf8');
const target=path.join(__dirname,'dist');
fs.mkdirSync(target,{recursive:true});
const out=(name,body)=>fs.writeFileSync(path.join(target,name),body);
let contents=read('index.tpl').replace('/*STYLE*/',()=>read('style.css')).replace('/*ENGINE*/',()=>read('engine.js')).replace('/*DEMO*/',()=>read('demo.js')).replace('/*APP*/',()=>['app.js','views.js','events.js','sync.js'].map(read).join('\n'));
contents=contents.replace('</style>',()=>read('responsive.css')+'</style>');
const svg=name=>'<svg class="icon" aria-hidden="true"><use href="#i'+name+'"></use></svg>';
contents=contents.replace(/@@(\w+)@@/g,(_,name)=>{return svg(name);});
const defs=read('icons.svg');
const license=read('LICENSE-lucide.txt');
contents=contents.replace('<!--ICONS-->',()=>defs).replace('<!--LICENSE-->',()=>'<!--\n'+license.replace(/--/g,'—')+'\n-->');
out('Ранжир.html',contents);
// Первичная сборка копирует таблицы из проекта. Правки в dist сохраняются.
for(const name of ['Сканер.csv','Паспорта.csv']){
  const dest=path.join(target,name);
  if(!fs.existsSync(dest))fs.copyFileSync(path.join(__dirname,name),dest);
}
