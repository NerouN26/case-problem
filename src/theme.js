// Загружаем выбор до оформления страницы. Хранилище для file:// может быть отключено.
(()=>{
  const key='rangir:theme:v1';
  const root=document.documentElement;
  let dark=false;
  try { dark=localStorage.getItem(key)==='dark'; } catch {}
  root.dataset.theme=dark?'dark':'light';
  document.addEventListener('DOMContentLoaded',()=>{
    const button=document.getElementById('theme-toggle');
    const reduced=matchMedia('(prefers-reduced-motion: reduce)');
    let timer,transition;
    function apply(){
      root.dataset.theme=dark?'dark':'light';
      button.setAttribute('aria-pressed',String(dark));
      button.dataset.hint=dark?'Включить светлую тему':'Включить тёмную тему';
    }
    apply();
    button.addEventListener('click',()=>{
      dark=!dark;
      try{ localStorage.setItem(key,dark?'dark':'light'); }catch{}
      // Меняется только палитра. Поиск, выбранная строка и положение страницы сохраняются.
      // Повторное нажатие меняет конечный цвет без второй анимации поверх первой.
      if(reduced.matches||transition){apply();return;}
      if(typeof document.startViewTransition==='function'){
        transition=document.startViewTransition(apply);
        transition.finished.then(()=>{transition=null;});
      }else{
        root.classList.add('theme-switching');
        clearTimeout(timer);
        apply();
        timer=setTimeout(()=>root.classList.remove('theme-switching'),320);
      }
    });
  },{once:true});
})();
