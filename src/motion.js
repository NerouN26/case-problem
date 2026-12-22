// Эффекты изолированы от расчётов. Реальные числа и доступные подписи
// остаются в DOM даже в середине перехода или при отключённой анимации.
const Motion = (() => {
  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)');
  const enabled = () => !reduced.matches && !document.hidden;
  const curve = getComputedStyle(document.documentElement).getPropertyValue('--ease-out-3').trim() || 'ease-out';
  const frames = new Map();
  let tick = null;
  let previousView = null;
  let lastLimit = null;
  const values = new Map();

  function clearFrame(node) {
    node.removeAttribute('data-frame');
    frames.delete(node);
  }
  function count(time) {
    for (const [node, task] of frames) {
      const t = Math.min(1, Math.max(0, (time - task.start) / task.duration));
      if (!node.isConnected || t >= 1 || !enabled()) {
        clearFrame(node);
        continue;
      }
      const next = task.from + (task.to - task.from) * (1 - (1 - t) ** 3);
      node.dataset.frame = Math.round(next);
    }
    tick = frames.size ? requestAnimationFrame(count) : null;
  }
  function number(node, key, value, initial = false) {
    const from = values.get(key) ?? (initial ? 0 : value);
    values.set(key, value);
    clearFrame(node);
    if (!enabled() || from === value) return;
    frames.set(node, {from, to:value, start:performance.now(), duration:initial ? 420 : 310});
    node.dataset.frame = from;
    if (tick === null) tick = requestAnimationFrame(count);
  }
  function enter(node, delay = 0) {
    if (!enabled() || !node.animate) return;
    node.animate(
      [{opacity:0,transform:'translateY(6px)'},{opacity:1,transform:'translateY(0)'}],
      {duration:230, delay, easing:curve, fill:'backwards'}
    );
  }
  function captureNav() {
    return document.querySelector('nav [aria-current=page]')?.getBoundingClientRect();
  }
  function show(view, oldNav) {
    const changed = view !== previousView;
    const newPlan = !changed && view==='compare' && lastLimit!==state.limit;
    lastLimit=state.limit;
    const active = document.querySelector('nav [aria-current=page]');
    const line = active?.querySelector('.navline');
    if (changed && enabled()) {
      if (oldNav && line?.animate) {
        const rect = active.getBoundingClientRect();
        line.animate([
          {transform:'translateX('+(oldNav.left-rect.left)+'px) scaleX('+oldNav.width/rect.width+')'},
          {transform:'none'}
        ], {duration:235,easing:curve});
      }
      enter(document.querySelector('#page-title'));
      document.querySelectorAll('#body .card:not(.summary-toggle), #body .prediction').forEach((el,i)=>enter(el, Math.min(i,3)*26));
    }
    const root = document.querySelector('#body');
    if(newPlan && enabled()){
      root.querySelectorAll('.plan-list').forEach(el=>enter(el));
    }
    root.querySelectorAll('[data-counter]').forEach(node=>{
      const key = view + ':' + node.dataset.counter;
      number(node, key, Number(node.textContent), previousView === null);
    });
    if (enabled()) {
      const chart = root.querySelector('.donut svg');
      if (chart && (changed || chart.dataset.series !== values.get('series'))) {
        chart.classList.add('drawing');
        values.set('series',chart.dataset.series);
      }
    }
    root.querySelectorAll('.barfill').forEach((bar,i)=>{
      const key = 'bar:'+(bar.dataset.bar||i), target = Number(bar.dataset.fraction);
      const before = changed ? 0 : values.get(key) ?? target;
      const transform = 'scaleX('+target+')';
      bar.style.transform = transform;
      if(enabled() && before!==target && window.anime?.animate){
        // Те же конечные размеры устанавливаются и без эффектов.
        window.anime.animate(bar,{scaleX:[before,target],duration:370,
          delay:changed?Math.min(i*15,115):0,ease:'outCubic'});
      }
      values.set(key,target);
    });
    previousView = view;
  }
  return {captureNav, show, number};
})();
