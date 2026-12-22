// Собственная отрисовка списков. Исходный select хранит значение для формы и импорта.
const Menus=(()=>{
  const {computePosition,autoUpdate,flip,offset,shift,size}=window.FloatingUIDOM;
  const bound=new WeakMap();
  let active=null,tip=null,serial=0;
  function hideHint(){
    if(!tip)return;
    tip.stop();tip.node.remove();tip=null;
  }
  function position(button,node,config){
    const refresh=async()=>{
      if(!button.isConnected||!node.isConnected)return;
      const pos=await computePosition(button,node,config);
      if(!node.isConnected)return;
      node.style.left=Math.round(pos.x)+'px';
      node.style.top=Math.round(pos.y)+'px';
      node.style.visibility='visible';
    };
    return autoUpdate(button,node,refresh);
  }
  function hint(anchor){
    if(active||tip?.anchor===anchor)return;
    hideHint();
    const node=document.createElement('div');
    node.className='ui-tip';
    node.role='tooltip';
    node.textContent=anchor.dataset.hint;
    (anchor.closest('dialog')||document.body).append(node);
    const stop=position(anchor,node,{strategy:'fixed',placement:'top',
      middleware:[offset(8),flip(),shift({padding:8})]});
    tip={anchor,node,stop};
  }
  function close(){
    hideHint();
    if(!active)return;
    const {button,node,stop}=active;
    button.setAttribute('aria-expanded','false');
    button.removeAttribute('aria-activedescendant');
    button.removeAttribute('aria-controls');
    stop();node.remove();
    active=null;
  }
  function highlight(index){
    const {button,node}=active;
    const next=Math.max(0,Math.min(index,node.children.length-1));
    node.querySelector('.highlight')?.classList.remove('highlight');
    const item=node.children[next];
    item.classList.add('highlight');
    active.index=next;
    button.setAttribute('aria-activedescendant',item.id);
    // Прокручивается только меню, страница сохраняет позицию.
    const delta=item.offsetTop-node.scrollTop;
    if(delta<4)node.scrollTop=item.offsetTop-4;
    else if(delta+item.offsetHeight>node.clientHeight-4)
      node.scrollTop=item.offsetTop+item.offsetHeight-node.clientHeight+4;
  }
  function choose(index){
    const {select,button}=active;
    const changed=index!==select.selectedIndex;
    close();
    button.focus({preventScroll:true});
    if(!changed)return;
    select.selectedIndex=index;
    select.dispatchEvent(new Event('change',{bubbles:true}));
    if(!button.isConnected&&select.id==='per')$('#per-trigger')?.focus({preventScroll:true});
  }
  function open(select,button,kind){
    close();
    const node=document.createElement('div');
    node.id='list-'+(++serial);
    node.setAttribute('role','listbox');
    node.setAttribute('aria-label',select.getAttribute('aria-label'));
    node.className='drop-panel options-'+kind;
    node.innerHTML=[...select.options].map((o,i)=>
      `<div id="${node.id}-${i}" role="option" data-index="${i}" aria-selected="${o.selected}"><span>${esc(o.text)}</span>${ic('Check')}</div>`
    ).join('');
    button.setAttribute('aria-expanded','true');
    button.setAttribute('aria-controls',node.id);
    (button.closest('dialog')||document.body).append(node);
    node.style.width=Math.min(window.innerWidth-20,Math.max(button.getBoundingClientRect().width,kind==='sort'?215:kind==='per'?88:kind==='client'?165:210))+'px';
    const stop=position(button,node,{
      strategy:'fixed',placement:kind==='per'?'top-end':'bottom-start',
      middleware:[offset(7),flip({padding:10}),shift({padding:10}),size({padding:10,
        apply({availableHeight}){
          node.style.maxHeight=Math.min(300,Math.max(48,availableHeight))+'px';
        }})]
    });
    active={button,select,node,stop,index:select.selectedIndex,query:'',last:0};
    highlight(select.selectedIndex);
    requestAnimationFrame(()=>{if(active?.node===node)highlight(active.index);});
    node.onpointermove=e=>{
      const option=e.target.closest('[role=option]');
      if(e.pointerType==='mouse'&&option&&active?.node===node&&active.index!==+option.dataset.index)
        highlight(+option.dataset.index);
    };
    node.onmousedown=e=>e.preventDefault();
    node.onclick=e=>{
      const option=e.target.closest('[role=option]');
      if(option && active?.node===node) choose(+option.dataset.index);
    };
  }
  function bind(select,kind){
    if(bound.has(select)){bound.get(select)();return;}
    const button=document.createElement('button');
    button.type='button';
    button.setAttribute('role','combobox');
    button.setAttribute('aria-expanded','false');
    button.setAttribute('aria-haspopup','listbox');
    button.id=select.id+'-trigger';
    button.className='combo combo-'+kind;
    const refresh=()=>{
      const text=select.selectedOptions[0]?.text||'';
      button.innerHTML=kind==='sort'?ic('ArrowDown')+ic('ArrowUp'):
        (kind==='client'?ic('Building2'):'')+`<span>${esc(text)}</span>`+ic('ChevronDown');
      button.setAttribute('aria-label',select.getAttribute('aria-label')+' · '+text);
    };
    bound.set(select,refresh);
    select.addEventListener('change',refresh);
    select.hidden=true;
    select.after(button);
    refresh();
    button.onclick=()=>active?.button===button?close():open(select,button,kind);
    button.onkeydown=e=>{
      if(e.ctrlKey||e.altKey||e.metaKey)return;
      const key=e.key;
      if(key==='Tab'){close();return;}
      if(key==='Escape'&&active){e.preventDefault();e.stopPropagation();close();return;}
      if(key==='Enter'||key===' '){
        e.preventDefault();
        if(active?.button===button)choose(active.index);
        else open(select,button,kind);
        return;
      }
      if(!['ArrowDown','ArrowUp','Home','End'].includes(key)&&key.length!==1)return;
      e.preventDefault();
      if(active?.button!==button)open(select,button,kind);
      if(key==='Home')highlight(0);
      else if(key==='End')highlight(select.options.length-1);
      else if(key==='ArrowDown'||key==='ArrowUp')highlight(active.index+(key==='ArrowDown'?1:-1));
      else{
        const now=performance.now();
        active.query=(now-active.last<650?active.query:'')+key.toLocaleLowerCase('ru');
        active.last=now;
        const i=[...select.options].findIndex(o=>o.text.toLocaleLowerCase('ru').startsWith(active.query));
        if(i!==-1)highlight(i);
      }
    };
  }
  document.addEventListener('pointerdown',e=>{
    if(active&&!active.node.contains(e.target)&&!active.button.contains(e.target))close();
    hideHint();
  },true);
  document.addEventListener('focusin',e=>{if(active&&active.button!==e.target)close();});
  document.addEventListener('pointerover',e=>{
    const anchor=e.target.closest('[data-hint]');
    if(anchor&&e.pointerType==='mouse')hint(anchor);
  });
  document.addEventListener('pointerout',e=>{if(tip&&(!(e.relatedTarget instanceof Node)||!tip.anchor.contains(e.relatedTarget)))hideHint();});
  document.addEventListener('keydown',e=>{if(e.key==='Escape')hideHint();});
  modal.addEventListener('close',close);
  window.addEventListener('blur',close);
  return {bind,close};
})();
