// Execute the production inline scripts with a deterministic EventSource/DOM.
// No browser, network, Go application or provider credentials are used.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {runInNewContext} from 'node:vm';
const root=process.argv[2]??new URL('../internal/web/templates/',import.meta.url);
function element() {
  return {children:[],className:'',textContent:'',innerHTML:'',classList:{add(){},remove(){}},
    setAttribute(k,v){this[k]=v;},get childElementCount(){return this.children.length;},
    get firstElementChild(){return this.children[0];},removeChild(n){this.children.splice(this.children.indexOf(n),1);},
    prepend(n){this.children.unshift(n);},
    replaceChildren(fragment){this.innerHTML='';this.children=fragment.children;fragment.children=[];},
    appendChild(n){this.children.push(n);},remove(){}};
}
for(const file of ['layout.html','logs.html']) {
  const html=await readFile(new URL(file,typeof root==='string'?new URL(root,'file://'+process.cwd()+'/'):root),'utf8');
  const scripts=[...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/g)].map(m=>m[1]);
  const code=scripts.find(s=>s.includes('new EventSource'));
  assert(code,`${file}: missing production stream script`);
  const handlers=new Map(), streams=[], nodes=new Map();
  class EventSource {
    constructor(url){assert.equal(url,'/api/logs-stream');this.closed=false;this.handlers={};streams.push(this);}
    close(){assert(!this.closed,'stream closed twice');this.closed=true;}
    addEventListener(name,fn){this.handlers[name]=fn;}
  }
  const window={addEventListener(name,fn){const list=handlers.get(name)??[];list.push(fn);handlers.set(name,list);}};
  const document={getElementById(id){if(!nodes.has(id))nodes.set(id,element());return nodes.get(id);},querySelectorAll(){return[];},createElement:element};
  let observeEnd;
  const lastPoll = {};
  if (file === 'layout.html') {
    document.querySelectorAll = selector => selector === 'form[action="/api/poll/repo"] button' ? [{}, lastPoll] : [];
    window.IntersectionObserver = class {
      constructor(callback) { observeEnd = isIntersecting => callback([{isIntersecting}]); }
      observe(target) { assert.equal(target, lastPoll); }
    };
  }
  document.createDocumentFragment=element;
  const fire=name=>{for(const fn of handlers.get(name)??[])fn({persisted:true});};
  runInNewContext(code,{window,document,EventSource,location:{pathname:'/logs'},setTimeout:fn=>fn()},{timeout:1000});
  assert.equal(streams.length,1,`${file}: initial stream`);
  fire('pageshow');fire('pageshow');assert.equal(streams.length,1,'duplicate pageshow opens extra stream');
  const stale=streams[0];fire('pagehide');assert(stale.closed,`${file}: pagehide must close stream`);
  fire('pagehide');assert.equal(streams.filter(s=>!s.closed).length,0);
  fire('pageshow');assert.equal(streams.length,2);const current=streams[1];
  assert.doesNotThrow(()=>stale.onmessage?.({data:'invalid JSON from stale stream'}),'stale queued message must be ignored');
  fire('pageshow');assert.equal(streams.length,2);
  if(file==='layout.html') {
    const container=nodes.get('toast-container');
    const message={data:JSON.stringify({message:'synthetic',level:'info'})};
    current.onmessage(message);assert.equal(container.children.length,0,'history replay must not toast');
    stale.handlers.ready();current.onmessage(message);assert.equal(container.children.length,0,'stale ready must not unlock current stream');
    current.handlers.ready();current.onmessage(message);assert.equal(container.children.length,1,'live log should toast');
    assert.match(html, /#toast-container\.toast-top\s*\{[^}]*top:\s*1\.5rem;[^}]*bottom:\s*auto;/);
    let atTop = false;
    container.classList.toggle = (name, enabled) => {
      assert.equal(name, 'toast-top');
      atTop = enabled;
    };
    observeEnd(true);
    assert.equal(atTop, true, 'keep last repo action reachable with an active toast');
    assert.equal(container.children[0].children[1].textContent, '更新');
    observeEnd(false);
    assert.equal(atTop, false, 'restore bottom placement away from the last row');
    current.onerror();current.onopen();current.onmessage(message);
    assert.equal(container.children.length,1,'automatic reconnect must not replay toasts');
    current.handlers.ready();
    for(let i=0;i<6;i++)current.onmessage({data:JSON.stringify({message:' ',level:'error'})});
    assert.equal(container.children.length,2,'too many notifications');
    const last=container.children.at(-1);
    assert.equal(last.role,'alert');assert(last.children[0].textContent.trim());
    assert.equal(last.children[1].href,'/logs');
  } else {
    const status=nodes.get('stream-status');
    current.onopen();
    assert.equal(status.textContent,'履歴を読み込み中…');
    assert.equal(status.className,'badge badge-pending');
    stale.onerror();
    assert.equal(status.textContent,'履歴を読み込み中…','stale errors must not alter restored status');
    const container=nodes.get('log-container');container.innerHTML='old history';
    current.onmessage({data:JSON.stringify({message:'synthetic',level:'info',ts:'00:00'})});
    const send=message=>current.onmessage({data:JSON.stringify({message,level:'info',ts:'00:01'})});
    send('second');
    assert.equal(container.innerHTML,'old history','partial replay must not erase the last snapshot');
    stale.handlers.ready();
    assert.equal(container.innerHTML,'old history');
    assert.equal(status.textContent,'履歴を読み込み中…');
    current.handlers.ready();
    assert.equal(status.textContent,'● ライブ');
    assert.equal(status.className,'badge badge-approved');
    stale.onerror();assert.equal(status.textContent,'● ライブ','stale errors must not alter restored status');
    assert.equal(container.innerHTML,'','restored log history replaces old snapshot');
    assert.equal(container.childElementCount,2);
    assert.match(container.children[0].innerHTML,/second/);
    assert.match(container.children[1].innerHTML,/synthetic/);
    assert(container.children.every(row=>row.className==='log-entry'));
    send('live');
    assert.match(container.children[0].innerHTML,/live/);
    assert.match(container.children[0].className,/log-entry-new/);
    current.onerror();current.onopen();send('partial');
    assert.equal(status.textContent,'履歴を読み込み中…');
    current.onerror();
    current.handlers.ready();
    send('late');
    assert.equal(status.textContent,'● 切断');
    assert.equal(container.childElementCount,3);
    assert.match(container.children[0].innerHTML,/live/);
    current.onopen();current.handlers.ready();
    assert.equal(status.textContent,'● ライブ');
    assert.equal(container.childElementCount,0);
    assert.equal(nodes.get('empty-msg').hidden,false);
    send('after reconnect');
    assert.equal(nodes.get('empty-msg').hidden,true);
    assert.equal(container.childElementCount,1);
    assert.match(container.children[0].innerHTML,/after reconnect/);
  }
  for(let i=0;i<12;i++){fire('pagehide');fire('pageshow');assert.equal(streams.filter(s=>!s.closed).length,1,'repeat navigation leaks streams');}
  fire('pagehide');assert(streams.every(s=>s.closed));
  console.log(`PASS ${file}: initial/repeated show, hide, history restore, stale callbacks and bounded streams`);
}
