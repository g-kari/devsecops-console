import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
const html = readFileSync(new URL('../internal/web/templates/connectivity.html', import.meta.url), 'utf8');
function fixture(html) {
  const toolTypes = ['gh', 'claude', 'codex', 'hermes', 'slack', 'sandbox'];
  const mk = () => ({ textContent: '', innerHTML: '', style: {}, className: '' });
  const btn = {disabled: false}, spinner = mk(), status = mk(), rows = {}, targets = [];
  let placeholder = null;
  const reset = () => {
    targets.length = 0;
    placeholder = { cells: [mk()], remove() { placeholder = null; } };
    placeholder.cells[0].textContent = '確認中...';
    for (const type of toolTypes) {
      const cells = [mk(), mk()];
      cells[0].innerHTML = '確認中…';
      rows['row-' + type] = { querySelectorAll: () => cells };
    }
  };
  const results = {set innerHTML(_) {reset();}};
  const tbody = {appendChild(tr) {targets.push(tr);}};
  const document = {
    getElementById(id) {
      if (id === 'targets-placeholder') return placeholder;
      if (id === 'connection-run-status' && !html.includes('id="connection-run-status"')) return null;
      return {'runBtn': btn, 'spinner': spinner, 'connection-run-status': status, 'results': results, 'targets-body': tbody}[id] || rows[id];
    },
    querySelector(sel) {if (sel !== '#targets-placeholder td') throw Error(sel); return placeholder?.cells[0] ?? null;},
    createElement(tag) {if (tag !== 'tr') throw Error(tag); return mk();}
  };
  const sources = [];
  class EventSource {
    constructor(path) {if (path !== '/api/connectivity-stream') throw Error(path); sources.push(this);}
    close() {this.closed = true;}
    send(ev) {this.onmessage({data: JSON.stringify(ev)});}
    fail() {this.onerror();}
  }
  const marker = '<script>';
  const code = html.slice(html.indexOf(marker)+marker.length, html.indexOf('</script>'));
  const start = new Function('document','EventSource', code+'\nreturn runTests;')(document,EventSource);
  return {start,btn,spinner,status,rows,targets,sources,toolTypes,placeholder:()=>placeholder?.cells[0]};
}
const cases = [
  ['partial-target interruption visible; prior results retained', (html) => {
    const f=fixture(html); f.start();
    const s=f.sources[0];
    s.send({type:'gh',ok:true,message:'GH result'});
    s.send({type:'target',owner:'sample',repo:'repo',ok:true,count:2,message:'target result'});
    s.fail();
    assert.ok(/通信が中断/.test(f.status.textContent),'missing interruption banner');
    assert.ok(/未確認/.test(f.rows['row-claude'].querySelectorAll()[0].innerHTML),'pending tool not marked unknown');
    assert.ok(/OK/.test(f.rows['row-gh'].querySelectorAll()[0].innerHTML),'prior tool result lost');
    assert.ok(f.targets.length===1 && /target result/.test(f.targets[0].innerHTML),'prior target result lost');
    assert.ok(!f.btn.disabled && f.spinner.style.display==='none' && s.closed,'cannot retry');
  }],
  ['interruption before any target is not an empty successful inventory', (html) => {
    const f=fixture(html); f.start(); const s=f.sources[0]; s.fail();
    assert.ok(/通信が中断/.test(f.status.textContent),'missing interruption banner');
    assert.ok(/監視対象の結果は未確認/.test(f.placeholder().textContent),'false none');
    assert.ok(f.toolTypes.every(t=>/未確認/.test(f.rows['row-'+t].querySelectorAll()[0].innerHTML)),'pending states stale');
  }],
  ['done with all six tool receipts preserves actual NG and reports no targets', (html) => {
    const f=fixture(html); f.start(); const s=f.sources[0];
    for(const type of f.toolTypes) s.send({type,ok:type!=='slack',message:type+' result'});
    s.send({type:'done'});
    assert.ok(/結果を受信しました/.test(f.status.textContent),'normal completion missing');
    assert.ok(/NG/.test(f.rows['row-slack'].querySelectorAll()[0].innerHTML),'failure incorrectly overwritten');
    assert.ok(/監視対象がありません/.test(f.placeholder().textContent),'normal empty target explanation missing');
    assert.ok(s.closed && !f.btn.disabled,'not closed');
  }],
  ['unexpected done with missing tool receipts is incomplete', (html) => {
    const f=fixture(html); f.start(); const s=f.sources[0];
    s.send({type:'gh',ok:true,message:'GH receipt'}); s.send({type:'done'});
    assert.ok(/一部の結果を受信していません/.test(f.status.textContent),'completion falsely successful');
    assert.ok(/未確認/.test(f.rows['row-claude'].querySelectorAll()[0].innerHTML),'missing receipt hidden');
  }],
  ['retry resets state and rejects late events from old stream', (html) => {
    const f=fixture(html);f.start(); const a=f.sources[0];a.fail();f.start();const b=f.sources[1];a.send({type:'target',owner:'old',ok:true,count:4,message:'stale'});
    assert.ok(f.targets.length===0,'stale target inserted');
    assert.ok(/確認中/.test(f.status.textContent)&&f.btn.disabled,'retry status incorrect');
    b.send({type:'target',owner:'new',ok:true,count:4,message:'new'}); b.fail();
    assert.ok(f.targets.length===1 && /new/.test(f.targets[0].innerHTML),'fresh result lost');
  }],
  ['a result missing boolean status is not treated as NG or received', (html) => {
    const f=fixture(html); f.start(); const s=f.sources[0]; s.send({type:'gh',message:'missing boolean'});
    assert.ok(/通信が中断/.test(f.status.textContent),'invalid result treated as valid');
    assert.ok(/未確認/.test(f.rows['row-gh'].querySelectorAll()[0].innerHTML),'invalid result counted as received');
    assert.ok(!f.btn.disabled&&s.closed,'retry unavailable');
  }],
  ['malformed JSON ends partial run and allows retry', (html) => {
    const f=fixture(html);f.start();const s=f.sources[0];s.onmessage({data:'not json'});
    assert.ok(/通信が中断/.test(f.status.textContent),'malformed stream error hidden');
    assert.ok(!f.btn.disabled&&s.closed,'retry unavailable');
  }]
];
for (const [name, run] of cases) test(name, () => run(html));
