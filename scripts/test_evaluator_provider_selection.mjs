import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {test} from 'node:test';

const source = fs.readFileSync(new URL('../internal/web/templates/settings.html',import.meta.url),'utf8');
const script = source.match(/<script[^>]*id="settings-evaluator-provider-js"[^>]*>([\s\S]*?)<\/script>/)?.[1];

function setup(saved) {
  assert.ok(script, 'provider switching script must be in rendered template');
  const events = new Map(), formEvents = new Map(), pending = [];
  const rows = ['claude','codex','hermes','hermes'].map((provider,i) => ({
    hidden:false, dataset:{evalProviders:provider},
    controls:[{value:'value-'+i, disabled:false},{value:'fixed-'+i,disabled:true}],
    querySelectorAll(){return this.controls},
  }));
  const form = {addEventListener:(name,fn)=>formEvents.set(name,fn)};
  const status = {textContent:''};
  const provider = {value:saved, addEventListener:(name,fn)=>events.set(name,fn),closest:()=>form};
  const document = {
    getElementById:id=>id==='eval_provider'?provider:id==='eval-provider-state'?status:null,
    querySelectorAll:()=>rows,
  };
  vm.runInNewContext(script,{document,setTimeout:fn=>pending.push(fn),fetch:()=>{throw Error('unexpected network request')}});
  return {rows,status,select(value){provider.value=value;events.get('change')()},reset(){formEvents.get('reset')();provider.value=saved;pending.splice(0).forEach(fn=>fn())}};
}
for(const saved of ['claude','codex','hermes'])test('selection changes fields without saving: '+saved,()=>{
  const x=setup(saved);
  const check=chosen=>{
    for(const row of x.rows){
      const active=row.dataset.evalProviders===chosen;
      assert.equal(row.hidden,!active);
      assert.equal(row.controls[0].disabled,!active);
      assert.equal(row.controls[1].disabled,true);
    }
  };
  check(saved);
  x.select('hermes');check('hermes');
  const row=x.rows[2];row.controls[0].value='draft';
  x.select('codex');check('codex');
  x.select('hermes');check('hermes');assert.equal(row.controls[0].value,'draft');
  x.reset();check(saved);
  assert.ok(x.status.textContent.includes('保存'));
});
