// Offline review fixtures. Extract functions from the compiler's unminified output;
// mock only browser/platform dependencies, never reimplement the function under test.
import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import test from 'node:test';

function functions(file, names) {
  const text = fs.readFileSync(new URL(`../dist/${file}.js`, import.meta.url), 'utf8');
  const lines = text.split('\n');
  return names.map(name => {
    const start = lines.findIndex(line => new RegExp(`^\\s*(async )?function ${name}\\(`).test(line));
    assert.ok(start >= 0, `missing function ${name}; run npm run build first`);
    const indent = /^ */.exec(lines[start])[0];
    const end = lines.findIndex((line, i) => i > start && line === `${indent}}`);
    assert.ok(end > start);
    return lines.slice(start, end + 1).join('\n');
  }).join('\n');
}
// 处理记录：修复后 handle 经由 takePopupIntent 领取意图（模块级的 intentQueue 串行化），版本下限按服务公钥记在
// chrome.storage.local 中。夹具相应地抽取 takePopupIntent / versionFloor / recordVersion，并提供 intentQueue 与
// 一份"这个服务曾以 v4 认证"的记录；断言不变。
function background(extra = {}) {
  const storage = {popupIntent:{intent:'search', at:Date.now()}};
  const local = {servicePublic:'fixture-service', versionFloor:{service:'fixture-service', version:4}};
  const calls = [];
  const context = vm.createContext({
    Date, URL, state:{status:'connected',locked:false}, client:{version:()=>4}, protocolVersion:4,
    intentQueue: Promise.resolve(),
    POPUP_INTENT_MS:30000, REOPEN_WINDOW_MS:120000, DEFAULT_NAME:'fixture', SITE_ORIGINS:[],
    ensureConnected:async()=>{}, activeTab:async()=>({id:1,url:'https://githab.com'}),
    displayName:async name=>name, stored:async()=>({}),
    chrome:{storage:{session:{get:async key=>({[key]:storage[key]}),remove:async key=>{delete storage[key];}},
      local:{get:async keys=>Object.fromEntries([keys].flat().map(k=>[k,local[k]])),set:async v=>{Object.assign(local,v);}}},
      permissions:{contains:async()=>false}},
    request:async call=>{calls.push(call);return call.method==='candidates'?{error:{code:'not_authorized'}}:{result:{item_id:'synthetic'}};},
    teardown:()=>{}, connect:async()=>{},
    ...extra,
  });
  vm.runInContext(functions('background',['handle','lookalikeOf','takePopupIntent','versionFloor','recordVersion','errorOf','onEvent']),context);
  return {context,storage,calls};
}
test('review6_ip7_popup_intent_is_consumed_once', async()=>{
  const {context}=background();
  const results=await Promise.all([context.handle({type:'state'}),context.handle({type:'state'})]);
  assert.equal(results.filter(r=>r.intent==='search').length,1);
});
test('review6_ip7_expired_intent_control', async()=>{
  const {context,storage}=background();storage.popupIntent.at-=31000;
  assert.equal((await context.handle({type:'state'})).intent,undefined);
  assert.equal(storage.popupIntent,undefined);
});
test('review6_ip7_failed_lookalike_check_cannot_enable_save', async()=>{
  const {context,calls}=background();
  await context.handle({type:'save_login',username:'fixture',password:'fixture-only'});
  assert.equal(calls.some(c=>c.method==='save'),false);
});
test('review6_ip1_authenticated_version_is_a_floor',async()=>{
  // Simulates a previously authenticated v4 connection, then an untrusted control error.
  // This checks extension policy, not the OS transport's reachability by an adversary.
  const {context}=background();
  await context.onEvent({type:'error',code:'unsupported_version'});
  assert.equal(context.protocolVersion,4);
});
test('review6_ip7_formless_anchor_does_not_fill_another_form',()=>{
  // 处理记录：修复后填入前核对锚点仍在页面中、仍是密码框、所属表单与打开菜单时相同（anchorForm），并改用
  // formOf 判断表单。夹具补上 type 与 isConnected、提供 anchorForm，并抽取 formOf；断言照旧，另断言锚点本身被填入。
  class Input {constructor(form){this.form=form;this.value='';this.type='password';this.isConnected=true;}closest(){return null;}getRootNode(){return doc;}getAttribute(){return 'new-password';}}
  const doc={};const otherForm={};const anchor=new Input(null);const other=new Input(otherForm);
  const context=vm.createContext({HTMLInputElement:Input,ShadowRoot:class{},document:doc,
    location:{origin:'https://fixture.example'},anchor,anchorForm:null,
    deepQuery:scope=>scope===doc?[anchor,other]:[other],editable:()=>true,
    autocomplete:()=>['new-password'],setValue:(el,value)=>{el.value=value;},
  });
  vm.runInContext(functions('content',['formOf','outerScope','fillNewPassword']),context);
  context.fillNewPassword({origin:'https://fixture.example',anchored:true,password:'fixture-generated'});
  assert.equal(other.value,'');
  assert.equal(anchor.value,'fixture-generated');
});
test('review6_ip1_without_a_floor_still_falls_back', async()=>{
  // 处理记录 L1 的对照：没有认证过更高版本的记录时（例如第一次连接），照旧逐级退回以兼容旧版 Keevo
  let connected=0;
  const {context}=background({connect:async()=>{connected++;}});
  await context.chrome.storage.local.set({versionFloor:undefined});
  await context.onEvent({type:'error',code:'unsupported_version'});
  assert.equal(context.protocolVersion,3);
  assert.equal(connected,1);
});


test('review6c_l1_floor_is_monotonic_except_explicit_pairing', async()=>{
  const {context}=background();
  await context.recordVersion(3);
  assert.equal(await context.versionFloor(),4);
  await context.recordVersion(2,true);
  assert.equal(await context.versionFloor(),2);
});
test('review6c_l5_future_intent_is_consumed_but_not_used', async()=>{
  const {context,storage}=background();
  storage.popupIntent.at=Date.now()+60000;
  assert.equal(await context.takePopupIntent(),undefined);
  assert.equal(storage.popupIntent,undefined);
});
test('review6c_l6_moved_anchor_does_not_fill',()=>{
  const doc={}; const originalForm={}; const changedForm={};
  class Input { constructor(){this.form=changedForm;this.type='password';this.isConnected=true;}
    closest(){return null;} getRootNode(){return doc;} }
  const anchor=new Input(); const writes=[];
  const context=vm.createContext({HTMLInputElement:Input,ShadowRoot:class{},document:doc,
    location:{origin:'https://fixture.test'},anchor,anchorForm:originalForm,
    editable:()=>true,setValue:(...args)=>writes.push(args)});
  vm.runInContext(functions('content',['formOf','fillNewPassword']),context);
  assert.equal(context.fillNewPassword({origin:'https://fixture.test',anchored:true,password:'synthetic'}),'no_password_field');
  assert.equal(writes.length,0);
});
