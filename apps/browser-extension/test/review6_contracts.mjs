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

// 第二次确认评审：执行 browser.mjs 中的实际替代分支，检查它能否拒绝“完全没有意图”的对照。
// 这不是 Chrome 实测；被测对象是测试的验收条件。
test('review6c2_browser_fallback_rejects_absent_intent', async () => {
  const popup = fs.readFileSync(new URL('../dist/popup.js', import.meta.url), 'utf8');
  const viewSource = /const view = \{[\s\S]*?\n\};/.exec(popup)?.[0];
  assert.ok(viewSource);
  const ui = vm.createContext({loadGenerator:()=>({})});
  vm.runInContext(`${viewSource}\nglobalThis.fixturePage = view.page;`, ui);
  assert.equal(ui.fixturePage, 'list', '新弹窗默认已在列表页');
  const browserTest = fs.readFileSync(new URL('./browser.mjs', import.meta.url), 'utf8');
  const start = browserTest.indexOf('  const intent = (await send({ type: "state" })).intent;');
  const endText = '  assert.equal((await send({ type: "state" })).intent, undefined, "取走即作废");';
  const end = browserTest.indexOf(endText, start);
  assert.ok(start >= 0 && end > start);
  let claims = 0;
  const context = vm.createContext({
    assert,
    send: async () => { claims++; return {}; }, // 从来没有产生 search 意图
    popupsBefore: new Set(),
    browser: {send: async () => ({targetInfos:[{targetId:'new',url:'chrome-extension://fixture/popup.html'}]})},
    attach: async () => ({eval: async () => ui.fixturePage === 'list'}),
    waitFor: async f => {const value = await f(); assert.ok(value); return value;},
  });
  // 处理记录（第二次确认评审 N3）：修复后 browser.mjs 按 data-intent 统计领取次数。替身的 eval 对任何表达式都
  // 返回 true，读不到 data-intent 的值，正好代表"弹窗没有领到意图"；判断改为统计次数并断言恰好一次，在最后
  // 一次 state 之前就会失败，因此 send 只被调用一次。被测的仍是测试的验收条件，断言"应拒绝该夹具"不变
  const run = () => vm.runInContext(`(async () => {${browserTest.slice(start, end + endText.length)}})()`, context);
  await assert.rejects(run, '没有任何领取成功时，替代分支应拒绝该夹具');
  assert.equal(claims, 1);
});

test('review6c2_snow_extension_error_disconnects_and_frees_client', () => {
  const events = [];
  const port = {disconnect:()=>events.push('disconnect')};
  const context = vm.createContext({
    port,
    client:{onFrame:()=>{throw new Error('synthetic handshake failure');},free:()=>events.push('free')},
    pending:new Map([[1, value=>events.push(value)]]),
    state:{status:'connecting'},
  });
  vm.runInContext(functions('background',['onFrame','teardown']), context);
  context.onFrame(port,{t:'noise',d:'fixture'});
  assert.deepEqual(events,['disconnect','free',null]);
  assert.equal(context.client,null);
  assert.equal(context.port,null);
  assert.equal(context.pending.size,0);
  assert.equal(context.state.error,'protocol');
});


// 2026-12-02 CI 修复：browser.mjs 改为统计所有弹窗（含先前以标签页打开、每 500 毫秒查询 state 的 popup.html）的领取，
// 计数移到辅助函数 popupClaims 中。这里同时取出辅助函数与验收两段，仍运行 browser.mjs 的原文；等待改为立即返回
function review6c3BrowserAcceptance(testIntent, popupIntent) {
  const text = fs.readFileSync(new URL('./browser.mjs', import.meta.url), 'utf8');
  const helpersStart = text.indexOf('  const popupPages = new Map();');
  const helpersEnd = text.indexOf('  const popupsBefore = new Set();', helpersStart);
  const start = text.indexOf('  const intent = (await send({ type: "state" })).intent;', helpersEnd);
  const endText = '  assert.equal((await send({ type: "state" })).intent, undefined, "取走即作废");';
  const end = text.indexOf(endText, start);
  assert.ok(helpersStart >= 0 && helpersEnd > helpersStart && start > helpersEnd && end > start);
  let calls = 0;
  const context = vm.createContext({
    assert,
    send: async () => (++calls === 1 ? {intent:testIntent} : {}),
    popupsBefore: new Set(),
    browser:{send:async()=>({targetInfos:[{targetId:'new',url:'chrome-extension://fixture/popup.html'}]})},
    attach:async()=>({eval:async expr=>expr.includes('dataset.intent') ? popupIntent : true}),
    waitFor:async fn=>{const result=await fn();assert.ok(result);return result;},
    setTimeout:resolve=>resolve(),
  });
  const code = text.slice(helpersStart,helpersEnd) + text.slice(start,end+endText.length);
  return vm.runInContext(`(async()=>{${code}})()`,context);
}

test('review6c3_n3_claim_truth_table_uses_real_acceptance', async()=>{
  await assert.rejects(()=>review6c3BrowserAcceptance(undefined,null), /合计恰好领到一次/);
  await review6c3BrowserAcceptance('search',null);
  await review6c3BrowserAcceptance(undefined,'search');
  await assert.rejects(()=>review6c3BrowserAcceptance('search','search'), /合计恰好领到一次/);
});

test('review6c3_n3_popup_marks_claim_before_render',async()=>{
  for (const intent of [undefined,'search','generate']) {
    const body={dataset:{}};
    const context=vm.createContext({
      document:{body}, view:{busy:false,repairing:false,page:'list',generated:'synthetic'},
      ask:async()=>({intent,state:{status:'connected',locked:false}}),
      lastKey:'', UNLOCK_WAIT_MS:10000,
      apply:()=>assert.equal(body.dataset.intent,intent,'marker is set before apply renders'),
      render:()=>{},
    });
    vm.runInContext(functions('popup',['update']),context);
    await context.update();
    assert.equal(body.dataset.intent,intent);
    assert.equal(context.view.page,intent==='generate'?'generator':'list');
  }
});
