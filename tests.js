const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const path = require('node:path');
const A = 'MLA1234567890';
const B = 'MLA2234567890';
const C = 'MLA3234567890';
const CAT = 'MLA95555555';
const SECRET = 'test-bridge-secret-not-production';
const fixtures = {
  [A]: { id:A,site_id:'MLA',title:'Moneda antigua 1881',status:'active',available_quantity:1,catalog_product_id:CAT,seller_id:1234,condition:'used',price:12000,currency_id:'ARS',permalink:'https://articulo.mercadolibre.com.ar/MLA-1234567890-moneda-_JM',pictures:[{id:'img1',secure_url:'https://http2.mlstatic.com/coin.webp'},{id:'img2',url:'http://http2.mlstatic.com/coin2.webp'}],attributes:[{id:'YEAR',name:'Año',value_name:'1881'}] },
  [B]: { id:B,site_id:'MLA',title:'Moneda 1901',status:'paused',available_quantity:1,price:22000,currency_id:'ARS',pictures:[{url:'https://http2.mlstatic.com/b.webp'}] },
  [C]: { id:C,site_id:'MLA',title:'Moneda 1910',status:'active',price:35000,currency_id:'ARS',thumbnail:'https://http2.mlstatic.com/c.webp' }
};

function createHarness(options = {}) {
  const routes = new Map();
  const calls = [];
  const logs = [];
  const httpOverrides = new Map();
  const server = {
    set(){return this}, use(){return this},
    get(path,...handlers){routes.set('GET '+path,handlers);return this},
    post(path,...handlers){routes.set('POST '+path,handlers);return this}
  };
  const express = Object.assign(()=>server,{json:()=>()=>{},urlencoded:()=>()=>{}});
  const {z}=require('zod');
  const logger = Object.fromEntries(['info','warn','debug','error','fatal'].map(level=>[level,(...args)=>logs.push({level,args})]));
  const response=(status,data)=>({status,data,headers:{}});
  const request=async config=>{
    const path=new URL(config.url).pathname;
    calls.push({path,params:config.params,method:config.method,auth:config.headers?.Authorization});
    if (httpOverrides.has(path)) {
      const answer=httpOverrides.get(path);
      return typeof answer==='function'?answer(config):answer;
    }
    if(path==='/users/me') return response(200,{id:98});
    if(path==='/items/bulk') {
      const ids=config.params.ids.split(',');
      return response(200,ids.map(id=>fixtures[id]?{id,status_code:200,body:fixtures[id]}:{id,status_code:404,body:{error:'not_found'}}));
    }
    const match=path.match(/^\/items\/(MLA\d+)(?:\/(description|sale_price))?$/);
    if(!match) throw Error('Unmocked request: '+path);
    const [_,id,operation]=match;
    if(!fixtures[id]) return response(404,{error:'not_found'});
    if(operation==='description')return response(200,{plain_text:'Descripción original de '+id});
    if(operation==='sale_price')return response(200,{amount:12500,currency_id:'ARS',regular_amount:15000});
    return response(200,fixtures[id]);
  };
  const moduleCache=new Map();
  const dbQueries=[];
  const requireStub=name=>{
    if(name.startsWith('./')) return load(name.slice(2));
    if(name==='node:crypto'||name==='crypto') return crypto;
    if(name==='express')return express;
    if(name==='dotenv')return {config(){}};
    if(name==='axios')return {create:()=>({request,post:async(url,data,opts)=>{calls.push({method:'POST',path:url});if(options.oauthResponse&&url.includes('/oauth/token'))return options.oauthResponse;if(url==='https://example.test/n8n')return response(200,{ok:true});throw Error('Unexpected POST request')}})};
    if(name==='zod')return {z};
    if(name==='pino')return ()=>logger;
    if(name==='bottleneck')return class {schedule(fn){return Promise.resolve().then(fn)}};
    if(name==='uuid')return {v4:crypto.randomUUID};
    if(name==='pg')return {Pool:class{
      async query(sql,params){dbQueries.push({sql,params});if(sql.includes('SELECT state_value'))return {rows:options.storedTokens?[{state_value:options.storedTokens}]:[]};return {rows:[]};}
    }};
    if(['helmet','cors','express-rate-limit'].includes(name))return ()=>()=>{};
    throw Error('Unmocked module: '+name);
  };
  const env={
    MELI_ACCESS_TOKEN:options.noToken?'':'fake-test-token',
    MELI_CLIENT_ID:'test',MELI_CLIENT_SECRET:'test',MELI_REDIRECT_URI:'https://example.test/oauth',
    OLDSCOINS_SHARED_SECRET:options.noSecret?'':SECRET,
    WP_SHARED_SECRET:options.noSecret?'':'wp-test-secret',N8N_SHARED_SECRET:options.noSecret?'':'n8n-test-secret',
    N8N_WEBHOOK_URL:'https://example.test/n8n',
    ...options.env
  };
  const context=vm.createContext({process:{env},console,URL,URLSearchParams,Buffer,setTimeout,clearTimeout,setInterval,clearInterval,setImmediate});
  function load(name) {
    const file=path.join(__dirname,name+'.js');
    if(moduleCache.has(file))return moduleCache.get(file).exports;
    const m={exports:{}};
    moduleCache.set(file,m);
    const code=fs.readFileSync(file,'utf8');
    vm.runInContext('(function(require,module,exports,__filename,__dirname){'+code+'\n})',context,{filename:file})(requireStub,m,m.exports,file,__dirname);
    return m.exports;
  }
  load('app');
  async function call(method,path,body={},headers={'x-app-secret':SECRET}) {
    const handlers=routes.get(method+' '+path.split('?')[0]);
    assert.ok(handlers,'Missing route '+method+' '+path);
    const query=Object.fromEntries(new URLSearchParams(path.split('?')[1]||''));
    const req={body,query,params:{jobId:body.job_id},header:key=>headers[key.toLowerCase()]};
    const output={status:200,headers:{},body:null};
    const res={status(n){output.status=n;return this},set(k,v){output.headers[k]=v;return this},json(data){output.body=JSON.parse(JSON.stringify(data));return this},send(data){output.body=data;return this},redirect(url){output.status=302;output.headers.Location=url;return this}};
    async function run(index=0){if(index<handlers.length)return handlers[index](req,res,()=>run(index+1))}
    await run();
    return output;
  }
  return {call,calls,logs,overrides:httpOverrides,routes,response,load,dbQueries};
}

(async()=>{
  let n=0;
  async function test(name,fn) {await fn();console.log('PASS',++n,name);}
  const h=createHarness();
  await test('all previous routes registered and unchanged',()=>{
    const oldRoutes=['GET /','GET /health','GET /meli/status','POST /meli/test-product','POST /monitor/queue','POST /jobs','GET /jobs/:jobId','POST /monitor','POST /n8n/callback','GET /auth/mercadolibre/start','GET /auth/mercadolibre/callback','GET /debug/meli-token','POST /debug/resolve','GET /oldscoins/status','POST /oldscoins/listing','POST /oldscoins/listings','POST /oldscoins/availability'];
    for(const route of oldRoutes)assert(h.routes.has(route),route);
    assert.equal(h.routes.size,oldRoutes.length+4);
  });
  await test('missing secret fails closed without upstream requests',async()=>{
    const unauth=createHarness({noSecret:true});
    const r=await unauth.call('POST','/oldscoins/listing',{publication:A});
    assert.equal(r.status,503);assert.equal(r.body.error,'oldscoins_secret_missing');assert.equal(unauth.calls.length,0);
  });
  await test('missing or incorrect X-App-Secret rejected',async()=>{
    const before=h.calls.length;
    for(const headers of [{},{'x-app-secret':'wrong'}]){
      const r=await h.call('POST','/oldscoins/listing',{publication:A},headers);
      assert.equal(r.status,401);
    }
    assert.equal(h.calls.length,before);
  });
  await test('single individual listing ID extracts original data, full images, ARS price, and reference stock',async()=>{
    const before=h.calls.length;
    const r=await h.call('POST','/oldscoins/listing',{publication:A});
    assert.equal(r.status,200);assert.equal(r.body.result.status,'ok');
    const x=r.body.result;
    assert.equal(x.item_id,A);assert.equal(x.catalog_id,CAT);
    assert.equal(x.description,'Descripción original de '+A);assert.equal(x.title,'Moneda antigua 1881');
    assert.equal(x.cost_ars,12500);assert.equal(x.cost_ars_confirmed,true);
    assert.equal(x.images.length,2);assert(x.images.every(url=>url.startsWith('https:')));
    assert.equal(x.availability.available,true);assert.equal(x.availability.quantity_is_reference,true);assert.equal(x.availability.purchase_guaranteed,false);
    assert.equal(h.calls.length-before,3);
    assert(h.calls.slice(before).every(c=>c.method==='GET'&&c.auth==='Bearer fake-test-token'));
  });
  await test('catalog URL with explicitly selected offer resolves correct MLA',async()=>{
    const r=await h.call('POST','/oldscoins/listing',{publication:'https://www.mercadolibre.com.ar/moneda/p/'+CAT+'?wid='+A});
    assert.equal(r.status,200);assert.equal(r.body.result.item_id,A);assert.equal(r.body.result.catalog_id_from_url,CAT);
  });
  await test('invalid domains, catalog-only URLs and conflicting IDs rejected without requests',async()=>{
    const before=h.calls.length;
    for(const publication of ['https://mercadolibre.com.ar.evil.test/MLA-1234567890','https://www.mercadolibre.com.ar/p/'+CAT,'https://articulo.mercadolibre.com.ar/MLA-1234567890-_JM?wid='+B,'https://meli.la/short']){
      const r=await h.call('POST','/oldscoins/listing',{publication});
      assert.equal(r.status,400,publication);
    }
    assert.equal(h.calls.length,before);
  });
  await test('bulk uses /items/bulk and deduplicates details while retaining input rows',async()=>{
    const before=h.calls.length;
    const r=await h.call('POST','/oldscoins/listings',{publications:[A,B,'MLA-1234567890','invalid']});
    assert.equal(r.status,200);assert.equal(r.body.summary.total,4);assert.equal(r.body.summary.errors,1);
    assert.equal(r.body.results[0].item_id,A);assert.equal(r.body.results[2].item_id,A);
    assert.equal(r.body.results[1].availability.available,false);
    const calls=h.calls.slice(before);
    assert.equal(calls.length,5);assert.equal(calls[0].path,'/items/bulk');
    assert.equal(calls[0].params.ids,A+','+B);
  });
  await test('availability bypasses description and price, never reports missing quantity as stock',async()=>{
    const before=h.calls.length;
    const r=await h.call('POST','/oldscoins/availability',{publications:[A,B,C]});
    assert.equal(r.status,200);assert.equal(r.body.results[0].availability.available,true);
    assert.equal(r.body.results[1].availability.available,false);
    assert.equal(r.body.results[2].availability.available,null);
    assert.equal(h.calls.length-before,1);
    assert(!('description' in r.body.results[0]));assert(!('price' in r.body.results[0]));
  });
  await test('availability optionally refreshes current cost without description',async()=>{
    const before=h.calls.length;
    const r=await h.call('POST','/oldscoins/availability',{publication:A,include_price:true});
    assert.equal(r.body.results[0].price.amount,12500);
    assert.deepEqual(h.calls.slice(before).map(x=>x.path),['/items/'+A,'/items/'+A+'/sale_price']);
  });
  await test('failed description produces partial response, not fabricated text',async()=>{
    h.overrides.set('/items/'+A+'/description',h.response(403,{error:'forbidden'}));
    const r=await h.call('POST','/oldscoins/listing',{publication:A});
    assert.equal(r.status,200);assert.equal(r.body.result.status,'partial');assert.equal(r.body.result.description,null);
    assert.equal(r.body.result.errors[0].code,'meli_access_forbidden');
    h.overrides.delete('/items/'+A+'/description');
  });
  await test('missing sale-price endpoint marks legacy fallback as unconfirmed',async()=>{
    h.overrides.set('/items/'+A+'/sale_price',h.response(404,{error:'not_found'}));
    const r=await h.call('POST','/oldscoins/listing',{publication:A});
    assert.equal(r.body.result.price_status,'fallback');assert.equal(r.body.result.price.amount,12000);
    assert.equal(r.body.result.cost_ars_confirmed,false);assert.equal(r.body.result.complete,false);
    h.overrides.delete('/items/'+A+'/sale_price');
  });
  await test('non-ARS price never becomes cost_ars',async()=>{
    h.overrides.set('/items/'+A+'/sale_price',h.response(200,{amount:50,currency_id:'USD'}));
    const r=await h.call('POST','/oldscoins/listing',{publication:A});
    assert.equal(r.body.result.price.currency_id,'USD');assert.equal(r.body.result.cost_ars,null);
    h.overrides.delete('/items/'+A+'/sale_price');
  });
  await test('no listing found returns 404 and unknown availability',async()=>{
    const r=await h.call('POST','/oldscoins/listing',{publication:'MLA99999999'});
    assert.equal(r.status,404);assert.equal(r.body.result.error.code,'listing_not_found_or_not_accessible');
    assert.equal(r.body.result.availability.available,null);
  });
  await test('per-listing bulk permission denial is not retried as a direct lookup',async()=>{
    h.overrides.set('/items/bulk',h.response(200,[{id:A,status_code:200,body:fixtures[A]},{id:B,status_code:403,body:{error:'forbidden'}}]));
    const before=h.calls.length;
    const r=await h.call('POST','/oldscoins/availability',{publications:[A,B]});
    assert.equal(r.body.results[1].error.api_http_status,403);assert.equal(h.calls.length-before,1);
    h.overrides.delete('/items/bulk');
  });
  await test('missing bulk endpoint uses documented individual lookups',async()=>{
    h.overrides.set('/items/bulk',h.response(404,{error:'not_found'}));
    const before=h.calls.length;
    const r=await h.call('POST','/oldscoins/availability',{publications:[A,B]});
    assert.equal(r.body.summary.errors,0);assert.equal(h.calls.length-before,3);
    h.overrides.delete('/items/bulk');
  });
  await test('bulk permission denied stops without retrying',async()=>{
    h.overrides.set('/items/bulk',h.response(403,{error:'forbidden'}));
    const before=h.calls.length;
    const r=await h.call('POST','/oldscoins/availability',{publications:[A,B]});
    assert.equal(r.body.summary.errors,2);assert.equal(h.calls.length-before,1);
    h.overrides.delete('/items/bulk');
  });
  await test('no token produces reauthorization state and no upstream requests',async()=>{
    const unauth=createHarness({noToken:true});
    const r=await unauth.call('POST','/oldscoins/listing',{publication:A});
    assert.equal(r.status,503);assert.equal(r.body.result.error.requires_reauthorization,true);
    assert.equal(r.body.result.error.retryable,false);assert.equal(unauth.calls.length,0);
  });
  await test('malformed upstream item is not treated as a valid listing',async()=>{
    h.overrides.set('/items/'+A,h.response(200,{id:B,status:'active',available_quantity:9}));
    const r=await h.call('POST','/oldscoins/listing',{publication:A});
    assert.equal(r.status,502);assert.equal(r.body.result.error.code,'invalid_item_response');
    h.overrides.delete('/items/'+A);
  });
  await test('bridge status uses the existing token verification and reports last request',async()=>{
    const r=await h.call('GET','/oldscoins/status');
    assert.equal(r.status,200);assert.equal(r.body.api_verified,true);assert.equal(r.body.site_id,'MLA');assert(r.body.last_request);
    assert(!JSON.stringify(r.body).includes('fake-test-token'));
  });
  await test('invalid batch size rejected before API calls',async()=>{
    const before=h.calls.length;
    const r=await h.call('POST','/oldscoins/listings',{publications:Array.from({length:11},()=>A)});
    assert.equal(r.status,400);assert.equal(h.calls.length,before);
  });
  await test('legacy UPC search preserves actual API forbidden status',async()=>{
    const x=createHarness();
    x.overrides.set('/products/search',x.response(403,{message:'forbidden'}));
    const r=await x.load('catalog').resolveProduct({row_number:1,ean:'1234567890123'});
    assert.equal(r.status,'api_forbidden');assert.equal(r.api_http_status,403);assert.equal(r.api_endpoint,'/products/search');assert.equal(r.min_price,null);
  });
  await test('offer 403 retains catalog ID without claiming absent offers',async()=>{
    const x=createHarness();
    x.overrides.set('/products/search',x.response(200,{results:[{id:CAT,name:'test'}]}));
    x.overrides.set('/products/'+CAT+'/items',x.response(403,{message:'forbidden'}));
    const r=await x.load('catalog').resolveProduct({row_number:1,ean:'1234567890123'});
    assert.equal(r.status,'api_forbidden');assert.equal(r.api_http_status,403);assert.equal(r.catalog_product_id,CAT);
  });
  await test('genuine empty catalog search stays product_not_found',async()=>{
    const x=createHarness();
    x.overrides.set('/products/search',x.response(200,{results:[]}));
    const r=await x.load('catalog').resolveProduct({row_number:1,ean:'1234567890123'});
    assert.equal(r.status,'product_not_found');assert.equal(r.api_endpoint,'/products/search');
  });
  await test('UPC chooses lowest offer and cache preserves observation time',async()=>{
    const x=createHarness();
    x.overrides.set('/products/search',x.response(200,{results:[{id:CAT,name:'test'}]}));
    x.overrides.set('/products/'+CAT+'/items',x.response(200,{results:[{item_id:A,price:1200,currency_id:'ARS'},{item_id:B,price:500,currency_id:'ARS'}],paging:{total:2}}));
    const c=x.load('catalog'); const r=await c.resolveProduct({row_number:1,ean:'1234567890123'});
    assert.equal(r.item_id,B);assert.equal(r.min_price,500);
    const count=x.calls.length;await new Promise(resolve=>setTimeout(resolve,5));
    const cached=await c.resolveProduct({row_number:2,ean:'1234567890123'});
    assert.equal(cached.checked_at,r.checked_at);assert(cached.served_at);assert.equal(cached.row_number,2);assert.equal(cached.cache_hit,true);assert.equal(x.calls.length,count);
  });
  await test('partial catalog pages are not reported as a complete minimum',async()=>{
    const x=createHarness();
    x.overrides.set('/products/search',x.response(200,{results:[{id:CAT}]}));
    x.overrides.set('/products/'+CAT+'/items',args=>args.params.offset===0?x.response(200,{results:[{item_id:A,price:500,currency_id:'ARS'}],paging:{total:2,offset:0,limit:1}}):x.response(403,{message:'forbidden'}));
    const r=await x.load('catalog').resolveProduct({row_number:1,ean:'1234567890123'});
    assert.equal(r.status,'partial_ok');assert.equal(r.api_http_status,403);assert.equal(r.min_price,500);assert(r.warning);
  });
  await test('global monitor still returns all five countries and identifies MLA fallback',async()=>{
    const x=createHarness();
    x.overrides.set('/products/search',args=>x.response(200,{results:args.params.site_id==='MLA'?[{id:CAT}]:[]}));
    x.overrides.set('/products/'+CAT+'/items',x.response(200,{results:[{item_id:A,price:500,currency_id:'ARS'}],paging:{total:1}}));
    x.overrides.set('/marketplace/items/'+A,x.response(403,{}));
    const r=await x.load('catalog').resolveGlobalProduct({row_number:1,ean:'1234567890123'});
    assert.equal(Object.keys(r.country_results).length,5);assert.equal(r.country_results.MLA.min_price,500);assert.equal(r.cbt,CAT.slice(3));assert.equal(r.cbt_source,'mla_catalog');assert.equal(r.status,'partial_ok');
  });
  await test('global monitor retains authentic CBT identifier and labels its provenance',async()=>{
    const x=createHarness();
    x.overrides.set('/products/search',args=>x.response(200,{results:args.params.site_id==='MLA'?[{id:CAT}]:[]}));
    x.overrides.set('/products/'+CAT+'/items',x.response(200,{results:[{item_id:A,price:500,currency_id:'ARS'}],paging:{total:1}}));
    x.overrides.set('/marketplace/items/'+A,x.response(200,{cbt_item_id:'CBT12345678'}));
    const r=await x.load('catalog').resolveGlobalProduct({row_number:1,ean:'1234567890123'});
    assert.equal(r.cbt,'12345678');assert.equal(r.cbt_source,'cbt_item');assert.equal(r.cbt_item_id,'CBT12345678');
  });
  await test('legacy job webhook succeeds and original synchronous monitor responds',async()=>{
    const x=createHarness();
    x.overrides.set('/products/search',x.response(200,{results:[{id:CAT}]}));
    x.overrides.set('/products/'+CAT+'/items',x.response(200,{results:[{item_id:A,price:500,currency_id:'ARS'}],paging:{total:1}}));
    const w={'x-app-secret':'wp-test-secret'},n={'x-app-secret':'n8n-test-secret'};
    const j=await x.call('POST','/jobs',{sheet_url:'https://docs.google.com/spreadsheets/d/example',sheet_name:'UPC_ARG'},w);
    assert.equal(j.status,200);assert.equal(j.body.job.status,'sent_to_n8n');
    const job_id=j.body.job.job_id;
    const r=await x.call('POST','/monitor',{job_id,products:[{row_number:1,ean:'1234567890123'}]},n);
    assert.equal(r.status,200);assert.equal(r.body.results[0].min_price,500);
    const fetched=await x.call('GET','/jobs/:jobId',{job_id},w);assert.equal(fetched.body.job.processed,1);
    const cb=await x.call('POST','/n8n/callback',{job_id,status:'completed',updated_rows:1},n);assert.equal(cb.status,200);
  });
  await test('unconfigured legacy secrets fail closed',async()=>{
    const x=createHarness({noSecret:true});
    for(const [method,p] of [['POST','/jobs'],['POST','/monitor'],['POST','/monitor/queue']]){
      const response=await x.call(method,p,{},{});
      assert.equal(response.status,401);
    }
  });
  await test('database initializes original tables and restores token state',async()=>{
    const x=createHarness({env:{DATABASE_URL:'postgres://mock'},storedTokens:{access_token:'restored-token',user_id:'98',expires_at:0}});
    assert.equal(await x.load('database').initializeDatabase(),true);
    await x.load('meli-api').loadStoredTokens();
    await x.load('meli-api').meliRequest('/users/me');
    assert.equal(x.calls.at(-1).auth,'Bearer restored-token');
    assert(x.dbQueries.some(v=>v.sql.includes('CREATE TABLE IF NOT EXISTS meli_monitor_jobs')));
    assert(x.dbQueries.some(v=>v.sql.includes('CREATE TABLE IF NOT EXISTS meli_monitor_batches')));
    assert(x.dbQueries.some(v=>v.sql.includes('CREATE TABLE IF NOT EXISTS meli_monitor_state')));
  });
  await test('OAuth start protects account replacement and uses original callback URI',async()=>{
    const x=createHarness();
    const unauth=await x.call('GET','/auth/mercadolibre/start',{},{});
    assert.equal(unauth.status,200);assert(unauth.body.includes('type="password"'));
    const no=await x.call('POST','/auth/mercadolibre/start',{secret:'wrong'},{});assert.equal(no.status,401);
    const yes=await x.call('POST','/auth/mercadolibre/start',{secret:SECRET},{});
    assert.equal(yes.status,302);assert(new URL(yes.headers.Location).searchParams.get('state'));
    assert.equal(new URL(yes.headers.Location).searchParams.get('redirect_uri'),'https://example.test/oauth');
  });
  await test('OAuth callback persists authorization and checks identity',async()=>{
    const x=createHarness({oauthResponse:{status:200,data:{access_token:'new-token',refresh_token:'new-refresh',expires_in:21600,user_id:98},headers:{}},env:{DATABASE_URL:'postgres://mock'}});
    await x.load('database').initializeDatabase();
    const start=await x.call('POST','/auth/mercadolibre/start',{secret:SECRET},{});
    const state=new URL(start.headers.Location).searchParams.get('state');
    const cb=await x.call('GET','/auth/mercadolibre/callback?code=mock&state='+state);
    assert.equal(cb.status,200);assert(x.dbQueries.some(v=>v.sql.includes('INSERT INTO meli_monitor_state')));
    assert(x.calls.some(v=>v.path==='/users/me'&&v.auth==='Bearer new-token'));
  });
  await test('diagnostics requires the existing secret and rejects arbitrary paths',async()=>{
    const x=createHarness();
    const a=await x.call('POST','/diagnostics/run',{},{});assert.equal(a.status,401);
    const b=await x.call('POST','/diagnostics/run',{item_id:'https://example.com'});assert.equal(b.status,400);
    assert.equal(x.calls.length,0);
  });
  await test('diagnostics report distinguishes real upstream 403 from local network error and skipped cases',async()=>{
    const x=createHarness();
    x.overrides.set('/items/'+A,x.response(403,{code:'PA_UNAUTHORIZED_RESULT_FROM_POLICIES',blocked_by:'PolicyAgent'}));
    x.overrides.set('/products/'+CAT,x.response(200,{id:CAT,buy_box_winner:{item_id:B,price:100,currency_id:'ARS'}}));
    x.overrides.set('/products/'+CAT+'/items',x.response(403,{message:'forbidden'}));
    x.overrides.set('/products/search',x.response(200,{results:[{id:CAT}]}));
    const start=await x.call('POST','/diagnostics/run',{item_id:A,catalog_id:CAT,upc:'1234567890123'});
    assert.equal(start.status,202);
    for(let i=0;i<200;i++){const s=await x.call('GET','/diagnostics/status');if(!s.body.running)break;await new Promise(r=>setTimeout(r,5));}
    const r=await x.call('GET','/diagnostics/report?format=json');
    assert.equal(r.body.state,'completed');assert.equal(r.body.tests.find(t=>t.name==='selected_listing').http_status,403);assert.equal(r.body.tests.find(t=>t.name==='selected_listing').error.blocked_by,'PolicyAgent');
    assert.equal(r.body.tests.find(t=>t.name==='catalog_control_detail').result.buy_box_winner.item_id,B);
    assert.equal(r.body.tests.find(t=>t.name==='catalog_control_detail').result.buy_box_winner.is_minimum,false);
    assert.equal(r.body.tests.find(t=>t.name==='catalog_upc').http_status,200);
    assert.equal(r.body.tests.find(t=>t.name==='owner_control_listing').outcome,'SKIPPED');
    assert.equal(r.body.tests.find(t=>t.name==='selected_listing_prices').http_status,null);
    const txt=await x.call('GET','/diagnostics/report');assert(txt.body.includes('HTTP 403'));assert(txt.headers['Content-Disposition'].includes('.txt'));assert(!txt.body.includes('fake-test-token'));
  });
  await test('debug routes require existing secret even when enabled',async()=>{
    const x=createHarness({env:{ENABLE_DEBUG_ENDPOINTS:'true'}});
    const r=await x.call('GET','/debug/meli-token',{},{});assert.equal(r.status,401);
    const ok=await x.call('GET','/debug/meli-token');assert.equal(ok.status,200);assert(!JSON.stringify(ok.body).includes('fake-test-token'));
  });
  console.log('All '+n+' mocked integration tests passed.');
})().catch(error=>{console.error(error);process.exitCode=1;});
