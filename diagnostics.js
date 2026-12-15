const { v4: uuidv4 } = require("uuid");
const { config, logger, nowIso, requireAdmin, apiError } = require("./core");
const meli = require("./meli-api");
const catalog = require("./catalog");

const DEFAULTS = {item_id:"MLA1510754511",catalog_id:"MLA14719808",query:"moneda argentina 2 centavos 1896",site_id:"MLA"};
let active = null;
let lastReport = null;

function safeText(value, max=220) {
  if (typeof value !== "string") return null;
  return value.replace(/Bearer\s+\S+/gi,"[redacted]").replace(/(?:APP_USR|TEST)-[A-Za-z0-9_-]+/g,"[redacted]").slice(0,max);
}

function numberOrNull(value) {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function summary(data) {
  if (Array.isArray(data)) return {type:"array",count:data.length,sample:data.slice(0,6).map(entry=>{
    const raw = entry?.body && typeof entry.body==="object" ? entry.body : entry;
    return {id:safeText(String(entry?.id ?? raw?.id ?? raw?.item_id ?? ""),50),status_code:numberOrNull(entry?.status_code ?? entry?.code),fields:raw && typeof raw==="object"?Object.keys(raw).slice(0,60):[],price:numberOrNull(raw?.price),currency_id:safeText(raw?.currency_id,10),reason:safeText(raw?.message)};
  })};
  if (!data || typeof data !== "object") return {type:typeof data};
  const rows = catalog.extractResults(data);
  const out = {fields:Object.keys(data).slice(0,100),id:typeof data.id==="number"?data.id:safeText(data.id,60),name:safeText(data.name || data.title),status:safeText(data.status),site_id:safeText(data.site_id,12),catalog_product_id:safeText(data.catalog_product_id,60),user_product_id:safeText(data.user_product_id,60),cbt_item_id:safeText(data.cbt_item_id,60),seller_id:typeof data.seller_id==="number"?data.seller_id:null,condition:safeText(data.condition),price:numberOrNull(data.price),amount:numberOrNull(data.amount),currency_id:safeText(data.currency_id,12),available_quantity_reference:numberOrNull(data.available_quantity),description_present:typeof data.plain_text==="string" || typeof data.text==="string" || !!data.short_description,description_length:typeof data.plain_text==="string"?data.plain_text.length:typeof data.text==="string"?data.text.length:typeof data.short_description?.content==="string"?data.short_description.content.length:null,pictures:Array.isArray(data.pictures)?data.pictures.length:null,attributes:Array.isArray(data.attributes)?data.attributes.length:null,buy_box_winner_present:!!data.buy_box_winner,buy_box_winner:catalog.catalogWinner(data),buy_box_winner_price_range_present:!!data.buy_box_winner_price_range};
  const range = data.buy_box_winner_price_range;
  if (range && typeof range==="object") out.buy_box_winner_price_range = {min:numberOrNull(range.min?.price),max:numberOrNull(range.max?.price),currency_id:safeText(range.min?.currency_id,12)};
  if (rows.length || Array.isArray(data.results) || Array.isArray(data.items)) {
    out.result_count=rows.length;
    out.total=numberOrNull(data.paging?.total);
    out.sample=rows.slice(0,6).map(row=>{
      if (typeof row==="string") return {id:safeText(row,60)};
      const normalized=catalog.normalizeCatalogOffer(row,null,"diagnostic");
      return {id:safeText(row?.id || row?.item_id,60),title:safeText(row?.name || row?.title),price:normalized?.price ?? null,currency_id:normalized?.currency_id ?? null,status:safeText(row?.status),fields:Object.keys(row || {}).slice(0,40)};
    });
  }
  return out;
}

function input(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) throw apiError("Invalid JSON body",{status:400});
  const id=(key,type,fallback=null)=>body[key]===undefined || body[key]===null || body[key]==="" ? fallback : catalog.strictId(body[key],type);
  const item_id=id("item_id","item",DEFAULTS.item_id);
  const catalog_id=id("catalog_id","catalog",DEFAULTS.catalog_id);
  const own_item_id=id("own_item_id","item");
  const second_item_id=id("second_item_id","item");
  const user_product_id=id("user_product_id","user_product");
  const cbt_id=id("cbt_id","cbt");
  const site_id=String(body.site_id || DEFAULTS.site_id).toUpperCase();
  if (!["MLA","MLB","MLM","MLC","MCO"].includes(site_id)) throw apiError("Unsupported site",{status:400});
  let upc=null;
  if (body.upc!==undefined && body.upc!==null && body.upc!=="") {
    upc=String(body.upc).trim();
    if (!/^\d{8,14}$/.test(upc)) throw apiError("UPC/EAN must contain 8–14 digits",{status:400});
  }
  const query=String(body.query || DEFAULTS.query).trim().slice(0,180);
  if (!query) throw apiError("Invalid catalog query",{status:400});
  return {item_id,catalog_id,own_item_id,second_item_id,user_product_id,cbt_id,upc,query,site_id};
}

function upstreamError(error) {
  const data=error?.data && typeof error.data==="object"?error.data:{};
  const localCodes=["api_not_authenticated","api_credentials_missing","api_reauthorization_required","api_network_error"];
  const actual=Number(error?.upstream_status);
  return {code:error?.code || "unexpected_error",message:safeText(error?.message),upstream_http_status:Number.isInteger(actual) && actual>=100 ? actual : null,local_status:localCodes.includes(error?.code) || !Number.isInteger(actual) ? numberOrNull(error?.status) : null,upstream_code:safeText(data.code || data.error),upstream_message:safeText(data.message),blocked_by:safeText(data.blocked_by),retryable:Boolean(error?.retryable),requires_reauthorization:Boolean(error?.requires_reauthorization)};
}

function relevantCatalogId(data) {
  const rows=catalog.extractResults(data);
  for (const entry of rows) {
    try { return catalog.strictId(entry?.id || entry?.catalog_product_id,"catalog"); } catch {}
  }
  return null;
}

function relevantOfferId(data) {
  const rows=catalog.extractResults(data);
  for (const entry of rows) {
    try { return catalog.strictId(entry?.item_id || entry?.id,"item"); } catch {}
  }
  return null;
}

function reportText(report) {
  const lines=["OLDSCOINS / MERCADO LIBRE - API DIAGNOSTICS",`Report ID: ${report.id}`,`Started: ${report.started_at}`,`Completed: ${report.completed_at || "running"}`,`State: ${report.state}`,`Authentication mode: ${report.auth_mode}`,`Inputs: ${JSON.stringify(report.inputs)}`,""];
  for (const p of report.tests) {
    lines.push(`${p.name} | ${p.method || "GET"} ${p.endpoint || "-"} | ${p.outcome} | HTTP ${p.http_status ?? "NO_HTTP_RESPONSE"} | ${p.duration_ms ?? 0} ms`);
    if (p.params) lines.push("Parameters: "+JSON.stringify(p.params));
    if (p.reason) lines.push("Reason: "+p.reason);
    if (p.result) lines.push("Data: "+JSON.stringify(p.result,null,2));
    if (p.error) lines.push("Error: "+JSON.stringify(p.error,null,2));
    lines.push("");
  }
  lines.push("Summary: "+JSON.stringify(report.summary || {}));
  return lines.join("\n")+"\n";
}

async function execute(report) {
  const cfg=report.inputs;
  function skipped(name,reason) {
    const result={name,outcome:"SKIPPED",http_status:null,reason};
    report.tests.push(result);
    logger.info({diagnostic_id:report.id,test_name:name,outcome:result.outcome,reason},"API diagnostic result");
  }
  async function probe(name,path,params={}) {
    if (report.tests.length>=30) {skipped(name,"Diagnostic request budget reached.");return null;}
    const start=Date.now();
    let entry, data=null;
    try {
      const received=await meli.meliRequest(path,{params,maxRetries:0,refreshOn401:false,withResponse:true,operation:"diagnostic_"+name});
      data=received.data;
      entry={name,method:"GET",endpoint:path,params,outcome:"HTTP_SUCCESS",http_status:received.http_status,duration_ms:Date.now()-start,result:summary(data)};
    } catch(error) {
      const e=upstreamError(error);
      entry={name,method:"GET",endpoint:path,params,outcome:e.upstream_http_status===null?"LOCAL_ERROR":"HTTP_ERROR",http_status:e.upstream_http_status,duration_ms:Date.now()-start,error:e};
    }
    report.tests.push(entry);
    logger.info({diagnostic_id:report.id,test_name:name,endpoint:path,http_status:entry.http_status,outcome:entry.outcome,duration_ms:entry.duration_ms,result:entry.result,error:entry.error},"API diagnostic result");
    return data;
  }
  try {
    const me=await probe("account","/users/me");
    if (config.meliAuthMode==="global_selling" && /^\d+$/.test(String(me?.id || ""))) await probe("global_selling_account","/marketplace/users/"+me.id);
    else skipped("global_selling_account","Global Selling account ID not available or mode is standard.");
    const item=await probe("selected_listing","/items/"+cfg.item_id);
    await probe("selected_listing_description","/items/"+cfg.item_id+"/description");
    await probe("selected_listing_sale_price","/items/"+cfg.item_id+"/sale_price",{context:"channel_marketplace"});
    await probe("selected_listing_prices","/items/"+cfg.item_id+"/prices");
    await probe("selected_marketplace_item","/marketplace/items/"+cfg.item_id);
    await probe("bulk_listings","/items/bulk",{ids:[...new Set([cfg.item_id,cfg.second_item_id,cfg.own_item_id].filter(Boolean))].join(",")});
    const control=await probe("catalog_control_detail","/products/"+cfg.catalog_id);
    await probe("catalog_control_offers","/products/"+cfg.catalog_id+"/items",{limit:5,offset:0});
    const query=await probe("catalog_keyword","/products/search",{site_id:"MLA",status:"active",q:cfg.query,limit:5});
    const domain=await probe("catalog_coin_domain","/products/search",{site_id:"MLA",status:"active",domain_id:"MLA-COINS",q:cfg.query,limit:5});
    const found=relevantCatalogId(domain)||relevantCatalogId(query);
    if (found) {
      const raw=await probe("coin_catalog_detail","/products/"+found);
      const offers=await probe("coin_catalog_offers","/products/"+found+"/items",{limit:5,offset:0});
      const winner=catalog.catalogWinner(raw)?.item_id || relevantOfferId(offers);
      if (winner && winner!==cfg.item_id) await probe("coin_catalog_result_listing","/items/"+winner);
      else skipped("coin_catalog_result_listing","No different exact listing ID was returned.");
    } else {
      for (const n of ["coin_catalog_detail","coin_catalog_offers","coin_catalog_result_listing"]) skipped(n,"No catalog identifier was returned by the coin search.");
    }
    if (cfg.upc) {
      const upc=await probe("catalog_upc","/products/search",{site_id:cfg.site_id,status:"active",product_identifier:cfg.upc,limit:5});
      const cid=relevantCatalogId(upc);
      if (cid) {
        const detail=await probe("upc_catalog_detail","/products/"+cid);
        const offers=await probe("upc_catalog_offers","/products/"+cid+"/items",{limit:5,offset:0});
        const winner=relevantOfferId(offers) || catalog.catalogWinner(detail)?.item_id;
        if (winner) await probe("upc_result_listing","/items/"+winner);
        else skipped("upc_result_listing","Catalog did not return an exact offer identifier.");
      } else {
        for (const n of ["upc_catalog_detail","upc_catalog_offers","upc_result_listing"]) skipped(n,"UPC search did not return a catalog identifier.");
      }
    } else for (const n of ["catalog_upc","upc_catalog_detail","upc_catalog_offers","upc_result_listing"]) skipped(n,"Provide an actual UPC/EAN already used with the monitor.");
    let upid=cfg.user_product_id;
    if (!upid && item?.user_product_id) {
      try { upid=catalog.strictId(item.user_product_id,"user_product"); } catch {}
    }
    if (upid) await probe("user_product","/user-products/"+upid);
    else skipped("user_product","Provide an MLAU identifier or a listing returning user_product_id.");
    if (cfg.cbt_id) await probe("cbt_item","/marketplace/items/"+cfg.cbt_id);
    else skipped("cbt_item","Provide a CBT identifier if available.");
    if (cfg.own_item_id) {
      await probe("owner_control_listing","/items/"+cfg.own_item_id);
      await probe("owner_control_sale_price","/items/"+cfg.own_item_id+"/sale_price",{context:"channel_marketplace"});
    } else {
      skipped("owner_control_listing","Provide a listing owned by the authorized seller for comparison.");
      skipped("owner_control_sale_price","Provide a listing owned by the authorized seller for comparison.");
    }
    report.state="completed";
  } catch(error) {
    report.state="failed";
    report.failure=safeText(error.message);
  } finally {
    report.completed_at=nowIso();
    report.summary=report.tests.reduce((acc,p)=>{const key=p.outcome==="SKIPPED"?"skipped":p.http_status===null?"no_http_response":String(p.http_status);acc[key]=(acc[key]||0)+1;return acc;},{});
    lastReport=report;
    active=null;
    logger.info({diagnostic_id:report.id,state:report.state,summary:report.summary},"API diagnostic finished");
  }
}

function registerRoutes(app) {
  app.post("/diagnostics/run",requireAdmin,(req,res)=>{
    res.set("Cache-Control","no-store");
    if (active) return res.status(409).json({ok:false,error:"diagnostic_running",id:active.id});
    let normalized;
    try { normalized=input(req.body || {}); }
    catch(e) { return res.status(400).json({ok:false,error:e.code||"invalid_input",message:e.message}); }
    const report={id:uuidv4(),state:"running",started_at:nowIso(),auth_mode:config.meliAuthMode,inputs:normalized,tests:[]};
    active=report;
    setImmediate(()=>execute(report));
    return res.status(202).json({ok:true,id:report.id,state:"running",status:"/diagnostics/status",report:"/diagnostics/report"});
  });
  app.get("/diagnostics/status",requireAdmin,(req,res)=>{
    res.set("Cache-Control","no-store");
    return res.json({ok:true,running:!!active,id:active?.id || lastReport?.id || null,state:active?.state || lastReport?.state || "not_run",completed_tests:(active || lastReport)?.tests.length || 0,summary:lastReport?.summary || null,report:"/diagnostics/report"});
  });
  app.get("/diagnostics/report",requireAdmin,(req,res)=>{
    res.set("Cache-Control","no-store");
    const report=active || lastReport;
    if (!report) return res.status(404).json({ok:false,error:"diagnostic_not_run"});
    if (req.query?.format==="json") return res.json(report);
    res.set("Content-Type","text/plain; charset=utf-8");
    res.set("Content-Disposition",'attachment; filename="oldscoins-test-results.txt"');
    return res.send(reportText(report));
  });
  app.get("/debug/meli-token",requireAdmin,(req,res)=>{
    if (process.env.ENABLE_DEBUG_ENDPOINTS!=="true") return res.status(404).json({ok:false,error:"not_found"});
    const t=meli.getTokenMetadata();
    res.set("Cache-Control","no-store");
    return res.json({ok:true,mode:"mercadolibre_api_only",auth_mode:config.meliAuthMode,credentials_configured:meli.hasMeliCredentials(),connected:meli.hasMeliToken(),expires_at:t.expires_at,expires_at_iso:t.expires_at?new Date(t.expires_at).toISOString():null,expired:t.expired,user_id:t.user_id,has_refresh_token:t.has_refresh_token,api_verification:meli.getVerification()});
  });
  app.post("/debug/resolve",requireAdmin,async(req,res)=>{
    if (process.env.ENABLE_DEBUG_ENDPOINTS!=="true") return res.status(404).json({ok:false,error:"not_found"});
    try {
      const verification=await meli.verifyMeliApiConnection(true);
      if (!verification.ok) return res.status(503).json({ok:false,error:"meli_api_not_ready",api_status:verification.status,api_error:verification.error});
      const row={row_number:Number(req.body.row_number||1),ean:req.body.ean,brand:req.body.brand||"",name:req.body.name||""};
      const result=req.body.site_id==="GLOBAL"?await catalog.resolveGlobalProduct(row):await catalog.resolveProduct(row,req.body.site_id||config.meliSiteId);
      const ok=["ok","partial_ok"].includes(result.status);
      return res.status(ok?200:result.api_http_status>=400&&result.api_http_status<600?result.api_http_status:404).json({ok,result});
    } catch(error) { return res.status(error.status>=400&&error.status<600?error.status:500).json({ok:false,error:error.code||"internal_error",message:error.message}); }
  });
}

module.exports={registerRoutes,input,summary,reportText};
