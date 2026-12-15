require("dotenv").config();
const pino = require("pino");
const { v4: uuidv4 } = require("uuid");
const crypto = require("crypto");
const logger = pino({
  level: process.env.LOG_LEVEL || "info",
  redact: [
    "req.headers.authorization",
    "req.headers.x-app-secret",
    "req.headers.x-signature",
    "req.body.secret",
    "*.shared_secret",
    "*.access_token",
    "*.refresh_token",
    "*.client_secret",
    "*.token",
    "*.authorization"
  ]
});

const config = {
  port: Number(process.env.PORT || 3000),
  appBaseUrl: process.env.APP_BASE_URL || `http://localhost:${process.env.PORT || 3000}`,
  wpSharedSecret: process.env.WP_SHARED_SECRET || "",
  n8nSharedSecret: process.env.N8N_SHARED_SECRET || "",
  n8nWebhookUrl: process.env.N8N_WEBHOOK_URL || "",
  n8nBatchResultsWebhookUrl: process.env.N8N_BATCH_RESULTS_WEBHOOK_URL || "",
  databaseUrl: process.env.DATABASE_URL || "",
  databaseSsl: String(process.env.DATABASE_SSL || "false") === "true",
  dbPoolMax: Math.max(1, Math.min(20, Number(process.env.DB_POOL_MAX || 5))),
  batchWorkerIntervalMs: Math.max(250, Number(process.env.BATCH_WORKER_INTERVAL_MS || 1000)),
  callbackWorkerIntervalMs: Math.max(500, Number(process.env.CALLBACK_WORKER_INTERVAL_MS || 2000)),
  batchLeaseMs: Math.max(60000, Number(process.env.BATCH_LEASE_MS || 1000 * 60 * 30)),
  callbackLeaseMs: Math.max(30000, Number(process.env.CALLBACK_LEASE_MS || 1000 * 60 * 2)),
  batchMaxAttempts: Math.max(1, Number(process.env.BATCH_MAX_ATTEMPTS || 5)),
  callbackMaxAttempts: Math.max(0, Number(process.env.CALLBACK_MAX_ATTEMPTS || 0)),
  retryBaseMs: Math.max(1000, Number(process.env.RETRY_BASE_MS || 5000)),
  retryMaxMs: Math.max(10000, Number(process.env.RETRY_MAX_MS || 1000 * 60 * 15)),
  callbackTimeoutMs: Math.max(5000, Number(process.env.N8N_CALLBACK_TIMEOUT_MS || 30000)),
  meliClientId: process.env.MELI_CLIENT_ID || "",
  meliClientSecret: process.env.MELI_CLIENT_SECRET || "",
  meliRedirectUri: process.env.MELI_REDIRECT_URI || "",
  meliSiteId: String(process.env.MELI_SITE_ID || "MLA").trim().toUpperCase(),
  meliAuthMode: String(process.env.MELI_AUTH_MODE || "standard").trim().toLowerCase(),
  allowedOrigins: (process.env.ALLOWED_ORIGINS || "").split(",").map(value => value.trim()).filter(Boolean),
  maxProductsPerRequest: Number(process.env.MAX_PRODUCTS_PER_JOB || 100),
  meliConcurrency: Number(process.env.MELI_CONCURRENCY || 2),
  productConcurrency: Math.max(1, Math.floor(Number(process.env.PRODUCT_CONCURRENCY) || 2)),
  meliMinTimeMs: Number(process.env.MELI_MIN_TIME_MS || 700),
  cacheTtlMs: Number(process.env.CACHE_TTL_MS || 1000 * 60 * 60 * 6),
  httpTimeoutMs: Number(process.env.HTTP_TIMEOUT_MS || 20000),
  maxApiDiagnosticLogs: Number(process.env.MAX_API_DIAGNOSTIC_LOGS || 20),
  requireApiPreflight: String(process.env.REQUIRE_API_PREFLIGHT || "true") === "true",
  catalogItemsPageSize: Math.max(1, Math.min(50, Number(process.env.MELI_CATALOG_ITEMS_PAGE_SIZE || 50))),
  maxCatalogItemPages: Math.max(1, Math.min(20, Number(process.env.MELI_MAX_CATALOG_ITEM_PAGES || 20))),
  cacheSuccessfulResults: String(process.env.CACHE_SUCCESSFUL_RESULTS || "true") === "true",
  tokenRefreshLeadMs: Number(process.env.MELI_TOKEN_REFRESH_LEAD_MS || 1000 * 60 * 60),
  tokenCheckIntervalMs: Number(process.env.MELI_TOKEN_CHECK_INTERVAL_MS || 1000 * 60 * 10)
};

const GLOBAL_SITE_ID = "GLOBAL";
const GLOBAL_SHEET_NAME = "UPC_GLOBAL";
const GLOBAL_CURRENCY_ID = "MULTI";
const NATIONAL_JOB_TYPE = "ean_to_mla";
const GLOBAL_JOB_TYPE = "ean_global";
const SUPPORTED_JOB_TYPES = [NATIONAL_JOB_TYPE, GLOBAL_JOB_TYPE];

const marketSites = {
  MLA: { sheet_name: "UPC_ARG", currency_id: "ARS", auth_base: "https://auth.mercadolibre.com.ar" },
  MLM: { sheet_name: "UPC_MEX", currency_id: "MXN", auth_base: "https://auth.mercadolibre.com.mx" },
  MCO: { sheet_name: "UPC_COL", currency_id: "COP", auth_base: "https://auth.mercadolibre.com.co" },
  MLC: { sheet_name: "UPC_CHI", currency_id: "CLP", auth_base: "https://auth.mercadolibre.cl" },
  MLB: { sheet_name: "UPC_BRA", currency_id: "BRL", auth_base: "https://auth.mercadolivre.com.br" }
};

const globalSites = Object.keys(marketSites);

function resolveMarket(data = {}) {
  const sheetName = String(data.sheet_name || "").trim();
  const fromSheet = globalSites.find(id => marketSites[id].sheet_name === sheetName);
  const explicitSite = String(data.site_id || "").trim().toUpperCase();
  const isGlobalSheet = sheetName === GLOBAL_SHEET_NAME;
  const isGlobalSite = explicitSite === GLOBAL_SITE_ID;

  if (isGlobalSheet || isGlobalSite) {
    if ((isGlobalSheet && explicitSite && !isGlobalSite) || (isGlobalSite && sheetName && !isGlobalSheet)) {
      throw apiError("La pestaña UPC_GLOBAL requiere el modo GLOBAL", { code: "sheet_site_mismatch", status: 400 });
    }
    return { site_id: GLOBAL_SITE_ID, currency_id: GLOBAL_CURRENCY_ID, sheet_name: GLOBAL_SHEET_NAME };
  }

  const siteId = explicitSite || fromSheet || String(config.meliSiteId).trim().toUpperCase();
  if (!marketSites[siteId]) throw apiError("País no soportado", { code: "invalid_site_id", status: 400 });
  if (fromSheet && explicitSite && fromSheet !== explicitSite) {
    throw apiError("El país no coincide con la pestaña", { code: "sheet_site_mismatch", status: 400 });
  }
  return { site_id: siteId, currency_id: marketSites[siteId].currency_id, sheet_name: sheetName || marketSites[siteId].sheet_name };
}

function assertJobMode(jobType, market) {
  if (!SUPPORTED_JOB_TYPES.includes(jobType)) {
    throw apiError("Tipo de trabajo no soportado", { code: "unsupported_job_type", status: 400 });
  }
  if ((jobType === GLOBAL_JOB_TYPE) !== (market.site_id === GLOBAL_SITE_ID)) {
    throw apiError("El tipo de trabajo no coincide con el mercado", { code: "job_site_conflict", status: 409 });
  }
}
function nowIso() {
  return new Date().toISOString();
}

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function normalizeEan(value) {
  return String(value || "").replace(/[^\d]/g, "").trim();
}

function isValidEan(value) {
  const ean = normalizeEan(value);
  return ean.length >= 8 && ean.length <= 14;
}

function safeJobId() {
  return `job_${Date.now()}_${uuidv4().replace(/-/g, "").slice(0, 12)}`;
}
function isGoogleSheetUrl(url) {
  try {
    const parsed = new URL(url);
    const host = parsed.hostname.toLowerCase();
    if (!["docs.google.com", "drive.google.com"].includes(host)) return false;
    if (host === "docs.google.com" && !parsed.pathname.includes("/spreadsheets/")) return false;
    return true;
  } catch {
    return false;
  }
}

function verifySharedSecret(req, expectedSecret) {
  if (!expectedSecret) return false;
  const received = req.header("x-app-secret") || "";
  if (!received) return false;
  const a = Buffer.from(received);
  const b = Buffer.from(expectedSecret);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function verifyHmac(req, expectedSecret) {
  if (!expectedSecret) return true;
  const signature = req.header("x-signature");
  if (!signature) return true;
  const body = JSON.stringify(req.body || {});
  const expected = crypto.createHmac("sha256", expectedSecret).update(body).digest("hex");
  const cleanSignature = signature.replace(/^sha256=/, "");
  const a = Buffer.from(cleanSignature);
  const b = Buffer.from(expected);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function requireWp(req, res, next) {
  if (!config.wpSharedSecret || !verifySharedSecret(req, config.wpSharedSecret)) {
    return res.status(401).json({ ok: false, error: "unauthorized_wordpress" });
  }
  if (!verifyHmac(req, config.wpSharedSecret)) {
    return res.status(401).json({ ok: false, error: "invalid_wordpress_signature" });
  }
  return next();
}

function requireN8n(req, res, next) {
  if (!config.n8nSharedSecret || !verifySharedSecret(req, config.n8nSharedSecret)) {
    return res.status(401).json({ ok: false, error: "unauthorized_n8n" });
  }
  if (!verifyHmac(req, config.n8nSharedSecret)) {
    return res.status(401).json({ ok: false, error: "invalid_n8n_signature" });
  }
  return next();
}

function classifyApiError(status, data) {
  const detail = data && typeof data === "object" ? JSON.stringify(data).slice(0, 1000) : String(data || "").slice(0, 1000);
  if (status === 401) return { code: "api_unauthorized", retryable: false, requires_reauthorization: true, detail };
  if (status === 403) return { code: "api_forbidden", retryable: false, requires_reauthorization: false, detail };
  if (status === 404) return { code: "api_endpoint_not_found", retryable: false, requires_reauthorization: false, detail };
  if (status === 429) return { code: "api_rate_limited", retryable: true, requires_reauthorization: false, detail };
  if (status >= 500) return { code: "api_unavailable", retryable: true, requires_reauthorization: false, detail };
  return { code: `api_http_${status}`, retryable: status >= 500, requires_reauthorization: false, detail };
}

function apiError(message, properties = {}) {
  const error = new Error(message);
  Object.assign(error, properties);
  return error;
}

async function mapWithConcurrency(items, concurrency, worker) {
  const results = new Array(items.length);
  let nextIndex = 0;
  const workerCount = Math.min(Math.max(1, concurrency), items.length);

  async function runWorker() {
    while (true) {
      const index = nextIndex;
      nextIndex += 1;
      if (index >= items.length) return;
      results[index] = await worker(items[index]);
    }
  }

  await Promise.all(Array.from({ length: workerCount }, () => runWorker()));
  return results;
}


function requireAdmin(req, res, next) {
  const secrets = [process.env.OLDSCOINS_SHARED_SECRET, config.wpSharedSecret, config.n8nSharedSecret].filter(Boolean);
  if (!secrets.length) return res.status(503).json({ok:false,error:"admin_secret_missing"});
  if (!secrets.some(secret => verifySharedSecret(req,secret) && verifyHmac(req,secret))) {
    return res.status(401).json({ok:false,error:"unauthorized_admin"});
  }
  return next();
}

module.exports = { config, logger, GLOBAL_SITE_ID, GLOBAL_SHEET_NAME, GLOBAL_CURRENCY_ID, NATIONAL_JOB_TYPE, GLOBAL_JOB_TYPE, SUPPORTED_JOB_TYPES, marketSites, globalSites, resolveMarket, assertJobMode, nowIso, sleep, normalizeEan, isValidEan, safeJobId, isGoogleSheetUrl, verifySharedSecret, verifyHmac, requireWp, requireN8n, requireAdmin, classifyApiError, apiError, mapWithConcurrency };
