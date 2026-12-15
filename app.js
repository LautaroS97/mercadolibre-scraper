require("dotenv").config();

const express = require("express");
const axios = require("axios");
const { z } = require("zod");
const helmet = require("helmet");
const cors = require("cors");
const rateLimit = require("express-rate-limit");
const pino = require("pino");
const Bottleneck = require("bottleneck");
const { v4: uuidv4 } = require("uuid");
const crypto = require("crypto");
const { Pool } = require("pg");

const app = express();

const logger = pino({
  level: process.env.LOG_LEVEL || "info",
  redact: [
    "req.headers.authorization",
    "req.headers.x-app-secret",
    "req.headers.x-signature",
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

// El modo GLOBAL es un identificador interno del trabajo, no un site_id de la API de Mercado Libre.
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

const jobs = new Map();
const productCache = new Map();
const authStates = new Map();

let meliTokens = {
  access_token: process.env.MELI_ACCESS_TOKEN || "",
  refresh_token: process.env.MELI_REFRESH_TOKEN || "",
  expires_at: process.env.MELI_ACCESS_TOKEN_EXPIRES_AT ? Number(process.env.MELI_ACCESS_TOKEN_EXPIRES_AT) : 0,
  user_id: process.env.MELI_USER_ID || ""
};

let refreshPromise = null;
let apiVerificationCache = {
  checked_at: 0,
  ok: false,
  user_id: "",
  global_selling_verified: false,
  status: "not_checked",
  error: ""
};
let apiDiagnosticCount = 0;
let lastTokenRefreshWarningAt = 0;
let dbPool = null;
let databaseReady = false;
let batchWorkerRunning = false;
let callbackWorkerRunning = false;

const meliLimiter = new Bottleneck({
  maxConcurrent: config.meliConcurrency,
  minTime: config.meliMinTimeMs
});

const http = axios.create({
  timeout: config.httpTimeoutMs,
  headers: {
    "User-Agent": "MeliMonitorService/4.0",
    "Accept-Language": "es-AR,es;q=0.9,en;q=0.8"
  },
  maxRedirects: 3,
  validateStatus: status => status >= 200 && status < 600
});

app.set("trust proxy", 1);
app.use(helmet());
app.use(cors({
  origin(origin, callback) {
    if (!origin) return callback(null, true);
    if (!config.allowedOrigins.length) return callback(null, true);
    if (config.allowedOrigins.includes(origin)) return callback(null, true);
    return callback(new Error("Origin no permitido"));
  }
}));
app.use(express.json({ limit: "2mb" }));
app.use(rateLimit({
  windowMs: 60 * 1000,
  max: 240,
  standardHeaders: true,
  legacyHeaders: false
}));

const jobSchema = z.object({
  sheet_url: z.string().min(10).max(1000),
  sheet_name: z.string().min(1).max(100).optional().default(""),
  site_id: z.enum(["MLA", "MLM", "MCO", "MLC", "MLB", "GLOBAL"]).optional(),
  job_type: z.enum([NATIONAL_JOB_TYPE, GLOBAL_JOB_TYPE]).optional(),
  email: z.string().email().optional().or(z.literal(""))
});

const productSchema = z.object({
  row_number: z.number().int().positive(),
  ean: z.union([z.string(), z.number()]),
  brand: z.string().optional().default(""),
  name: z.string().optional().default("")
});

const monitorSchema = z.object({
  job_id: z.string().min(8).max(100),
  products: z.array(productSchema).min(1),
  site_id: z.enum(["MLA", "MLM", "MCO", "MLC", "MLB", "GLOBAL"]).optional(),
  job_type: z.enum([NATIONAL_JOB_TYPE, GLOBAL_JOB_TYPE]).optional(),
  total_products: z.union([z.string(), z.number()]).optional(),
  batch_index: z.union([z.string(), z.number()]).optional(),
  total_batches: z.union([z.string(), z.number()]).optional()
});

const callbackSchema = z.object({
  job_id: z.string().min(8).max(100),
  status: z.string().min(2).max(50),
  updated_rows: z.number().int().nonnegative().optional().default(0),
  error: z.string().max(1000).optional().default("")
});

const testProductSchema = z.object({
  site_id: z.enum(["MLA", "MLM", "MCO", "MLC", "MLB", "GLOBAL"]).optional(),
  ean: z.union([z.string(), z.number()]),
  brand: z.string().optional().default(""),
  name: z.string().optional().default("")
});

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

function publicJob(job) {
  return {
    job_id: job.job_id,
    job_type: job.job_type,
    status: job.status,
    sheet_url: job.sheet_url,
    sheet_name: job.sheet_name,
    site_id: job.site_id,
    currency_id: job.currency_id,
    total: job.total,
    processed: job.processed,
    ok: job.ok,
    not_found: job.not_found,
    no_offers: job.no_offers,
    api_errors: job.api_errors,
    errors: job.errors,
    updated_rows: job.updated_rows,
    created_at: job.created_at,
    started_at: job.started_at,
    finished_at: job.finished_at,
    error: job.error,
    total_batches: Number(job.total_batches || 0),
    synced_batches: Number(job.synced_batches || 0)
  };
}

function createEmptyJob(data) {
  const market = resolveMarket(data);
  const jobType = data.job_type || (market.site_id === GLOBAL_SITE_ID ? GLOBAL_JOB_TYPE : NATIONAL_JOB_TYPE);
  assertJobMode(jobType, market);
  return {
    job_id: data.job_id,
    job_type: jobType,
    sheet_url: data.sheet_url || "",
    sheet_name: data.sheet_name || (market.site_id === GLOBAL_SITE_ID ? GLOBAL_SHEET_NAME : ""),
    site_id: market.site_id,
    currency_id: market.currency_id,
    email: data.email || "",
    status: data.status || "pending",
    total: Number(data.total || 0),
    processed: 0,
    ok: 0,
    not_found: 0,
    no_offers: 0,
    api_errors: 0,
    errors: 0,
    updated_rows: 0,
    created_at: data.created_at || nowIso(),
    started_at: null,
    finished_at: null,
    error: "",
    total_batches: Number(data.total_batches || 0),
    synced_batches: Number(data.synced_batches || 0)
  };
}

function dateToIso(value) {
  if (!value) return null;
  if (value instanceof Date) return value.toISOString();
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? String(value) : parsed.toISOString();
}

function jobFromRow(row) {
  if (!row) return null;
  const market = resolveMarket({ sheet_name: row.sheet_name, site_id: row.site_id });
  return {
    job_id: row.job_id,
    job_type: row.job_type,
    sheet_url: row.sheet_url || "",
    sheet_name: row.sheet_name || "",
    site_id: market.site_id,
    currency_id: market.currency_id,
    email: row.email || "",
    status: row.status || "pending",
    total: Number(row.total || 0),
    processed: Number(row.processed || 0),
    ok: Number(row.ok_count || 0),
    not_found: Number(row.not_found || 0),
    no_offers: Number(row.no_offers || 0),
    api_errors: Number(row.api_errors || 0),
    errors: Number(row.errors || 0),
    updated_rows: Number(row.updated_rows || 0),
    total_batches: Number(row.total_batches || 0),
    synced_batches: Number(row.synced_batches || 0),
    created_at: dateToIso(row.created_at),
    started_at: dateToIso(row.started_at),
    finished_at: dateToIso(row.finished_at),
    error: row.error || ""
  };
}

async function initializeDatabase() {
  if (!config.databaseUrl) {
    databaseReady = false;
    return false;
  }

  dbPool = new Pool({
    connectionString: config.databaseUrl,
    ssl: config.databaseSsl ? { rejectUnauthorized: false } : false,
    max: config.dbPoolMax
  });

  await dbPool.query("SELECT 1");

  await dbPool.query(`
    CREATE TABLE IF NOT EXISTS meli_monitor_jobs (
      job_id TEXT PRIMARY KEY,
      job_type TEXT NOT NULL,
      sheet_url TEXT NOT NULL DEFAULT '',
      sheet_name TEXT NOT NULL DEFAULT '',
      email TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'pending',
      total INTEGER NOT NULL DEFAULT 0,
      processed INTEGER NOT NULL DEFAULT 0,
      ok_count INTEGER NOT NULL DEFAULT 0,
      not_found INTEGER NOT NULL DEFAULT 0,
      no_offers INTEGER NOT NULL DEFAULT 0,
      api_errors INTEGER NOT NULL DEFAULT 0,
      errors INTEGER NOT NULL DEFAULT 0,
      updated_rows INTEGER NOT NULL DEFAULT 0,
      total_batches INTEGER NOT NULL DEFAULT 0,
      synced_batches INTEGER NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      started_at TIMESTAMPTZ,
      finished_at TIMESTAMPTZ,
      error TEXT NOT NULL DEFAULT '',
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await dbPool.query(`
    CREATE TABLE IF NOT EXISTS meli_monitor_batches (
      batch_id TEXT PRIMARY KEY,
      job_id TEXT NOT NULL REFERENCES meli_monitor_jobs(job_id) ON DELETE CASCADE,
      job_type TEXT NOT NULL,
      batch_index INTEGER NOT NULL,
      total_batches INTEGER NOT NULL,
      total_products INTEGER NOT NULL,
      payload JSONB NOT NULL,
      payload_hash TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',
      attempts INTEGER NOT NULL DEFAULT 0,
      callback_attempts INTEGER NOT NULL DEFAULT 0,
      results JSONB,
      summary JSONB,
      updated_rows INTEGER NOT NULL DEFAULT 0,
      next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      next_callback_at TIMESTAMPTZ,
      lease_expires_at TIMESTAMPTZ,
      callback_lease_expires_at TIMESTAMPTZ,
      last_error TEXT NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      started_at TIMESTAMPTZ,
      processed_at TIMESTAMPTZ,
      synced_at TIMESTAMPTZ,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(job_id, batch_index)
    )
  `);

  await dbPool.query(`
    CREATE INDEX IF NOT EXISTS idx_meli_monitor_batches_processing
    ON meli_monitor_batches(status, next_attempt_at, created_at)
  `);

  await dbPool.query(`
    CREATE INDEX IF NOT EXISTS idx_meli_monitor_batches_callback
    ON meli_monitor_batches(status, next_callback_at, created_at)
  `);

  await dbPool.query(`
    CREATE TABLE IF NOT EXISTS meli_monitor_state (
      state_key TEXT PRIMARY KEY,
      state_value JSONB NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await dbPool.query("ALTER TABLE meli_monitor_jobs ADD COLUMN IF NOT EXISTS site_id TEXT NOT NULL DEFAULT ''");
  await dbPool.query("ALTER TABLE meli_monitor_jobs ADD COLUMN IF NOT EXISTS currency_id TEXT NOT NULL DEFAULT ''");

  databaseReady = true;
  return true;
}

async function saveJob(job) {
  if (!databaseReady || !dbPool || !job) return;

  await dbPool.query(`
    INSERT INTO meli_monitor_jobs (
      job_id, job_type, sheet_url, sheet_name, email, status, total,
      processed, ok_count, not_found, no_offers, api_errors, errors,
      updated_rows, total_batches, synced_batches, created_at, started_at,
      finished_at, error, site_id, currency_id, updated_at
    ) VALUES (
      $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,
      COALESCE($17::timestamptz, NOW()),$18::timestamptz,$19::timestamptz,$20,$21,$22,NOW()
    )
    ON CONFLICT (job_id) DO UPDATE SET
      job_type = EXCLUDED.job_type,
      site_id = EXCLUDED.site_id,
      currency_id = EXCLUDED.currency_id,
      sheet_url = CASE WHEN EXCLUDED.sheet_url <> '' THEN EXCLUDED.sheet_url ELSE meli_monitor_jobs.sheet_url END,
      sheet_name = CASE WHEN EXCLUDED.sheet_name <> '' THEN EXCLUDED.sheet_name ELSE meli_monitor_jobs.sheet_name END,
      email = CASE WHEN EXCLUDED.email <> '' THEN EXCLUDED.email ELSE meli_monitor_jobs.email END,
      status = EXCLUDED.status,
      total = EXCLUDED.total,
      processed = EXCLUDED.processed,
      ok_count = EXCLUDED.ok_count,
      not_found = EXCLUDED.not_found,
      no_offers = EXCLUDED.no_offers,
      api_errors = EXCLUDED.api_errors,
      errors = EXCLUDED.errors,
      updated_rows = EXCLUDED.updated_rows,
      total_batches = GREATEST(meli_monitor_jobs.total_batches, EXCLUDED.total_batches),
      synced_batches = EXCLUDED.synced_batches,
      started_at = COALESCE(EXCLUDED.started_at, meli_monitor_jobs.started_at),
      finished_at = EXCLUDED.finished_at,
      error = EXCLUDED.error,
      updated_at = NOW()
  `, [
    job.job_id,
    job.job_type || "ean_to_mla",
    job.sheet_url || "",
    job.sheet_name || "",
    job.email || "",
    job.status || "pending",
    Number(job.total || 0),
    Number(job.processed || 0),
    Number(job.ok || 0),
    Number(job.not_found || 0),
    Number(job.no_offers || 0),
    Number(job.api_errors || 0),
    Number(job.errors || 0),
    Number(job.updated_rows || 0),
    Number(job.total_batches || 0),
    Number(job.synced_batches || 0),
    job.created_at || null,
    job.started_at || null,
    job.finished_at || null,
    job.error || "",
    job.site_id,
    job.currency_id
  ]);
}

async function getPersistentJob(jobId) {
  if (!databaseReady || !dbPool) return jobs.get(jobId) || null;
  const result = await dbPool.query("SELECT * FROM meli_monitor_jobs WHERE job_id = $1", [jobId]);
  const job = jobFromRow(result.rows[0]);
  if (job) jobs.set(job.job_id, job);
  return job;
}

async function persistMeliTokens() {
  if (!databaseReady || !dbPool || !meliTokens.access_token) return;
  await dbPool.query(`
    INSERT INTO meli_monitor_state(state_key, state_value, updated_at)
    VALUES ('meli_tokens', $1::jsonb, NOW())
    ON CONFLICT (state_key) DO UPDATE SET state_value = EXCLUDED.state_value, updated_at = NOW()
  `, [JSON.stringify(meliTokens)]);
}

async function loadMeliTokensFromDatabase() {
  if (!databaseReady || !dbPool) return;
  const result = await dbPool.query("SELECT state_value FROM meli_monitor_state WHERE state_key = 'meli_tokens'");
  const stored = result.rows[0]?.state_value;
  if (!stored || typeof stored !== "object") return;

  meliTokens = {
    access_token: stored.access_token || meliTokens.access_token || "",
    refresh_token: stored.refresh_token || meliTokens.refresh_token || "",
    expires_at: Number(stored.expires_at || meliTokens.expires_at || 0),
    user_id: stored.user_id ? String(stored.user_id) : meliTokens.user_id || ""
  };
}

function payloadHash(value) {
  return crypto.createHash("sha256").update(JSON.stringify(value)).digest("hex");
}

function retryDelayMs(attempt) {
  const exponential = Math.min(config.retryMaxMs, config.retryBaseMs * Math.pow(2, Math.max(0, attempt - 1)));
  const jitter = Math.floor(Math.random() * Math.min(1000, Math.max(1, exponential * 0.2)));
  return exponential + jitter;
}

async function ensurePersistentJobForBatch(jobId, jobType, totalProducts, totalBatches, siteId) {
  let job = await getPersistentJob(jobId);

  if (!job) {
    job = createEmptyJob({
      job_id: jobId,
      job_type: jobType,
      site_id: siteId,
      status: "queued",
      total: totalProducts,
      total_batches: totalBatches
    });
    job.started_at = nowIso();
    await saveJob(job);
    jobs.set(job.job_id, job);
    return job;
  }

  if (job.job_type !== jobType || job.site_id !== siteId) {
    throw apiError("La tanda no coincide con el trabajo", { code: "job_site_conflict", status: 409 });
  }

  const updated = await dbPool.query(`
    UPDATE meli_monitor_jobs
    SET job_type = $2,
        total = GREATEST(total, $3),
        total_batches = GREATEST(total_batches, $4),
        status = CASE
          WHEN status IN ('completed', 'completed_with_errors', 'failed') THEN status
          ELSE 'queued'
        END,
        started_at = COALESCE(started_at, NOW()),
        finished_at = CASE
          WHEN status IN ('completed', 'completed_with_errors', 'failed') THEN finished_at
          ELSE NULL
        END,
        error = CASE
          WHEN status IN ('completed', 'completed_with_errors', 'failed') THEN error
          ELSE ''
        END,
        updated_at = NOW()
    WHERE job_id = $1
    RETURNING *
  `, [jobId, jobType, Number(totalProducts || 0), Number(totalBatches || 0)]);

  job = jobFromRow(updated.rows[0]);
  if (job) jobs.set(job.job_id, job);
  return job;
}

async function enqueuePersistentBatch({ jobId, jobType, batchIndex, totalBatches, totalProducts, payload }) {
  if (!databaseReady || !dbPool) {
    throw apiError("PostgreSQL no está configurado o disponible", { code: "database_not_ready", status: 503 });
  }
  if (!Number.isInteger(batchIndex) || batchIndex < 1) {
    throw apiError("batch_index inválido", { code: "invalid_batch_index", status: 400 });
  }
  if (!Number.isInteger(totalBatches) || totalBatches < 1) {
    throw apiError("total_batches inválido", { code: "invalid_total_batches", status: 400 });
  }

  const existingJob = await getPersistentJob(jobId);
  const market = resolveMarket({
    sheet_name: existingJob?.sheet_name,
    site_id: payload.site_id || existingJob?.site_id || (jobType === GLOBAL_JOB_TYPE ? GLOBAL_SITE_ID : "")
  });
  assertJobMode(jobType, market);
  payload = { ...payload, site_id: market.site_id };
  const job = await ensurePersistentJobForBatch(jobId, jobType, totalProducts, totalBatches, market.site_id);
  const hash = payloadHash(payload);
  const batchId = `batch_${jobId}_${batchIndex}_${uuidv4().replace(/-/g, "").slice(0, 8)}`;

  const inserted = await dbPool.query(`
    INSERT INTO meli_monitor_batches (
      batch_id, job_id, job_type, batch_index, total_batches, total_products,
      payload, payload_hash, status, next_attempt_at, created_at, updated_at
    ) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,'pending',NOW(),NOW(),NOW())
    ON CONFLICT (job_id, batch_index) DO NOTHING
    RETURNING *
  `, [
    batchId,
    jobId,
    jobType,
    batchIndex,
    totalBatches,
    totalProducts,
    JSON.stringify(payload),
    hash
  ]);

  if (inserted.rows.length) {
    return { duplicate: false, batch: inserted.rows[0], job };
  }

  const existingResult = await dbPool.query(
    "SELECT * FROM meli_monitor_batches WHERE job_id = $1 AND batch_index = $2",
    [jobId, batchIndex]
  );
  const existing = existingResult.rows[0];

  if (!existing) {
    throw apiError("No se pudo recuperar la tanda existente", { code: "batch_lookup_failed", status: 500 });
  }

  if (existing.payload_hash !== hash) {
    throw apiError("Ya existe una tanda con el mismo job_id y batch_index pero contenido diferente", {
      code: "batch_conflict",
      status: 409
    });
  }

  return { duplicate: true, batch: existing, job };
}

async function claimNextBatch() {
  const client = await dbPool.connect();
  try {
    await client.query("BEGIN");
    const selected = await client.query(`
      SELECT *
      FROM meli_monitor_batches
      WHERE (
        (status = 'pending' AND next_attempt_at <= NOW())
        OR (status = 'processing' AND lease_expires_at IS NOT NULL AND lease_expires_at <= NOW())
      )
      ORDER BY created_at ASC, batch_index ASC
      FOR UPDATE SKIP LOCKED
      LIMIT 1
    `);

    if (!selected.rows.length) {
      await client.query("COMMIT");
      return null;
    }

    const batch = selected.rows[0];
    const updated = await client.query(`
      UPDATE meli_monitor_batches
      SET status = 'processing',
          attempts = attempts + 1,
          started_at = COALESCE(started_at, NOW()),
          lease_expires_at = NOW() + ($2::bigint * INTERVAL '1 millisecond'),
          last_error = '',
          updated_at = NOW()
      WHERE batch_id = $1
      RETURNING *
    `, [batch.batch_id, config.batchLeaseMs]);

    await client.query("COMMIT");
    return updated.rows[0] || null;
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

function startBatchLeaseHeartbeat(batchId) {
  const intervalMs = Math.max(15000, Math.floor(config.batchLeaseMs / 3));
  const timer = setInterval(() => {
    dbPool.query(`
      UPDATE meli_monitor_batches
      SET lease_expires_at = NOW() + ($2::bigint * INTERVAL '1 millisecond'), updated_at = NOW()
      WHERE batch_id = $1 AND status = 'processing'
    `, [batchId, config.batchLeaseMs]).catch(error => {
      logger.error({ batch_id: batchId, error: error.message }, "No se pudo renovar el lease de una tanda");
    });
  }, intervalMs);
  timer.unref();
  return () => clearInterval(timer);
}

async function processQueuedBatch(batch) {
  const stopHeartbeat = startBatchLeaseHeartbeat(batch.batch_id);
  try {
    const verification = await verifyMeliApiConnection(false);
    if (!verification.ok) {
      throw apiError(`MercadoLibre no está disponible: ${verification.status}`, {
        code: "meli_api_not_ready",
        status: 503,
        retryable: true
      });
    }

    if (!SUPPORTED_JOB_TYPES.includes(batch.job_type)) {
      throw apiError("Tipo de trabajo no soportado", { code: "unsupported_job_type", status: 400 });
    }
    const payload = batch.payload || {};
    const job = await getPersistentJob(batch.job_id);
    const market = resolveMarket({ sheet_name: job?.sheet_name, site_id: payload.site_id || job?.site_id });
    assertJobMode(batch.job_type, market);
    const inputs = Array.isArray(payload.products) ? payload.products : [];
    const results = await mapWithConcurrency(inputs, config.productConcurrency, async row => {
      try {
        return batch.job_type === GLOBAL_JOB_TYPE
          ? await resolveGlobalProduct(row)
          : await resolveProduct(row, market.site_id);
      } catch (error) {
        const ean = normalizeEan(row.ean);
        logger.error({
          job_id: batch.job_id,
          batch_id: batch.batch_id,
          row_number: row.row_number,
          ean,
          error: error.message
        }, "Falló inesperadamente el procesamiento de un producto en background");
        return batch.job_type === GLOBAL_JOB_TYPE
          ? globalFailureResult(row, "unexpected_error", error.message)
          : resultError(row, ean, "unexpected_error", error.message);
      }
    });
    const summary = countBatchResults(results);

    await dbPool.query(`
      UPDATE meli_monitor_batches
      SET status = 'callback_pending',
          results = $2::jsonb,
          summary = $3::jsonb,
          processed_at = NOW(),
          next_callback_at = NOW(),
          lease_expires_at = NULL,
          last_error = '',
          updated_at = NOW()
      WHERE batch_id = $1
    `, [batch.batch_id, JSON.stringify(results), JSON.stringify(summary)]);

    logger.info({
      job_id: batch.job_id,
      batch_id: batch.batch_id,
      indice_tanda: batch.batch_index,
      total_tandas: batch.total_batches,
      procesados: results.length
    }, "La tanda asíncrona terminó y quedó lista para sincronizar con n8n");

    await refreshJobAggregates(batch.job_id);
  } catch (error) {
    const attempts = Number(batch.attempts || 1);
    const exhausted = attempts >= config.batchMaxAttempts;
    const delayMs = retryDelayMs(attempts);

    await dbPool.query(`
      UPDATE meli_monitor_batches
      SET status = $2,
          next_attempt_at = CASE WHEN $2 = 'pending' THEN NOW() + ($3::bigint * INTERVAL '1 millisecond') ELSE next_attempt_at END,
          lease_expires_at = NULL,
          last_error = $4,
          updated_at = NOW()
      WHERE batch_id = $1
    `, [batch.batch_id, exhausted ? "failed" : "pending", delayMs, String(error.message || error).slice(0, 2000)]);

    logger.error({
      job_id: batch.job_id,
      batch_id: batch.batch_id,
      intento: attempts,
      agotado: exhausted,
      reintento_en_ms: exhausted ? null : delayMs,
      error: error.message
    }, exhausted ? "La tanda asíncrona falló definitivamente" : "La tanda asíncrona falló y será reintentada");

    await refreshJobAggregates(batch.job_id);
  } finally {
    stopHeartbeat();
  }
}

async function claimNextCallback() {
  const client = await dbPool.connect();
  try {
    await client.query("BEGIN");
    const selected = await client.query(`
      SELECT *
      FROM meli_monitor_batches
      WHERE (
        (status = 'callback_pending' AND COALESCE(next_callback_at, NOW()) <= NOW())
        OR (status = 'callback_delivering' AND callback_lease_expires_at IS NOT NULL AND callback_lease_expires_at <= NOW())
      )
      ORDER BY processed_at ASC NULLS LAST, created_at ASC
      FOR UPDATE SKIP LOCKED
      LIMIT 1
    `);

    if (!selected.rows.length) {
      await client.query("COMMIT");
      return null;
    }

    const batch = selected.rows[0];
    const updated = await client.query(`
      UPDATE meli_monitor_batches
      SET status = 'callback_delivering',
          callback_attempts = callback_attempts + 1,
          callback_lease_expires_at = NOW() + ($2::bigint * INTERVAL '1 millisecond'),
          updated_at = NOW()
      WHERE batch_id = $1
      RETURNING *
    `, [batch.batch_id, config.callbackLeaseMs]);

    await client.query("COMMIT");
    return updated.rows[0] || null;
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

async function deliverBatchCallback(batch) {
  try {
    if (!config.n8nBatchResultsWebhookUrl) {
      throw new Error("Falta N8N_BATCH_RESULTS_WEBHOOK_URL");
    }

    const job = await getPersistentJob(batch.job_id);
    if (!job) throw new Error("job_not_found");

    const payload = {
      event: "batch.completed",
      job_id: batch.job_id,
      job_type: batch.job_type,
      batch_id: batch.batch_id,
      batch_index: Number(batch.batch_index),
      total_batches: Number(batch.total_batches),
      total_products: Number(batch.total_products),
      sheet_url: job.sheet_url,
      sheet_name: job.sheet_name,
      site_id: job.site_id,
      currency_id: job.currency_id,
      batch_summary: batch.summary || {},
      results: Array.isArray(batch.results) ? batch.results : [],
      processed_at: dateToIso(batch.processed_at)
    };

    const response = await http.post(config.n8nBatchResultsWebhookUrl, payload, {
      timeout: config.callbackTimeoutMs,
      headers: {
        "Content-Type": "application/json",
        "X-App-Secret": config.n8nSharedSecret
      }
    });

    if (response.status < 200 || response.status >= 300) {
      throw new Error(`n8n_batch_callback_http_${response.status}`);
    }

    const updatedRows = Number(response.data?.updated_rows || 0);

    await dbPool.query(`
      UPDATE meli_monitor_batches
      SET status = 'synced',
          updated_rows = $2,
          synced_at = NOW(),
          callback_lease_expires_at = NULL,
          last_error = '',
          updated_at = NOW()
      WHERE batch_id = $1
    `, [batch.batch_id, Number.isFinite(updatedRows) && updatedRows >= 0 ? updatedRows : 0]);

    logger.info({
      job_id: batch.job_id,
      batch_id: batch.batch_id,
      indice_tanda: batch.batch_index,
      filas_actualizadas: Number.isFinite(updatedRows) ? updatedRows : 0
    }, "n8n confirmó la actualización de Google Sheets para la tanda");

    await refreshJobAggregates(batch.job_id);
  } catch (error) {
    const attempts = Number(batch.callback_attempts || 1);
    const exhausted = config.callbackMaxAttempts > 0 && attempts >= config.callbackMaxAttempts;
    const delayMs = retryDelayMs(attempts);

    await dbPool.query(`
      UPDATE meli_monitor_batches
      SET status = $2,
          next_callback_at = CASE WHEN $2 = 'callback_pending' THEN NOW() + ($3::bigint * INTERVAL '1 millisecond') ELSE next_callback_at END,
          callback_lease_expires_at = NULL,
          last_error = $4,
          updated_at = NOW()
      WHERE batch_id = $1
    `, [batch.batch_id, exhausted ? "callback_failed" : "callback_pending", delayMs, String(error.message || error).slice(0, 2000)]);

    logger.error({
      job_id: batch.job_id,
      batch_id: batch.batch_id,
      intento_callback: attempts,
      agotado: exhausted,
      reintento_en_ms: exhausted ? null : delayMs,
      error: error.message
    }, exhausted ? "El callback de la tanda a n8n falló definitivamente" : "El callback de la tanda a n8n falló y será reintentado");

    await refreshJobAggregates(batch.job_id);
  }
}

async function refreshJobAggregates(jobId) {
  const jobResult = await dbPool.query("SELECT * FROM meli_monitor_jobs WHERE job_id = $1", [jobId]);
  if (!jobResult.rows.length) return null;
  const current = jobFromRow(jobResult.rows[0]);
  const batchResult = await dbPool.query(`
    SELECT status, summary, updated_rows, total_batches, total_products
    FROM meli_monitor_batches
    WHERE job_id = $1
    ORDER BY batch_index ASC
  `, [jobId]);

  const rows = batchResult.rows;
  let processed = 0;
  let ok = 0;
  let notFound = 0;
  let noOffers = 0;
  let apiErrors = 0;
  let errors = 0;
  let updatedRows = 0;
  let syncedBatches = 0;
  let failedBatches = 0;

  for (const row of rows) {
    const summary = row.summary || {};
    processed += Number(summary.processed || 0);
    updatedRows += Number(row.updated_rows || 0);
    if (row.status === "synced") syncedBatches += 1;
    if (["failed", "callback_failed"].includes(row.status)) failedBatches += 1;

      ok += Number(summary.ok || 0);
      notFound += Number(summary.product_not_found || 0);
      noOffers += Number(summary.offers_not_found || 0) + Number(summary.catalog_only || 0);
      apiErrors += Number(summary.api_errors || 0);
      errors += Number(summary.catalog_only || 0)
        + Number(summary.product_not_found || 0)
        + Number(summary.offers_not_found || 0)
        + Number(summary.invalid_ean || 0)
        + Number(summary.api_errors || 0)
        + Number(summary.other_errors || 0);
  }

  const totalBatches = Math.max(
    Number(current.total_batches || 0),
    ...rows.map(row => Number(row.total_batches || 0)),
    0
  );
  const terminalBatches = syncedBatches + failedBatches;
  const allBatchesKnown = totalBatches > 0 && rows.length >= totalBatches;
  const allTerminal = allBatchesKnown && terminalBatches >= totalBatches;
  let status = rows.length ? "processing" : current.status;
  let finishedAt = null;
  let error = "";

  if (allTerminal) {
    if (failedBatches === 0) {
      status = "completed";
    } else if (syncedBatches === 0) {
      status = "failed";
      error = `${failedBatches} tanda(s) no pudieron completarse o sincronizarse`;
    } else {
      status = "completed_with_errors";
      error = `${failedBatches} tanda(s) no pudieron completarse o sincronizarse`;
    }
    finishedAt = nowIso();
  }

  const updated = await dbPool.query(`
    UPDATE meli_monitor_jobs
    SET status = $2,
        processed = $3,
        ok_count = $4,
        not_found = $5,
        no_offers = $6,
        api_errors = $7,
        errors = $8,
        updated_rows = $9,
        total_batches = $10,
        synced_batches = $11,
        started_at = COALESCE(started_at, NOW()),
        finished_at = $12::timestamptz,
        error = $13,
        updated_at = NOW()
    WHERE job_id = $1
    RETURNING *
  `, [
    jobId,
    status,
    processed,
    ok,
    notFound,
    noOffers,
    apiErrors,
    errors,
    updatedRows,
    totalBatches,
    syncedBatches,
    finishedAt,
    error
  ]);

  const job = jobFromRow(updated.rows[0]);
  if (job) jobs.set(job.job_id, job);
  return job;
}

async function runBatchWorkerCycle() {
  if (!databaseReady || batchWorkerRunning) return;
  batchWorkerRunning = true;
  let claimed = null;
  try {
    claimed = await claimNextBatch();
    if (claimed) await processQueuedBatch(claimed);
  } catch (error) {
    logger.error({ error: error.message }, "Falló el ciclo del worker de tandas");
  } finally {
    batchWorkerRunning = false;
  }
  if (claimed) setImmediate(() => runBatchWorkerCycle().catch(() => {}));
}

async function runCallbackWorkerCycle() {
  if (!databaseReady || callbackWorkerRunning) return;
  callbackWorkerRunning = true;
  let claimed = null;
  try {
    claimed = await claimNextCallback();
    if (claimed) await deliverBatchCallback(claimed);
  } catch (error) {
    logger.error({ error: error.message }, "Falló el ciclo del worker de callbacks");
  } finally {
    callbackWorkerRunning = false;
  }
  if (claimed) setImmediate(() => runCallbackWorkerCycle().catch(() => {}));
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
  if (!expectedSecret) return true;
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
  if (!verifySharedSecret(req, config.wpSharedSecret)) {
    return res.status(401).json({ ok: false, error: "unauthorized_wordpress" });
  }
  if (!verifyHmac(req, config.wpSharedSecret)) {
    return res.status(401).json({ ok: false, error: "invalid_wordpress_signature" });
  }
  return next();
}

function requireN8n(req, res, next) {
  if (!verifySharedSecret(req, config.n8nSharedSecret)) {
    return res.status(401).json({ ok: false, error: "unauthorized_n8n" });
  }
  if (!verifyHmac(req, config.n8nSharedSecret)) {
    return res.status(401).json({ ok: false, error: "invalid_n8n_signature" });
  }
  return next();
}

function requireWpOrN8n(req, res, next) {
  const wpValid = Boolean(config.wpSharedSecret) && verifySharedSecret(req, config.wpSharedSecret) && verifyHmac(req, config.wpSharedSecret);
  const n8nValid = Boolean(config.n8nSharedSecret) && verifySharedSecret(req, config.n8nSharedSecret) && verifyHmac(req, config.n8nSharedSecret);

  if (!wpValid && !n8nValid) {
    return res.status(401).json({ ok: false, error: "unauthorized_client" });
  }

  return next();
}

function getMeliAuthBase() {
  if (config.meliAuthMode === "global_selling") return "https://global-selling.mercadolibre.com";
  return marketSites[config.meliSiteId]?.auth_base || marketSites.MLA.auth_base;
}

function hasMeliCredentials() {
  return Boolean(config.meliClientId && config.meliClientSecret && config.meliRedirectUri);
}

function hasMeliToken() {
  return Boolean(meliTokens.access_token);
}

function tokenWillExpireSoon() {
  if (!meliTokens.access_token) return true;
  if (!meliTokens.expires_at) return false;
  return Date.now() > meliTokens.expires_at - config.tokenRefreshLeadMs;
}

function tokenExpired() {
  if (!meliTokens.access_token) return true;
  if (!meliTokens.expires_at) return false;
  return Date.now() >= meliTokens.expires_at;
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

async function exchangeMeliToken(payload) {
  logger.info({ grant_type: payload.grant_type }, "Comienza el intercambio de credenciales OAuth con MercadoLibre");

  const response = await http.post(
    "https://api.mercadolibre.com/oauth/token",
    new URLSearchParams(payload).toString(),
    {
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json"
      }
    }
  );

  if (response.status < 200 || response.status >= 300) {
    const classified = classifyApiError(response.status, response.data);
    logger.error({
      estado_http: response.status,
      codigo: classified.code,
      detalle: classified.detail
    }, "Falló el intercambio de token OAuth con MercadoLibre");
    throw apiError("meli_oauth_error", {
      status: response.status,
      code: classified.code,
      data: response.data,
      retryable: classified.retryable,
      requires_reauthorization: classified.requires_reauthorization
    });
  }

  const data = response.data || {};

  meliTokens = {
    access_token: data.access_token || "",
    refresh_token: data.refresh_token || meliTokens.refresh_token || "",
    expires_at: Date.now() + Number(data.expires_in || 10800) * 1000,
    user_id: data.user_id ? String(data.user_id) : meliTokens.user_id || ""
  };

  apiVerificationCache = {
    checked_at: 0,
    ok: false,
    user_id: meliTokens.user_id,
    global_selling_verified: false,
    status: "token_updated",
    error: ""
  };

  logger.info({
    user_id: meliTokens.user_id || null,
    expires_at: new Date(meliTokens.expires_at).toISOString(),
    refresh_token_presente: Boolean(meliTokens.refresh_token),
    campos_respuesta: Object.keys(data).filter(key => !["access_token", "refresh_token"].includes(key))
  }, "El token OAuth de MercadoLibre fue actualizado correctamente");

  await persistMeliTokens();
  return meliTokens;
}

async function refreshMeliToken() {
  if (!hasMeliCredentials()) {
    throw apiError("Faltan las credenciales de la aplicación de MercadoLibre", {
      code: "api_credentials_missing",
      status: 503,
      retryable: false,
      requires_reauthorization: false
    });
  }

  if (!meliTokens.refresh_token) {
    throw apiError("No hay refresh token disponible", {
      code: "api_reauthorization_required",
      status: 401,
      retryable: false,
      requires_reauthorization: true
    });
  }

  if (refreshPromise) return refreshPromise;

  logger.info({
    token_vencido: tokenExpired(),
    expires_at: meliTokens.expires_at ? new Date(meliTokens.expires_at).toISOString() : null
  }, "Comienza la renovación del token de MercadoLibre");

  refreshPromise = exchangeMeliToken({
    grant_type: "refresh_token",
    client_id: config.meliClientId,
    client_secret: config.meliClientSecret,
    refresh_token: meliTokens.refresh_token
  }).finally(() => {
    refreshPromise = null;
  });

  return refreshPromise;
}

async function ensureMeliToken() {
  if (!hasMeliToken()) {
    throw apiError("No hay un access token de MercadoLibre disponible", {
      code: "api_not_authenticated",
      status: 401,
      retryable: false,
      requires_reauthorization: true
    });
  }

  if (tokenWillExpireSoon()) {
    await refreshMeliToken();
  }

  return meliTokens.access_token;
}

async function checkAndRefreshMeliToken() {
  if (!hasMeliToken() || !tokenWillExpireSoon()) return;

  if (!meliTokens.refresh_token) {
    const now = Date.now();
    if (now - lastTokenRefreshWarningAt >= config.tokenCheckIntervalMs) {
      lastTokenRefreshWarningAt = now;
      logger.warn({
        token_vencido: tokenExpired(),
        expires_at: meliTokens.expires_at ? new Date(meliTokens.expires_at).toISOString() : null,
        oauth_start_url: `${config.appBaseUrl}/auth/mercadolibre/start`
      }, "El token necesita renovación, pero no hay refresh token disponible");
    }
    return;
  }

  try {
    await refreshMeliToken();
    logger.info({
      expires_at: meliTokens.expires_at ? new Date(meliTokens.expires_at).toISOString() : null
    }, "El token de MercadoLibre fue renovado preventivamente");
  } catch (error) {
    logger.error({
      codigo: error.code || "token_refresh_error",
      estado_http: error.status || null,
      requiere_reautorizacion: Boolean(error.requires_reauthorization),
      error: error.message
    }, "Falló la renovación preventiva del token de MercadoLibre");
  }
}

async function meliRequest(path, options = {}) {
  return meliLimiter.schedule(async () => {
    const method = options.method || "GET";
    const params = options.params || {};
    const data = options.data;
    const auth = options.auth !== false;
    const operation = options.operation || path;
    const maxRetries = options.maxRetries === undefined ? 1 : Number(options.maxRetries);

    let headers = { Accept: "application/json" };

    if (auth) {
      const token = await ensureMeliToken();
      headers.Authorization = `Bearer ${token}`;
    }

    const perform = async () => http.request({
      method,
      url: `https://api.mercadolibre.com${path}`,
      params,
      data,
      headers
    });

    let attempt = 0;

    while (true) {
      attempt += 1;
      const startedAt = Date.now();
      let response;

      try {
        response = await perform();
      } catch (error) {
        logger.error({
          operacion: operation,
          endpoint: path,
          intento: attempt,
          duracion_ms: Date.now() - startedAt,
          error: error.message
        }, "No se pudo completar una solicitud a la API de MercadoLibre");

        if (attempt <= maxRetries) {
          await sleep(1000 * attempt);
          continue;
        }

        throw apiError("Error de red consultando MercadoLibre", {
          code: "api_network_error",
          status: 503,
          endpoint: path,
          operation,
          retryable: true,
          cause: error.message
        });
      }

      logger.debug({
        operacion: operation,
        endpoint: path,
        estado_http: response.status,
        duracion_ms: Date.now() - startedAt,
        intento: attempt
      }, "La API de MercadoLibre respondió una solicitud");

      if (response.status === 401 && auth && hasMeliCredentials() && meliTokens.refresh_token && attempt === 1) {
        logger.warn({
          operacion: operation,
          endpoint: path
        }, "La API respondió 401 y se intentará renovar el token");
        await refreshMeliToken();
        headers.Authorization = `Bearer ${meliTokens.access_token}`;
        continue;
      }

      if (response.status === 429 && attempt <= maxRetries) {
        const retryAfter = Number(response.headers["retry-after"] || 2);
        logger.warn({
          operacion: operation,
          endpoint: path,
          estado_http: response.status,
          espera_segundos: retryAfter,
          intento: attempt
        }, "La API de MercadoLibre aplicó un límite de solicitudes");
        await sleep(Math.max(1, retryAfter) * 1000);
        continue;
      }

      if (response.status >= 400) {
        const classified = classifyApiError(response.status, response.data);
        logger.warn({
          operacion: operation,
          endpoint: path,
          estado_http: response.status,
          codigo: classified.code,
          detalle: classified.detail,
          reintentable: classified.retryable,
          requiere_reautorizacion: classified.requires_reauthorization
        }, "La API de MercadoLibre devolvió un error");

        throw apiError(`Error de API en ${operation}`, {
          code: classified.code,
          status: response.status,
          endpoint: path,
          operation,
          data: response.data,
          retryable: classified.retryable,
          requires_reauthorization: classified.requires_reauthorization
        });
      }

      return response.data;
    }
  });
}

async function verifyMeliApiConnection(force = false) {
  const cacheAge = Date.now() - apiVerificationCache.checked_at;
  if (!force && apiVerificationCache.checked_at && cacheAge < 60 * 1000) {
    return apiVerificationCache;
  }

  if (!hasMeliCredentials()) {
    apiVerificationCache = {
      checked_at: Date.now(),
      ok: false,
      user_id: "",
      status: "credentials_missing",
      error: "Faltan MELI_CLIENT_ID, MELI_CLIENT_SECRET o MELI_REDIRECT_URI"
    };
    return apiVerificationCache;
  }

  if (!hasMeliToken()) {
    apiVerificationCache = {
      checked_at: Date.now(),
      ok: false,
      user_id: "",
      status: "token_missing",
      error: "No hay access token disponible. Se requiere completar OAuth."
    };
    return apiVerificationCache;
  }

  logger.info({
    token_presente: true,
    token_vencido: tokenExpired(),
    refresh_token_presente: Boolean(meliTokens.refresh_token)
  }, "Comienza la verificación de conexión con la API de MercadoLibre");

  try {
    const user = await meliRequest("/users/me", {
      operation: "verificar_conexion_api",
      maxRetries: 0
    });

    const userId = user && user.id ? String(user.id) : meliTokens.user_id || "";
    meliTokens.user_id = userId;
    let globalSellingVerified = false;

    if (config.meliAuthMode === "global_selling") {
      const globalUser = await meliRequest(`/marketplace/users/${userId}`, {
        operation: "verificar_usuario_global_selling",
        maxRetries: 0
      });

      globalSellingVerified = String(globalUser?.site_id || "").toUpperCase() === "CBT";

      if (!globalSellingVerified) {
        throw apiError("El usuario OAuth no fue reconocido como una cuenta Global Selling CBT", {
          code: "global_selling_account_required",
          status: 403,
          endpoint: `/marketplace/users/${userId}`,
          retryable: false,
          requires_reauthorization: true
        });
      }
    }

    apiVerificationCache = {
      checked_at: Date.now(),
      ok: true,
      user_id: userId,
      global_selling_verified: globalSellingVerified,
      status: "connected",
      error: ""
    };

    logger.info({
      user_id: userId || null,
      sitio: config.meliSiteId,
      auth_mode: config.meliAuthMode,
      global_selling_verified: globalSellingVerified
    }, "La conexión con la API de MercadoLibre fue validada correctamente");

    return apiVerificationCache;
  } catch (error) {
    apiVerificationCache = {
      checked_at: Date.now(),
      ok: false,
      user_id: meliTokens.user_id || "",
      global_selling_verified: false,
      status: error.code || "connection_failed",
      error: error.message
    };

    logger.error({
      codigo: error.code || "connection_failed",
      estado_http: error.status || null,
      endpoint: error.endpoint || "/users/me",
      requiere_reautorizacion: Boolean(error.requires_reauthorization),
      error: error.message
    }, "No fue posible validar la conexión con la API de MercadoLibre");

    return apiVerificationCache;
  }
}

function cacheGet(key) {
  const item = productCache.get(key);
  if (!item) return null;
  if (Date.now() > item.expires_at) {
    productCache.delete(key);
    return null;
  }
  return item.value;
}

function cacheSet(key, value) {
  productCache.set(key, {
    value,
    expires_at: Date.now() + config.cacheTtlMs
  });
}

function extractResults(data) {
  if (!data) return [];
  if (Array.isArray(data.results)) return data.results;
  if (Array.isArray(data.items)) return data.items;
  if (Array.isArray(data.products)) return data.products;
  if (Array.isArray(data.offers)) return data.offers;
  if (Array.isArray(data)) return data;
  return [];
}

function firstString(...values) {
  for (const value of values) {
    if (typeof value === "string" && value.trim()) return value.trim();
    if (typeof value === "number" && Number.isFinite(value)) return String(value);
  }
  return "";
}

function firstNumber(...values) {
  for (const value of values) {
    if (typeof value === "number" && Number.isFinite(value)) return value;
    const parsed = parsePrice(value);
    if (parsed !== null) return parsed;
  }
  return null;
}

function parsePrice(value) {
  if (value === null || value === undefined || value === "") return null;
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "object") {
    return firstNumber(
      value.amount,
      value.value,
      value.price,
      value.current_price,
      value.sale_price,
      value.display_amount
    );
  }
  const text = String(value).trim();
  if (!text) return null;
  const clean = text
    .replace(/[^\d,.-]/g, "")
    .replace(/\.(?=\d{3}(\D|$))/g, "")
    .replace(",", ".");
  const num = Number(clean);
  return Number.isFinite(num) ? num : null;
}

function normalizeCatalogId(value) {
  const text = String(value || "");
  const match = text.match(/(?:MLA|MLM|MLB|MLC|MCO|MPE|MLU)\d{5,}/i);
  return match ? match[0].toUpperCase() : "";
}

function normalizeItemId(value) {
  const text = String(value || "");
  const match = text.match(/MLA\d{5,}|MLB\d{5,}|MLM\d{5,}|MLC\d{5,}|MCO\d{5,}|MPE\d{5,}|MLU\d{5,}/i);
  return match ? match[0].toUpperCase() : "";
}

// El CBT de publicación solo se utiliza cuando la API devuelve el ID explícitamente.
function normalizeCbtItemId(value) {
  const id = String(value || "").trim().toUpperCase();
  return /^CBT\d{5,}$/.test(id) ? id : "";
}

function getPath(object, path) {
  if (!object || typeof object !== "object") return undefined;
  const parts = Array.isArray(path) ? path : String(path).split(".");
  let current = object;
  for (const part of parts) {
    if (current === null || current === undefined) return undefined;
    current = current[part];
  }
  return current;
}

function firstPath(object, paths) {
  for (const path of paths) {
    const value = getPath(object, path);
    if (value !== undefined && value !== null && value !== "") return value;
  }
  return undefined;
}

function deepFindValue(object, acceptedKeys, maxDepth = 4) {
  const keys = new Set(acceptedKeys.map(key => String(key).toLowerCase()));
  const visited = new Set();

  function visit(value, depth) {
    if (!value || typeof value !== "object" || depth > maxDepth || visited.has(value)) return undefined;
    visited.add(value);

    for (const [key, child] of Object.entries(value)) {
      if (keys.has(key.toLowerCase()) && child !== undefined && child !== null && child !== "") {
        return child;
      }
    }

    for (const child of Object.values(value)) {
      if (Array.isArray(child)) {
        for (const entry of child.slice(0, 5)) {
          const found = visit(entry, depth + 1);
          if (found !== undefined) return found;
        }
      } else if (child && typeof child === "object") {
        const found = visit(child, depth + 1);
        if (found !== undefined) return found;
      }
    }

    return undefined;
  }

  return visit(object, 0);
}

function normalizeStatus(value) {
  return firstString(value).toLowerCase();
}

function normalizeCurrency(value) {
  return firstString(value).toUpperCase();
}

function normalizeCatalogProduct(raw) {
  if (!raw || typeof raw !== "object") return null;

  const catalogProductId = normalizeCatalogId(firstString(
    raw.catalog_product_id,
    raw.catalogProductId,
    raw.product_id,
    raw.productId,
    raw.id
  ));

  if (!catalogProductId) return null;

  return {
    catalog_product_id: catalogProductId,
    title: firstString(raw.name, raw.title),
    raw
  };
}

function normalizeCatalogOffer(raw, catalogProductId, source) {
  if (!raw || typeof raw !== "object") return null;

  const itemId = normalizeItemId(firstString(
    firstPath(raw, [
      "item_id",
      "itemId",
      "id",
      "item.id",
      "item.item_id",
      "offer.item_id",
      "offer.id"
    ]),
    deepFindValue(raw, ["item_id", "itemId"], 3)
  ));

  const priceValue = firstPath(raw, [
    "price",
    "amount",
    "current_price",
    "currentPrice",
    "sale_price",
    "salePrice",
    "price.amount",
    "sale_price.amount",
    "salePrice.amount",
    "prices.presentation.display_amount",
    "prices.presentation.displayAmount",
    "offer.price",
    "offer.price.amount",
    "item.price"
  ]);

  const deepPriceValue = priceValue === undefined
    ? deepFindValue(raw, ["current_price", "sale_price", "display_amount", "price"], 4)
    : undefined;

  const status = normalizeStatus(firstPath(raw, [
    "status",
    "item.status",
    "offer.status"
  ]));

  const currency = normalizeCurrency(firstPath(raw, [
    "currency_id",
    "currencyId",
    "currency",
    "price.currency_id",
    "price.currencyId",
    "sale_price.currency_id",
    "item.currency_id",
    "offer.currency_id"
  ]));

  const link = firstString(firstPath(raw, [
    "permalink",
    "link",
    "url",
    "item.permalink",
    "item.url",
    "offer.permalink"
  ]));

  if (!itemId) return null;

  return {
    item_id: itemId,
    catalog_product_id: catalogProductId || normalizeCatalogId(raw.catalog_product_id) || null,
    price: firstNumber(priceValue, deepPriceValue),
    currency_id: currency || null,
    status: status || null,
    link: link || null,

    source,
    raw
  };
}

function extractPaging(data, fallbackOffset, fallbackLimit, received) {
  const paging = data && typeof data === "object" && data.paging && typeof data.paging === "object"
    ? data.paging
    : {};
  const total = firstNumber(paging.total, data?.total);
  const offset = firstNumber(paging.offset, data?.offset, fallbackOffset) ?? fallbackOffset;
  const limit = firstNumber(paging.limit, data?.limit, fallbackLimit) ?? fallbackLimit;
  const nextOffset = offset + received;
  return {
    total,
    offset,
    limit,
    next_offset: nextOffset,
    has_more: total !== null ? nextOffset < total : received >= limit
  };
}

function resultError(row, ean, status, error, details = {}) {
  return {
    row_number: row.row_number,
    ean,
    catalog_product_id: details.catalog_product_id || null,
    item_id: details.item_id || null,
    min_price: null,
    link: details.link || details.item_id || null,
    mla: details.item_id || null,

    source: details.source || "mercadolibre_api",
    status,
    error: error ? String(error).slice(0, 500) : "",
    api_http_status: details.api_http_status || null,
    api_endpoint: details.api_endpoint || null,
    retryable: Boolean(details.retryable),
    requires_reauthorization: Boolean(details.requires_reauthorization),
    checked_at: nowIso()
  };
}

function buildResolvedResult(row, ean, data) {
  return {
    row_number: row.row_number,
    ean,
    catalog_product_id: data.catalog_product_id || null,
    item_id: data.item_id || null,
    min_price: data.min_price === undefined ? null : data.min_price,
    link: data.link || data.item_id || null,
    mla: data.item_id || null,

    source: data.source || "mercadolibre_api",
    status: "ok",
    error: "",
    warning: "",
    api_http_status: 200,
    api_endpoint: data.api_endpoint || null,
    retryable: false,
    requires_reauthorization: false,
    checked_at: nowIso()
  };
}

function buildCatalogOnlyResult(row, ean, data) {
  return {
    row_number: row.row_number,
    ean,
    catalog_product_id: data.catalog_product_id || null,
    item_id: data.item_id || null,
    min_price: null,
    link: data.item_id || null,
    mla: data.item_id || null,

    source: data.source || "catalog_items_api",
    status: "catalog_only",
    error: data.item_id
      ? "MercadoLibre informó publicaciones asociadas, pero no expuso un precio utilizable"
      : "Producto de catálogo identificado, sin publicaciones asociadas actualmente",
    api_http_status: 200,
    api_endpoint: data.api_endpoint || null,
    retryable: false,
    requires_reauthorization: false,
    checked_at: nowIso()
  };
}

async function searchProductsByEan(ean, siteId) {
  const errors = [];
  const exactPath = "/products/search";

  try {
    const data = await meliRequest(exactPath, {
      params: {
        site_id: siteId,
        product_identifier: ean,
        status: "active"
      },
      operation: "buscar_producto_catalogo_por_identificador",
      maxRetries: 1
    });

    const results = extractResults(data).map(normalizeCatalogProduct).filter(Boolean);

    logger.info({
      ean,
      endpoint: exactPath,
      productos_catalogo_encontrados: results.length,
      catalog_product_ids: results.slice(0, 5).map(result => result.catalog_product_id)
    }, "Finalizó la búsqueda exacta del producto por UPC/EAN");

    if (results.length) {
      return {
        results,
        endpoint: exactPath,
        operation: "buscar_producto_catalogo_por_identificador",
        errors
      };
    }
  } catch (error) {
    errors.push(error);
    logger.warn({
      ean,
      endpoint: exactPath,
      codigo: error.code || "api_error",
      estado_http: error.status || null
    }, "Falló la búsqueda exacta del producto por UPC/EAN");

    if (["api_unauthorized", "api_not_authenticated", "api_reauthorization_required"].includes(error.code)) {
      throw error;
    }
  }

  return {
    results: [],
    endpoint: null,
    operation: null,
    errors
  };
}

async function fetchCatalogOffers(catalogProductId) {
  const path = `/products/${catalogProductId}/items`;
  const rawOffers = [];
  const normalizedOffers = [];
  const errors = [];
  const seenItemIds = new Set();
  let offset = 0;
  let pagesRead = 0;
  let lastPaging = null;

  for (let page = 0; page < config.maxCatalogItemPages; page += 1) {
    try {
      const data = await meliRequest(path, {
        params: {
          limit: config.catalogItemsPageSize,
          offset
        },
        operation: "listar_publicaciones_del_producto_catalogo",
        maxRetries: 1
      });

      const pageRaw = extractResults(data);
      const pageNormalized = pageRaw
        .map(raw => normalizeCatalogOffer(raw, catalogProductId, "catalog_items_api"))
        .filter(Boolean);

      for (const raw of pageRaw) rawOffers.push(raw);
      for (const offer of pageNormalized) {
        if (seenItemIds.has(offer.item_id)) continue;
        seenItemIds.add(offer.item_id);
        normalizedOffers.push(offer);
      }

      lastPaging = extractPaging(data, offset, config.catalogItemsPageSize, pageRaw.length);
      pagesRead += 1;

      logger.info({
        catalog_product_id: catalogProductId,
        endpoint: path,
        pagina: page + 1,
        offset,
        recibidos: pageRaw.length,
        normalizados: pageNormalized.length,
        total_acumulado: normalizedOffers.length,
        paging: lastPaging
      }, "Se obtuvo una página de publicaciones asociadas al producto de catálogo");

      if (pageRaw.length === 0 || !lastPaging.has_more || lastPaging.next_offset <= offset) break;
      offset = lastPaging.next_offset;
    } catch (error) {
      errors.push(error);
      logger.warn({
        catalog_product_id: catalogProductId,
        endpoint: path,
        pagina: page + 1,
        offset,
        codigo: error.code || "api_error",
        estado_http: error.status || null
      }, "Falló la lectura de publicaciones asociadas al producto de catálogo");
      break;
    }
  }

  return {
    offers: normalizedOffers,
    raw_offers: rawOffers,
    endpoint: path,
    paging: lastPaging,
    pages_read: pagesRead,
    errors
  };
}

function isOfferActive(offer) {
  if (!offer || !offer.item_id) return false;
  if (!offer.status) return true;
  return ["active", "under_review"].includes(offer.status);
}

function isOfferCurrencyAllowed(offer, siteId) {
  if (!offer.currency_id) return true;
  return offer.currency_id === marketSites[siteId].currency_id;
}

function pickBestOffer(offers, siteId) {
  return (offers || [])
    .filter(offer => isOfferActive(offer))
    .filter(offer => isOfferCurrencyAllowed(offer, siteId))
    .filter(offer => offer.price !== null && offer.price !== undefined && Number(offer.price) > 0)
    .sort((a, b) => {
      const priceDifference = Number(a.price) - Number(b.price);
      if (priceDifference !== 0) return priceDifference;
      return 0;
    })[0] || null;
}

function firstCriticalApiError(errors) {
  const list = (errors || []).filter(Boolean);
  return list.find(error => [
    "api_unauthorized",
    "api_not_authenticated",
    "api_reauthorization_required",
    "api_rate_limited",
    "api_unavailable",
    "api_network_error"
  ].includes(error.code)) || null;
}

function logApiDiagnostic(payload, message) {
  if (apiDiagnosticCount >= config.maxApiDiagnosticLogs) return;
  apiDiagnosticCount += 1;
  logger.warn({
    ...payload,
    diagnostico_numero: apiDiagnosticCount,
    diagnosticos_maximos: config.maxApiDiagnosticLogs
  }, message);
}

async function resolveProduct(row, siteId = config.meliSiteId) {
  const market = resolveMarket({ site_id: siteId });
  siteId = market.site_id;
  const ean = normalizeEan(row.ean);

  if (!isValidEan(ean)) {
    return resultError(row, ean, "invalid_ean", "EAN inválido");
  }

  const cacheKey = `api-v6-price-only:${siteId}:ean:${ean}`;
  const cached = cacheGet(cacheKey);

  if (cached) {
    return {
      ...cached,
      row_number: row.row_number,
      checked_at: nowIso(),
      source: `${cached.source || "mercadolibre_api"}_cache`
    };
  }

  if (!hasMeliToken()) {
    return resultError(row, ean, "api_not_authenticated", "No hay un access token de MercadoLibre disponible", {
      requires_reauthorization: true
    });
  }

  let productSearch;

  try {
    productSearch = await searchProductsByEan(ean, siteId);
  } catch (error) {
    return resultError(row, ean, error.code || "api_error", error.message, {
      api_http_status: error.status,
      api_endpoint: error.endpoint,
      retryable: error.retryable,
      requires_reauthorization: error.requires_reauthorization
    });
  }

  const accumulatedErrors = [...productSearch.errors];

  if (!productSearch.results.length) {
    const critical = firstCriticalApiError(accumulatedErrors);

    if (critical) {
      return resultError(row, ean, critical.code || "api_error", critical.message, {
        api_http_status: critical.status,
        api_endpoint: critical.endpoint,
        retryable: critical.retryable,
        requires_reauthorization: critical.requires_reauthorization
      });
    }

    logApiDiagnostic({
      row_number: row.row_number,
      ean,
      marca: row.brand || "",
      nombre: String(row.name || "").slice(0, 200)
    }, "La API no encontró un producto de catálogo para el UPC/EAN");

    return resultError(row, ean, "product_not_found", "La API de MercadoLibre no encontró un producto de catálogo para el UPC/EAN", {
      api_endpoint: productSearch.endpoint
    });
  }

  const catalogProductId = productSearch.results[0].catalog_product_id;
  let catalogResult;

  try {
    catalogResult = await fetchCatalogOffers(catalogProductId);
  } catch (error) {
    return resultError(row, ean, error.code || "api_error", error.message, {
      catalog_product_id: catalogProductId,
      api_http_status: error.status,
      api_endpoint: error.endpoint,
      retryable: error.retryable,
      requires_reauthorization: error.requires_reauthorization
    });
  }

  accumulatedErrors.push(...catalogResult.errors);
  const offers = catalogResult.offers;
  const offersEndpoint = catalogResult.endpoint;

  const best = pickBestOffer(offers, siteId);
  const itemCandidates = offers.filter(offer => offer.item_id);
  const firstItem = itemCandidates[0] || null;

  if (best) {
    const result = buildResolvedResult(row, ean, {
      catalog_product_id: catalogProductId,
      item_id: best.item_id,
      min_price: best.price,
      link: best.item_id,
      source: best.source,
      api_endpoint: offersEndpoint
    });

    logger.debug({ ean, site_id: siteId, item_id: result.item_id, min_price: result.min_price }, "Producto resuelto");

    if (config.cacheSuccessfulResults) cacheSet(cacheKey, result);
    return result;
  }

  const critical = firstCriticalApiError(accumulatedErrors);

  if (critical && !firstItem) {
    return resultError(row, ean, critical.code || "api_error", critical.message, {
      catalog_product_id: catalogProductId,
      api_http_status: critical.status,
      api_endpoint: critical.endpoint,
      retryable: critical.retryable,
      requires_reauthorization: critical.requires_reauthorization
    });
  }

  if (firstItem) {
    logApiDiagnostic({
      row_number: row.row_number,
      ean,
      catalog_product_id: catalogProductId,
      item_id: firstItem.item_id,
      publicaciones_recibidas: offers.length,
      publicaciones_con_precio: offers.filter(offer => offer.price !== null && offer.price !== undefined).length,
      muestra_normalizada: offers.slice(0, 5).map(offer => ({
        item_id: offer.item_id,
        price: offer.price,
        currency_id: offer.currency_id,
        status: offer.status,

        source: offer.source
      }))
    }, "MercadoLibre informó publicaciones asociadas, pero no expuso un precio utilizable");

    return buildCatalogOnlyResult(row, ean, {
      catalog_product_id: catalogProductId,
      item_id: firstItem.item_id,

      source: firstItem.source,
      api_endpoint: offersEndpoint
    });
  }

  // Conservar el producto de catálogo aunque no tenga publicaciones actuales.
  // n8n ya procesa el estado catalog_only y escribe MLA Catalog sin requerir precio ni item_id.
  return buildCatalogOnlyResult(row, ean, {
    catalog_product_id: catalogProductId,
    item_id: null,
    source: "catalog_products_api",
    api_endpoint: offersEndpoint
  });
}

// Para UPC_GLOBAL, prioriza el CBT de publicación devuelto por la API.
// Si no está disponible, usa el identificador del catálogo argentino (MLA Catalog),
// NUNCA el ID de la publicación (item_id). En ambos casos entrega solo dígitos.
// Este enriquecimiento no puede bloquear la búsqueda ni alterar los precios.
async function resolveGlobalCbtWithFallback(siteResults) {
  const argentina = siteResults.find(result => result.site_id === "MLA");
  const argCatalogId = normalizeCatalogId(argentina?.catalog_product_id);
  const fallbackCatalogDigits = /^MLA\d{5,}$/.test(argCatalogId)
    ? argCatalogId.slice(3)
    : "";
  const itemIds = [...new Set(siteResults
    .map(result => normalizeItemId(result.item_id))
    .filter(Boolean))];

  for (const itemId of itemIds) {
    const cacheKey = `cbt-by-marketplace-item:${itemId}`;
    const cached = cacheGet(cacheKey);
    if (cached !== null) {
      const cachedCbt = normalizeCbtItemId(cached.cbt);
      if (cachedCbt) return cachedCbt.slice(3);
      continue;
    }

    try {
      const details = await meliRequest(`/marketplace/items/${itemId}`, {
        operation: "obtener_cbt_de_publicacion",
        maxRetries: 0
      });
      const cbt = normalizeCbtItemId(details?.cbt_item_id);
      cacheSet(cacheKey, { cbt });
      if (cbt) return cbt.slice(3);
    } catch (error) {
      const status = Number(error.status || 0);
      // 403/404 no impiden seguir consultando otras publicaciones.
      if ([400, 403, 404].includes(status)) cacheSet(cacheKey, { cbt: "" });
      logger.warn({ item_id: itemId, estado_http: status || null, codigo: error.code || "api_error" },
        "No se obtuvo CBT; se utilizará MLA Catalog si está disponible");
      // Si hay un error global de autenticación o de límite, no insistir.
      if ([401, 429].includes(status)) break;
    }
  }

  return fallbackCatalogDigits;
}

// Resultado de un UPC en los cinco mercados. Los precios NO se comparan entre
// monedas: se devuelve el menor precio válido por país, en su moneda local.
function globalFailureResult(row, status, message) {
  const ean = normalizeEan(row.ean);
  const countryResults = {};
  for (const siteId of globalSites) {
    countryResults[siteId] = {
      ...resultError(row, ean, status, message),
      site_id: siteId,
      currency_id: marketSites[siteId].currency_id
    };
  }
  return {
    row_number: row.row_number,
    ean,
    status,
    error: String(message || "").slice(0, 500),
    cbt: "",
    country_results: countryResults,
    country_summary: {
      total: globalSites.length,
      with_price: 0,
      catalog_only: 0,
      product_not_found: 0,
      api_errors: status.startsWith("api_") ? globalSites.length : 0,
      other_errors: status.startsWith("api_") || status === "invalid_ean" ? 0 : globalSites.length
    },
    checked_at: nowIso()
  };
}

async function resolveGlobalProduct(row) {
  const ean = normalizeEan(row.ean);
  if (!isValidEan(ean)) {
    return globalFailureResult(row, "invalid_ean", "EAN inválido");
  }

  // Limitar el paralelismo dentro de cada UPC. El Bottleneck existente aplica
  // el límite final de peticiones a la API, compartido con los trabajos nacionales.
  const siteResults = await mapWithConcurrency(globalSites, Math.min(2, config.productConcurrency), async siteId => {
    try {
      const result = await resolveProduct(row, siteId);
      return {
        ...result,
        site_id: siteId,
        currency_id: marketSites[siteId].currency_id
      };
    } catch (error) {
      logger.error({ site_id: siteId, row_number: row.row_number, ean, error: error.message },
        "Fallo inesperado consultando un país durante la búsqueda global");
      return {
        ...resultError(row, ean, error.code || "unexpected_error", error.message),
        site_id: siteId,
        currency_id: marketSites[siteId].currency_id
      };
    }
  });

  const countryResults = Object.fromEntries(siteResults.map(result => [result.site_id, result]));
  const cbt = await resolveGlobalCbtWithFallback(siteResults);
  const withPrice = siteResults.filter(result =>
    ["ok", "partial_ok"].includes(result.status) &&
    Number.isFinite(Number(result.min_price)) && Number(result.min_price) > 0
  ).length;
  const catalogOnly = siteResults.filter(result => result.status === "catalog_only").length;
  const notFound = siteResults.filter(result => result.status === "product_not_found").length;
  const apiErrors = siteResults.filter(result => String(result.status || "").startsWith("api_")).length;
  const otherErrors = siteResults.filter(result =>
    !["ok", "partial_ok", "catalog_only", "product_not_found", "offers_not_found"].includes(result.status) &&
    !String(result.status || "").startsWith("api_")
  ).length;

  let status;
  if (withPrice === globalSites.length) status = "ok";
  else if (withPrice > 0) status = "partial_ok";
  else if (apiErrors > 0) status = "api_error";
  else if (catalogOnly > 0) status = "catalog_only";
  else if (notFound === globalSites.length) status = "product_not_found";
  else if (otherErrors > 0) status = "other_error";
  else status = "offers_not_found";

  return {
    row_number: row.row_number,
    ean,
    status,
    error: apiErrors > 0 && withPrice === 0
      ? "No se pudo obtener un precio; revisar los errores de los países"
      : "",
    cbt,
    country_results: countryResults,
    country_summary: {
      total: globalSites.length,
      with_price: withPrice,
      catalog_only: catalogOnly,
      product_not_found: notFound,
      api_errors: apiErrors,
      other_errors: otherErrors
    },
    checked_at: nowIso()
  };
}

async function notifyN8nJobCreated(job) {
  if (!config.n8nWebhookUrl) {
    throw new Error("missing_n8n_webhook_url");
  }

  const payload = {
    job_id: job.job_id,
    job_type: job.job_type,
    sheet_url: job.sheet_url,
    sheet_name: job.sheet_name,
    site_id: job.site_id,
    currency_id: job.currency_id,
    email: job.email || "",
    created_at: job.created_at
  };

  const response = await http.post(config.n8nWebhookUrl, payload, {
    headers: {
      "Content-Type": "application/json",
      "X-App-Secret": config.n8nSharedSecret
    }
  });

  if (response.status >= 400) {
    throw new Error(`n8n_webhook_error_${response.status}`);
  }

  return response.data;
}

function countBatchResults(results) {
  const summary = {
    processed: results.length,
    ok: 0,
    full_ok: 0,
    partial_ok: 0,
    catalog_only: 0,
    product_not_found: 0,
    offers_not_found: 0,
    invalid_ean: 0,
    api_errors: 0,
    other_errors: 0
  };

  for (const result of results) {
    if (result.status === "ok") {
      summary.ok += 1;
      summary.full_ok += 1;
    } else if (result.status === "partial_ok") {
      summary.ok += 1;
      summary.partial_ok += 1;
    } else if (result.status === "catalog_only") {
      summary.catalog_only += 1;
    } else if (result.status === "product_not_found") {
      summary.product_not_found += 1;
    } else if (result.status === "offers_not_found") {
      summary.offers_not_found += 1;
    } else if (result.status === "invalid_ean") {
      summary.invalid_ean += 1;
    } else if (String(result.status || "").startsWith("api_")) {
      summary.api_errors += 1;
    } else {
      summary.other_errors += 1;
    }
  }

  return summary;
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

app.get("/", (req, res) => {
  res.json({
    ok: true,
    service: "meli-monitor-service",
    mode: "mercadolibre_api_only",
    health: "/health",
    meli_status: "/meli/status",
    oauth_start: "/auth/mercadolibre/start",
    ean_job_start: "/jobs",
    ean_queue: "/monitor/queue",
    supported_sites: globalSites,
    global_sheet: GLOBAL_SHEET_NAME,
    supported_job_types: SUPPORTED_JOB_TYPES
  });
});

app.get("/health", (req, res) => {
  res.json({
    ok: true,
    service: "meli-monitor-service",
    mode: "mercadolibre_api_only",
    time: nowIso(),
    site_id: config.meliSiteId,
    auth_mode: config.meliAuthMode,
    credentials_configured: hasMeliCredentials(),
    access_token_present: hasMeliToken(),
    refresh_token_present: Boolean(meliTokens.refresh_token),
    token_expires_at: meliTokens.expires_at ? new Date(meliTokens.expires_at).toISOString() : null,
    token_expired: tokenExpired(),
    api_verified: apiVerificationCache.ok,
    global_selling_verified: Boolean(apiVerificationCache.global_selling_verified),
    automatic_refresh_available: Boolean(meliTokens.refresh_token),
    api_status: apiVerificationCache.status,
    api_user_id: apiVerificationCache.user_id || null,
    api_error: apiVerificationCache.error || "",
    database_ready: databaseReady,
    batch_callback_configured: Boolean(config.n8nBatchResultsWebhookUrl)
  });
});

app.get("/meli/status", async (req, res) => {
  const verification = await verifyMeliApiConnection(true);

  return res.status(verification.ok ? 200 : 503).json({
    ok: verification.ok,
    ready: verification.ok,
    mode: "mercadolibre_api_only",
    auth_mode: config.meliAuthMode,
    credentials_configured: hasMeliCredentials(),
    access_token_present: hasMeliToken(),
    refresh_token_present: Boolean(meliTokens.refresh_token),
    token_expires_at: meliTokens.expires_at ? new Date(meliTokens.expires_at).toISOString() : null,
    token_expired: tokenExpired(),
    api_verified: verification.ok,
    global_selling_verified: Boolean(verification.global_selling_verified),
    automatic_refresh_available: Boolean(meliTokens.refresh_token),
    api_status: verification.status,
    api_user_id: verification.user_id || null,
    api_error: verification.error || "",
    oauth_start_url: `${config.appBaseUrl}/auth/mercadolibre/start`
  });
});

app.post("/meli/test-product", requireN8n, async (req, res) => {
  const parsed = testProductSchema.safeParse(req.body);

  if (!parsed.success) {
    return res.status(400).json({
      ok: false,
      error: "invalid_payload",
      details: parsed.error.flatten()
    });
  }

  const verification = await verifyMeliApiConnection(true);

  if (!verification.ok) {
    return res.status(503).json({
      ok: false,
      error: "meli_api_not_ready",
      api_status: verification.status,
      api_error: verification.error,
      oauth_start_url: `${config.appBaseUrl}/auth/mercadolibre/start`
    });
  }

  const testRow = {
    row_number: 1,
    ean: parsed.data.ean,
    brand: parsed.data.brand,
    name: parsed.data.name
  };
  const result = parsed.data.site_id === GLOBAL_SITE_ID
    ? await resolveGlobalProduct(testRow)
    : await resolveProduct(testRow, parsed.data.site_id || config.meliSiteId);

  return res.status(["ok", "partial_ok"].includes(result.status) ? 200 : 404).json({
    ok: ["ok", "partial_ok"].includes(result.status),
    result
  });
});

app.post("/monitor/queue", requireN8n, async (req, res) => {
  try {
    const parsed = monitorSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ ok: false, error: "invalid_payload", details: parsed.error.flatten() });
    }

    const body = parsed.data;
    if (body.products.length > config.maxProductsPerRequest) {
      return res.status(400).json({ ok: false, error: "too_many_products", max: config.maxProductsPerRequest });
    }

    const existingJob = await getPersistentJob(body.job_id);
    const jobType = body.job_type || existingJob?.job_type ||
      (body.site_id === GLOBAL_SITE_ID ? GLOBAL_JOB_TYPE : NATIONAL_JOB_TYPE);
    const batchIndex = Number(body.batch_index || 0);
    const totalBatches = Number(body.total_batches || 0);
    const totalProducts = Number(body.total_products || body.products.length);
    const queued = await enqueuePersistentBatch({
      jobId: body.job_id,
      jobType,
      batchIndex,
      totalBatches,
      totalProducts,
      payload: { products: body.products, site_id: body.site_id }
    });

    setImmediate(() => runBatchWorkerCycle().catch(() => {}));

    return res.status(202).json({
      ok: true,
      accepted: true,
      duplicate: queued.duplicate,
      batch: {
        batch_id: queued.batch.batch_id,
        batch_index: Number(queued.batch.batch_index),
        total_batches: Number(queued.batch.total_batches),
        status: queued.batch.status
      },
      job: publicJob(await getPersistentJob(body.job_id))
    });
  } catch (error) {
    logger.error({ error: error.message, codigo: error.code || "queue_error" }, "No se pudo encolar una tanda EAN a MLA");
    return res.status(error.status && error.status >= 400 && error.status < 600 ? error.status : 500).json({
      ok: false,
      error: error.code || "queue_error",
      message: error.message
    });
  }
});

app.post("/jobs", requireWp, async (req, res) => {
  try {
    const parsed = jobSchema.safeParse(req.body);

    if (!parsed.success) {
      return res.status(400).json({
        ok: false,
        error: "invalid_payload",
        details: parsed.error.flatten()
      });
    }

    const body = parsed.data;
    const market = resolveMarket(body);
    const jobType = body.job_type || (market.site_id === GLOBAL_SITE_ID ? GLOBAL_JOB_TYPE : NATIONAL_JOB_TYPE);
    assertJobMode(jobType, market);

    if (!isGoogleSheetUrl(body.sheet_url)) {
      return res.status(400).json({
        ok: false,
        error: "invalid_sheet_url"
      });
    }

    if (config.requireApiPreflight) {
      const verification = await verifyMeliApiConnection(true);

      if (!verification.ok) {
        logger.error({
          estado_api: verification.status,
          error_api: verification.error
        }, "El job fue rechazado porque la API de MercadoLibre no está disponible");

        return res.status(503).json({
          ok: false,
          error: "meli_api_not_ready",
          api_status: verification.status,
          api_error: verification.error,
          oauth_start_url: `${config.appBaseUrl}/auth/mercadolibre/start`
        });
      }
    }

    const job = createEmptyJob({
      job_id: safeJobId(),
      job_type: jobType,
      sheet_url: body.sheet_url,
      sheet_name: market.sheet_name,
      site_id: market.site_id,
      email: body.email || "",
      status: "pending"
    });

    jobs.set(job.job_id, job);
    await saveJob(job);

    try {
      await notifyN8nJobCreated(job);
      job.status = "sent_to_n8n";
      await saveJob(job);
    } catch (error) {
      job.status = "n8n_error";
      job.error = error.message;
      await saveJob(job);
      logger.error({ job_id: job.job_id, error: error.message }, "No se pudo iniciar el workflow de n8n");
      return res.status(502).json({
        ok: false,
        error: "n8n_webhook_failed",
        job: publicJob(job)
      });
    }

    logger.info({
      job_id: job.job_id,
      sheet_name: job.sheet_name
    }, "El job fue creado y enviado a n8n");

    return res.json({
      ok: true,
      job: publicJob(job)
    });
  } catch (error) {
    logger.error({ error: error.message }, "Falló la creación del job");
    return res.status(error.status || 500).json({
      ok: false,
      error: error.code || "internal_error"
    });
  }
});

app.get("/jobs/:jobId", requireWp, async (req, res) => {
  const job = await getPersistentJob(req.params.jobId);

  if (!job) {
    return res.status(404).json({
      ok: false,
      error: "job_not_found"
    });
  }

  return res.json({
    ok: true,
    job: publicJob(job)
  });
});

app.post("/monitor", requireN8n, async (req, res) => {
  try {
    const parsed = monitorSchema.safeParse(req.body);

    if (!parsed.success) {
      return res.status(400).json({
        ok: false,
        error: "invalid_payload",
        details: parsed.error.flatten()
      });
    }

    const body = parsed.data;

    if (body.products.length > config.maxProductsPerRequest) {
      return res.status(400).json({
        ok: false,
        error: "too_many_products",
        max: config.maxProductsPerRequest
      });
    }

    const verification = await verifyMeliApiConnection(false);

    if (!verification.ok) {
      logger.error({
        job_id: body.job_id,
        indice_tanda: Number(body.batch_index || 0),
        estado_api: verification.status,
        error_api: verification.error
      }, "La tanda fue rechazada porque la API de MercadoLibre no está disponible");

      return res.status(503).json({
        ok: false,
        error: "meli_api_not_ready",
        api_status: verification.status,
        api_error: verification.error,
        oauth_start_url: `${config.appBaseUrl}/auth/mercadolibre/start`
      });
    }

    let job = await getPersistentJob(body.job_id);
    const jobType = body.job_type || job?.job_type ||
      (body.site_id === GLOBAL_SITE_ID ? GLOBAL_JOB_TYPE : NATIONAL_JOB_TYPE);
    const market = resolveMarket({
      sheet_name: job?.sheet_name,
      site_id: body.site_id || job?.site_id || (jobType === GLOBAL_JOB_TYPE ? GLOBAL_SITE_ID : "")
    });
    assertJobMode(jobType, market);
    if (job && (job.site_id !== market.site_id || job.job_type !== jobType)) {
      throw apiError("El país o tipo de trabajo no coincide con el trabajo", { code: "job_site_conflict", status: 409 });
    }

    if (!job) {
      job = createEmptyJob({
        job_id: body.job_id,
        job_type: jobType,
        site_id: market.site_id,
        status: "processing",
        total: Number(body.total_products || body.products.length)
      });
      job.started_at = nowIso();
      jobs.set(job.job_id, job);
      await saveJob(job);
    }

    job.status = "processing";
    job.total = Number(body.total_products || job.total || body.products.length);
    job.started_at = job.started_at || nowIso();
    job.finished_at = null;
    job.error = "";

    const batchIndex = Number(body.batch_index || 0);
    const totalBatches = Number(body.total_batches || 0);
    const startedAt = Date.now();

    logger.info({
      job_id: job.job_id,
      indice_tanda: batchIndex,
      total_tandas: totalBatches,
      productos_en_tanda: body.products.length,
      total_productos: job.total,
      api_verificada: true,
      api_user_id: verification.user_id || null
    }, "Comienza el procesamiento de una tanda mediante la API de MercadoLibre");

    const results = await mapWithConcurrency(body.products, config.productConcurrency, async row => {
      try {
        return jobType === GLOBAL_JOB_TYPE
          ? await resolveGlobalProduct(row)
          : await resolveProduct(row, market.site_id);
      } catch (error) {
        const ean = normalizeEan(row.ean);
        logger.error({
          job_id: job.job_id,
          row_number: row.row_number,
          ean,
          error: error.message
        }, "Falló inesperadamente el procesamiento de un producto");
        return jobType === GLOBAL_JOB_TYPE
          ? globalFailureResult(row, "unexpected_error", error.message)
          : resultError(row, ean, "unexpected_error", error.message);
      }
    });

    const summary = countBatchResults(results);

    job.processed += summary.processed;
    job.ok += summary.ok;
    job.not_found += summary.product_not_found;
    job.no_offers += summary.offers_not_found + summary.catalog_only;
    job.api_errors += summary.api_errors;
    job.errors += summary.catalog_only + summary.product_not_found + summary.offers_not_found + summary.invalid_ean + summary.api_errors + summary.other_errors;
    await saveJob(job);

    logger.info({
      job_id: job.job_id,
      indice_tanda: batchIndex,
      total_tandas: totalBatches,
      procesados: summary.processed,
      correctos: summary.ok,
      correctos_completos: summary.full_ok,
      correctos_parciales: summary.partial_ok,
      solo_catalogo: summary.catalog_only,
      productos_no_encontrados: summary.product_not_found,
      productos_sin_ofertas: summary.offers_not_found,
      ean_invalidos: summary.invalid_ean,
      errores_api: summary.api_errors,
      otros_errores: summary.other_errors,
      duracion_ms: Date.now() - startedAt,
      progreso_job: `${job.processed}/${job.total}`
    }, "Finalizó el procesamiento de una tanda mediante la API de MercadoLibre");

    return res.json({
      ok: true,
      job: publicJob(job),
      batch_summary: summary,
      results
    });
  } catch (error) {
    logger.error({
      codigo: error.code || "internal_error",
      estado_http: error.status || null,
      error: error.message
    }, "Falló el endpoint de monitoreo");

    return res.status(error.status && error.status >= 400 && error.status < 600 ? error.status : 500).json({
      ok: false,
      error: error.code || "internal_error",
      message: error.message
    });
  }
});

app.post("/n8n/callback", requireN8n, async (req, res) => {
  const parsed = callbackSchema.safeParse(req.body);

  if (!parsed.success) {
    return res.status(400).json({
      ok: false,
      error: "invalid_payload",
      details: parsed.error.flatten()
    });
  }

  const body = parsed.data;
  const job = await getPersistentJob(body.job_id);

  if (!job) {
    return res.status(404).json({
      ok: false,
      error: "job_not_found"
    });
  }

  job.status = body.status;
  job.updated_rows = job.ok === 0 ? 0 : Math.min(body.updated_rows, job.ok);
  job.finished_at = nowIso();

  if (body.error) {
    job.error = body.error;
  } else if (job.status === "failed") {
    job.error = "El procesamiento finalizó con un error";
  } else {
    job.error = "";
  }

  jobs.set(job.job_id, job);
  await saveJob(job);

  logger.info({
    job_id: job.job_id,
    estado_final: job.status,
    procesados: job.processed,
    correctos: job.ok,
    no_encontrados: job.not_found,
    sin_ofertas: job.no_offers,
    errores_api: job.api_errors,
    errores: job.errors,
    filas_actualizadas: job.updated_rows
  }, "El job finalizó y n8n ejecutó el callback legacy");

  return res.json({
    ok: true,
    job: publicJob(job)
  });
});

app.get("/auth/mercadolibre/start", (req, res) => {
  if (!hasMeliCredentials()) {
    logger.error({
      client_id_configurado: Boolean(config.meliClientId),
      client_secret_configurado: Boolean(config.meliClientSecret),
      redirect_uri_configurada: Boolean(config.meliRedirectUri)
    }, "No se puede iniciar OAuth porque faltan credenciales de MercadoLibre");

    return res.status(500).json({
      ok: false,
      error: "missing_meli_credentials"
    });
  }

  const state = crypto.randomBytes(24).toString("hex");

  authStates.set(state, {
    created_at: Date.now()
  });

  const authUrl = new URL(`${getMeliAuthBase()}/authorization`);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", config.meliClientId);
  authUrl.searchParams.set("redirect_uri", config.meliRedirectUri);
  authUrl.searchParams.set("state", state);

  logger.info({
    redirect_uri: config.meliRedirectUri,
    site_id: config.meliSiteId
  }, "Se inició el flujo OAuth de MercadoLibre");

  return res.redirect(authUrl.toString());
});

app.get("/auth/mercadolibre/callback", async (req, res) => {
  try {
    const code = String(req.query.code || "");
    const state = String(req.query.state || "");

    if (!code || !state) {
      return res.status(400).send("Faltan code o state.");
    }

    const savedState = authStates.get(state);

    if (!savedState) {
      logger.warn({}, "MercadoLibre devolvió un state OAuth inválido");
      return res.status(400).send("State inválido.");
    }

    authStates.delete(state);

    if (Date.now() - savedState.created_at > 1000 * 60 * 10) {
      logger.warn({}, "MercadoLibre devolvió un state OAuth vencido");
      return res.status(400).send("State vencido.");
    }

    await exchangeMeliToken({
      grant_type: "authorization_code",
      client_id: config.meliClientId,
      client_secret: config.meliClientSecret,
      code,
      redirect_uri: config.meliRedirectUri
    });

    const verification = await verifyMeliApiConnection(true);

    if (!verification.ok) {
      return res.status(500).send(`OAuth completado, pero no se pudo validar la API: ${verification.error}`);
    }

    logger.info({
      user_id: verification.user_id || null
    }, "MercadoLibre quedó conectado y la API fue verificada");

    return res.send("MercadoLibre conectado correctamente. La API fue verificada. Ya podés cerrar esta pestaña.");
  } catch (error) {
    logger.error({
      codigo: error.code || "oauth_error",
      estado_http: error.status || null,
      error: error.message
    }, "Falló el callback OAuth de MercadoLibre");

    return res.status(500).send("Error conectando MercadoLibre. Revisá los Deploy Logs de Railway.");
  }
});

app.get("/debug/meli-token", (req, res) => {
  if (process.env.ENABLE_DEBUG_ENDPOINTS !== "true") {
    return res.status(404).json({
      ok: false,
      error: "not_found"
    });
  }

  return res.json({
    ok: true,
    mode: "mercadolibre_api_only",
    auth_mode: config.meliAuthMode,
    credentials_configured: hasMeliCredentials(),
    connected: hasMeliToken(),
    expires_at: meliTokens.expires_at || null,
    expires_at_iso: meliTokens.expires_at ? new Date(meliTokens.expires_at).toISOString() : null,
    expired: tokenExpired(),
    user_id: meliTokens.user_id || null,
    has_refresh_token: Boolean(meliTokens.refresh_token),
    api_verification: apiVerificationCache
  });
});

app.post("/debug/resolve", async (req, res) => {
  if (process.env.ENABLE_DEBUG_ENDPOINTS !== "true") {
    return res.status(404).json({
      ok: false,
      error: "not_found"
    });
  }

  try {
    const verification = await verifyMeliApiConnection(true);

    if (!verification.ok) {
      return res.status(503).json({
        ok: false,
        error: "meli_api_not_ready",
        api_status: verification.status,
        api_error: verification.error
      });
    }

    const row = {
      row_number: Number(req.body.row_number || 1),
      ean: req.body.ean,
      brand: req.body.brand || "",
      name: req.body.name || ""
    };

    const result = req.body.site_id === GLOBAL_SITE_ID
      ? await resolveGlobalProduct(row)
      : await resolveProduct(row, req.body.site_id || config.meliSiteId);

    return res.status(["ok", "partial_ok"].includes(result.status) ? 200 : 404).json({
      ok: ["ok", "partial_ok"].includes(result.status),
      result
    });
  } catch (error) {
    logger.error({
      codigo: error.code || "debug_error",
      estado_http: error.status || null,
      error: error.message
    }, "Falló la resolución de prueba de un producto");

    return res.status(500).json({
      ok: false,
      error: error.code || "internal_error",
      message: error.message
    });
  }
});

const oldscoinsConfig = {
  sharedSecret: process.env.OLDSCOINS_SHARED_SECRET || "",
  maxBatch: Math.max(1, Math.min(20, Math.floor(Number(process.env.OLDSCOINS_MAX_BATCH) || 10))),
  maxConcurrentRequests: 2
};

const oldscoinsApiVersion = "1.0.0";
let oldscoinsInFlight = 0;
let oldscoinsLastRequest = null;

function oldscoinsError(message, code, status = 400) {
  return apiError(message, { code, status, retryable: false });
}

function oldscoinsNormalizeMla(value) {
  const match = typeof value === "string" ? value.trim().match(/^MLA-?([0-9]{5,15})$/i) : null;
  return match ? "MLA" + match[1] : "";
}

function oldscoinsMercadoLibreUrl(value) {
  if (typeof value !== "string" || !value.trim() || value.length > 4096) return null;
  try {
    const url = new URL(value.trim());
    const host = url.hostname.toLowerCase();
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || url.port) return null;
    if (host !== "mercadolibre.com.ar" && !host.endsWith(".mercadolibre.com.ar")) return null;
    return url;
  } catch {
    return null;
  }
}

function oldscoinsCanonicalUrl(id) {
  return "https://articulo.mercadolibre.com.ar/MLA-" + id.slice(3) + "-_JM";
}

function oldscoinsReference(value) {
  if (typeof value !== "string") {
    throw oldscoinsError("Provide a publication ID or a full Mercado Libre Argentina listing URL.", "invalid_reference");
  }

  const input = value.trim();
  if (!input || input.length > 4096) {
    throw oldscoinsError("The publication reference is empty or too long.", "invalid_reference");
  }
  const directId = oldscoinsNormalizeMla(input);
  if (directId) {
    return { publication: input, item_id: directId, catalog_id_from_url: null, source_url: oldscoinsCanonicalUrl(directId) };
  }

  const url = oldscoinsMercadoLibreUrl(input);
  if (!url) {
    throw oldscoinsError("Use an MLA listing ID or the full mercadolibre.com.ar listing URL. Shortened links are not resolved.", "invalid_reference_url");
  }

  let pathname;
  try {
    pathname = decodeURIComponent(url.pathname);
  } catch {
    throw oldscoinsError("The listing URL contains an invalid path.", "invalid_reference_url");
  }

  const catalogMatch = pathname.match(/(?:^|\/)p\/(MLA[0-9]{5,15})(?:\/|$)/i);
  const catalogId = catalogMatch ? oldscoinsNormalizeMla(catalogMatch[1]) : null;
  const candidates = new Set();

  if (!catalogId) {
    const direct = pathname.match(/(?:^|\/)(MLA-[0-9]{5,15})(?=[_/-]|$)/i);
    if (direct) candidates.add(oldscoinsNormalizeMla(direct[1]));
  }

  const querySources = [url.searchParams, new URLSearchParams(url.hash.replace(/^#\??/, ""))];
  for (const query of querySources) {
    for (const key of ["wid", "item_id"]) {
      for (const value of query.getAll(key)) {
        const id = oldscoinsNormalizeMla(value);
        if (id) candidates.add(id);
      }
    }

    for (const filters of query.getAll("pdp_filters")) {
      const matches = filters.matchAll(/(?:^|[|,;])item_id:(MLA-?[0-9]{5,15})(?=$|[|,;])/gi);
      for (const match of matches) {
        const id = oldscoinsNormalizeMla(match[1]);
        if (id) candidates.add(id);
      }
    }
  }

  if (!candidates.size && catalogId) {
    throw oldscoinsError("This is a catalog product URL, not a specific offer. Choose an individual listing and provide its MLA item ID.", "catalog_url_without_listing");
  }
  if (candidates.size !== 1) {
    throw oldscoinsError("The URL does not identify exactly one MLA listing.", "ambiguous_listing_url");
  }
  const itemId = [...candidates][0];
  if (catalogId && itemId === catalogId) {
    throw oldscoinsError("The catalog product ID cannot be used as the individual listing ID.", "catalog_id_is_not_listing");
  }

  return { publication: input, item_id: itemId, catalog_id_from_url: catalogId, source_url: url.toString() };
}

function oldscoinsText(value) {
  return typeof value === "string" ? value.trim() : "";
}

function oldscoinsNumber(value) {
  if (typeof value === "number") return Number.isFinite(value) ? value : null;
  if (typeof value !== "string" || !/^\d+(?:\.\d+)?$/.test(value.trim())) return null;
  const n = Number(value.trim());
  return Number.isFinite(n) ? n : null;
}

function oldscoinsCurrency(value) {
  const id = oldscoinsText(value).toUpperCase();
  return /^[A-Z]{3}$/.test(id) ? id : null;
}

function oldscoinsImageUrl(value) {
  if (typeof value !== "string" || !value || value.length > 4096) return "";
  try {
    const url = new URL(value);
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || url.port) return "";
    if (url.protocol === "http:" && (url.hostname === "mlstatic.com" || url.hostname.endsWith(".mlstatic.com"))) url.protocol = "https:";
    return url.href;
  } catch {
    return "";
  }
}

function oldscoinsImages(item) {
  const seen = new Set();
  const pictures = [];

  if (Array.isArray(item.pictures)) {
    for (const picture of item.pictures) {
      if (!picture || typeof picture !== "object") continue;
      const url = oldscoinsImageUrl(picture.secure_url) || oldscoinsImageUrl(picture.url);
      if (!url || seen.has(url)) continue;
      seen.add(url);
      pictures.push({
        id: oldscoinsText(picture.id) || null,
        url,
        size: oldscoinsText(picture.size) || null,
        max_size: oldscoinsText(picture.max_size) || null
      });
    }
  }

  const thumbnail = oldscoinsImageUrl(item.secure_thumbnail) || oldscoinsImageUrl(item.thumbnail) || null;
  const source = pictures.length ? "pictures" : thumbnail ? "thumbnail" : "none";
  if (!pictures.length && thumbnail) pictures.push({ id: null, url: thumbnail, size: null, max_size: null });

  return { images: pictures.map(p => p.url), pictures, thumbnail, image_source: source };
}

function oldscoinsAvailability(item, checkedAt) {
  const listingStatus = oldscoinsText(item.status).toLowerCase() || null;
  const subStatus = Array.isArray(item.sub_status) ? item.sub_status.filter(v => typeof v === "string").map(v => v.toLowerCase()) : [];
  const quantity = oldscoinsNumber(item.available_quantity);
  const quantityReference = quantity !== null && Number.isInteger(quantity) && quantity >= 0 ? quantity : null;
  let available = null;
  let state = "unknown";
  let reason = "missing_item_status";

  if (listingStatus && listingStatus !== "active") {
    available = false;
    state = "unavailable";
    reason = "listing_not_active";
  } else if (listingStatus === "active" && (quantityReference === 0 || subStatus.includes("out_of_stock"))) {
    available = false;
    state = "unavailable";
    reason = "out_of_stock";
  } else if (listingStatus === "active" && quantityReference !== null && quantityReference > 0) {
    available = true;
    state = "available_indicator";
    reason = "active_listing_with_positive_quantity_reference";
  } else if (listingStatus === "active") {
    reason = "missing_quantity_reference";
  }

  return {
    state,
    available,
    reason,
    listing_status: listingStatus,
    sub_status: subStatus,
    available_quantity_reference: quantityReference,
    quantity_is_reference: true,
    purchase_guaranteed: false,
    checked_at: checkedAt
  };
}

function oldscoinsNormalizePrice(raw, source, checkedAt) {
  if (!raw || typeof raw !== "object") return null;
  const amount = oldscoinsNumber(source === "sale_price" ? raw.amount : raw.price);
  const currency = oldscoinsCurrency(raw.currency_id);
  if (amount === null || amount <= 0 || !currency) return null;
  const original = oldscoinsNumber(source === "sale_price" ? raw.regular_amount : raw.original_price);
  return {
    amount,
    currency_id: currency,
    regular_amount: original !== null && original > 0 ? original : null,
    source,
    authoritative_sale_price: source === "sale_price",
    checked_at: checkedAt
  };
}

function oldscoinsErrorInfo(error, stage) {
  const original = error && typeof error.code === "string" ? error.code : "unexpected_error";
  const status = Number(error?.status || 0) || null;
  let code = original;
  let message = "An unexpected error occurred.";
  let httpStatus = 500;

  if (stage === "reference") {
    message = typeof error?.message === "string" ? error.message : "Invalid publication reference.";
    httpStatus = 400;
  } else if (original === "api_not_authenticated" || original === "api_reauthorization_required" || original === "api_unauthorized" || status === 401) {
    code = "meli_authentication_required";
    message = "Mercado Libre authentication is unavailable or needs renewal.";
    httpStatus = 503;
  } else if (status === 403 || original === "api_forbidden") {
    code = "meli_access_forbidden";
    message = "Mercado Libre denied access to this resource for the current application or account.";
    httpStatus = 403;
  } else if (status === 404 || original === "api_endpoint_not_found") {
    code = stage === "item" ? "listing_not_found_or_not_accessible" : "resource_not_found";
    message = stage === "item" ? "Mercado Libre did not return an accessible listing for this ID. A catalog ID is not an individual listing ID." : "Mercado Libre did not expose this resource.";
    httpStatus = 404;
  } else if (status === 429 || original === "api_rate_limited") {
    code = "meli_rate_limited";
    message = "Mercado Libre limited API requests. Retry later.";
    httpStatus = 429;
  } else if (["invalid_item_response", "invalid_description_response", "invalid_price_response"].includes(original)) {
    message = typeof error?.message === "string" ? error.message : "Mercado Libre returned incomplete or unexpected data.";
    httpStatus = 502;
  } else if (["api_network_error", "api_unavailable", "api_credentials_missing"].includes(original) || (status !== null && status >= 500)) {
    code = original === "api_credentials_missing" ? "meli_credentials_missing" : "meli_temporarily_unavailable";
    message = original === "api_credentials_missing" ? "Mercado Libre application credentials are missing." : "Mercado Libre is temporarily unavailable.";
    httpStatus = 503;
  } else if (status !== null && status >= 400) {
    code = "meli_request_failed";
    message = "Mercado Libre rejected the request.";
    httpStatus = 502;
  }

  const reauthorization = Boolean(error?.requires_reauthorization) || code === "meli_authentication_required";
  const localFailure = stage === "reference" || ["api_credentials_missing", "api_not_authenticated", "api_reauthorization_required", "api_network_error"].includes(original);
  const invalidResponse = ["invalid_item_response", "invalid_description_response", "invalid_price_response"].includes(original);

  return {
    stage,
    code,
    message,
    http_status: httpStatus,
    api_http_status: localFailure || invalidResponse ? null : status,
    endpoint: typeof error?.endpoint === "string" ? error.endpoint : null,
    retryable: !reauthorization && code !== "meli_credentials_missing" && (Boolean(error?.retryable) || httpStatus === 429 || httpStatus === 503),
    requires_reauthorization: reauthorization
  };
}

function oldscoinsFailure(publication, itemId, error, stage) {
  const detail = oldscoinsErrorInfo(error, stage);
  return {
    ok: false,
    status: "error",
    complete: false,
    publication: typeof publication === "string" ? publication.slice(0, 4096) : null,
    item_id: itemId || null,
    availability: { state: "unknown", available: null, reason: "lookup_failed", quantity_is_reference: true, purchase_guaranteed: false, checked_at: null },
    error: detail,
    errors: [detail],
    warnings: [],
    checked_at: null,
    attempted_at: nowIso()
  };
}

function oldscoinsValidateItem(raw, expectedId) {
  if (!raw || typeof raw !== "object" || oldscoinsNormalizeMla(raw.id) !== expectedId || (raw.site_id && raw.site_id !== "MLA")) {
    throw apiError("Mercado Libre did not return the expected individual MLA listing.", {
      code: "invalid_item_response", status: 502, endpoint: "/items/" + expectedId, retryable: false
    });
  }
  return { item: raw, checked_at: nowIso() };
}

async function oldscoinsFetchItem(id) {
  const raw = await meliRequest("/items/" + id, { operation: "oldscoins_listing_item", maxRetries: 0 });
  return oldscoinsValidateItem(raw, id);
}

async function oldscoinsFetchBaseItems(ids) {
  const result = new Map();
  if (!ids.length) return result;

  async function directLookup(id) {
    try {
      result.set(id, await oldscoinsFetchItem(id));
    } catch (error) {
      result.set(id, { error });
    }
  }

  if (ids.length === 1) {
    await directLookup(ids[0]);
    return result;
  }

  let data;
  try {
    data = await meliRequest("/items/bulk", {
      params: { ids: ids.join(",") },
      operation: "oldscoins_listing_bulk",
      maxRetries: 0
    });
  } catch (error) {
    if ([400, 404, 405, 501].includes(Number(error.status))) {
      logger.warn({ upstream_status: error.status, listings: ids.length }, "Oldscoins: bulk endpoint unavailable; using individual item lookups");
      await mapWithConcurrency(ids, 2, directLookup);
    } else {
      for (const id of ids) result.set(id, { error });
    }
    return result;
  }

  const entries = extractResults(data);
  const wanted = new Set(ids);
  for (const entry of entries) {
    if (!entry || typeof entry !== "object") continue;
    const body = entry.body && typeof entry.body === "object" ? entry.body : entry;
    const id = oldscoinsNormalizeMla(entry.id) || oldscoinsNormalizeMla(body.id);
    if (!wanted.has(id) || result.has(id)) continue;
    const status = Number(entry.status_code ?? entry.code ?? 200);
    if (Number.isFinite(status) && status >= 400) {
      const classification = classifyApiError(status, body);
      result.set(id, {
        error: apiError("Mercado Libre returned a per-listing bulk error.", {
          code: classification.code,
          status,
          retryable: classification.retryable,
          requires_reauthorization: classification.requires_reauthorization,
          endpoint: "/items/bulk"
        })
      });
    } else {
      try {
        result.set(id, oldscoinsValidateItem(body, id));
      } catch (error) {
        result.set(id, { error });
      }
    }
  }

  const missing = ids.filter(id => !result.has(id));
  if (missing.length) {
    logger.warn({ requested: ids.length, missing: missing.length }, "Oldscoins: missing bulk results; querying only the omitted listings individually");
    await mapWithConcurrency(missing, 2, directLookup);
  }
  return result;
}

async function oldscoinsFetchDescription(id) {
  const endpoint = "/items/" + id + "/description";
  const raw = await meliRequest(endpoint, { operation: "oldscoins_listing_description", maxRetries: 0 });
  if (!raw || typeof raw !== "object" || (typeof raw.plain_text !== "string" && typeof raw.text !== "string")) {
    throw apiError("Mercado Libre did not return a description field.", { code: "invalid_description_response", endpoint, status: 502 });
  }
  const plain = typeof raw.plain_text === "string" ? raw.plain_text : "";
  const legacy = typeof raw.text === "string" ? raw.text : "";
  return { text: plain.trim() ? plain : legacy, format: plain.trim() || !legacy ? "plain_text" : "legacy_text", checked_at: nowIso() };
}

async function oldscoinsFetchPrice(id) {
  const endpoint = "/items/" + id + "/sale_price";
  const raw = await meliRequest(endpoint, {
    params: { context: "channel_marketplace" },
    operation: "oldscoins_listing_sale_price",
    maxRetries: 0
  });
  const price = oldscoinsNormalizePrice(raw, "sale_price", nowIso());
  if (!price) {
    throw apiError("Mercado Libre did not return a usable sale price and currency.", { code: "invalid_price_response", endpoint, status: 502 });
  }
  return price;
}

function oldscoinsAttributes(item) {
  if (!Array.isArray(item.attributes)) return [];
  return item.attributes
    .filter(attribute => attribute && typeof attribute === "object")
    .map(attribute => ({
      id: oldscoinsText(attribute.id) || null,
      name: oldscoinsText(attribute.name) || null,
      value_id: firstString(attribute.value_id) || null,
      value_name: firstString(attribute.value_name) || null,
      values: Array.isArray(attribute.values) ? attribute.values
        .filter(value => value && typeof value === "object")
        .map(value => ({ id: firstString(value.id) || null, name: firstString(value.name) || null })) : []
    }));
}

async function oldscoinsBuildResult(reference, base, detail, includePrice) {
  const id = reference.item_id;
  if (base.error) return oldscoinsFailure(reference.publication, id, base.error, "item");

  const item = base.item;
  const errors = [];
  const warnings = [];
  const apiCatalogId = oldscoinsNormalizeMla(item.catalog_product_id);
  const catalogId = apiCatalogId && apiCatalogId !== id ? apiCatalogId : null;
  if (reference.catalog_id_from_url && reference.catalog_id_from_url !== catalogId) {
    warnings.push("The catalog ID in the input URL does not match the catalog association returned by Mercado Libre.");
  }

  const availability = oldscoinsAvailability(item, base.checked_at);
  const variations = Array.isArray(item.variations) ? item.variations.filter(v => v && typeof v === "object") : [];
  if (availability.available === null) warnings.push("Listing availability could not be determined from item status and the quantity reference.");
  if (variations.length) warnings.push("This listing contains variations. Select and verify the exact variation before any purchase.");

  const result = {
    ok: true,
    status: "ok",
    complete: true,
    publication: reference.publication,
    item_id: id,
    site_id: "MLA",
    catalog_id: catalogId,
    catalog_product_id: catalogId,
    catalog_id_from_url: reference.catalog_id_from_url,
    catalog_listing: typeof item.catalog_listing === "boolean" ? item.catalog_listing : null,
    source_url: (oldscoinsMercadoLibreUrl(item.permalink) || { href: reference.source_url }).href,
    seller_id: firstString(item.seller_id) || null,
    listing_status: availability.listing_status,
    availability,
    available_quantity_reference: availability.available_quantity_reference,
    requires_variation_selection: variations.length > 0,
    variation_count: variations.length,
    checked_at: base.checked_at,
    errors,
    warnings
  };

  if (detail) {
    const title = firstString(item.title, item.family_name, item.name);
    const media = oldscoinsImages(item);

    Object.assign(result, {
      title: title || null,
      description: null,
      description_format: null,
      description_checked_at: null,
      description_status: "not_checked",
      images: media.images,
      pictures: media.pictures,
      thumbnail: media.thumbnail,
      image_source: media.image_source,
      category_id: firstString(item.category_id) || null,
      condition: oldscoinsText(item.condition) || null,
      attributes: oldscoinsAttributes(item),
      warranty: oldscoinsText(item.warranty) || null,
      variations: variations.map(v => ({
        id: firstString(v.id) || null,
        attribute_combinations: Array.isArray(v.attribute_combinations) ? v.attribute_combinations.map(a => ({
          id: firstString(a?.id) || null,
          name: firstString(a?.name) || null,
          value_name: firstString(a?.value_name) || null
        })) : [],
        available_quantity_reference: oldscoinsNumber(v.available_quantity)
      })),
      shipping: item.shipping && typeof item.shipping === "object" ? {
        mode: oldscoinsText(item.shipping.mode) || null,
        logistic_type: oldscoinsText(item.shipping.logistic_type) || null,
        free_shipping: typeof item.shipping.free_shipping === "boolean" ? item.shipping.free_shipping : null,
        local_pick_up: typeof item.shipping.local_pick_up === "boolean" ? item.shipping.local_pick_up : null
      } : null
    });

    if (!title) warnings.push("Mercado Libre did not return a listing title.");
    if (media.image_source === "none") warnings.push("Mercado Libre did not return valid image URLs.");
    if (media.image_source === "thumbnail") warnings.push("Only a thumbnail is available; full listing pictures were not returned.");
  }

  async function descriptionTask() {
    try {
      const description = await oldscoinsFetchDescription(id);
      result.description = description.text;
      result.description_format = description.format;
      result.description_checked_at = description.checked_at;
      result.description_status = description.text.trim() ? "ok" : "empty";
      if (result.description_status === "empty") warnings.push("Mercado Libre returned an empty description.");
    } catch (error) {
      const failure = oldscoinsErrorInfo(error, "description");
      result.description_status = failure.code === "resource_not_found" ? "not_found" : "error";
      errors.push(failure);
      warnings.push("The description could not be retrieved.");
    }
  }

  async function priceTask() {
    result.price = null;
    result.cost_ars = null;
    result.price_status = "error";
    result.cost_ars_confirmed = false;
    try {
      result.price = await oldscoinsFetchPrice(id);
      result.price_status = "ok";
    } catch (error) {
      errors.push(oldscoinsErrorInfo(error, "price"));
      const fallback = oldscoinsNormalizePrice(item, "legacy_item_price", base.checked_at);
      if (fallback) {
        result.price = fallback;
        result.price_status = "fallback";
        warnings.push("The current sale-price endpoint failed. Only the legacy item price is available; do not treat it as a confirmed checkout price.");
      } else {
        warnings.push("A usable price could not be retrieved.");
      }
    }
    if (result.price?.currency_id === "ARS") {
      result.cost_ars = result.price.amount;
      result.cost_ars_confirmed = result.price.authoritative_sale_price;
    } else if (result.price) {
      warnings.push("The source currency is not ARS. No automatic currency conversion was applied.");
    }
  }

  const tasks = [];
  if (detail) tasks.push(descriptionTask());
  if (detail || includePrice) tasks.push(priceTask());
  await Promise.all(tasks);

  result.complete = !errors.length
    && availability.available !== null
    && (!detail || Boolean(result.title && result.description_status === "ok" && result.image_source === "pictures"))
    && (!(detail || includePrice) || result.price_status === "ok");

  result.status = result.complete ? "ok" : "partial";
  result.completed_at = nowIso();
  return result;
}

function requireOldscoins(req, res, next) {
  res.set("Cache-Control", "no-store");
  if (!oldscoinsConfig.sharedSecret) {
    return res.status(503).json({ ok: false, error: "oldscoins_secret_missing", message: "Configure OLDSCOINS_SHARED_SECRET on Railway." });
  }

  if (!verifySharedSecret(req, oldscoinsConfig.sharedSecret) || !verifyHmac(req, oldscoinsConfig.sharedSecret)) {
    return res.status(401).json({ ok: false, error: "unauthorized_oldscoins", message: "Invalid Oldscoins credentials or signature." });
  }
  return next();
}

function oldscoinsBatchInput(body, allowSingle = false) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw oldscoinsError("Provide a JSON object with a publication or publications field.", "invalid_payload");
  }
  if (allowSingle && typeof body.publication === "string" && body.publications === undefined) return [body.publication];
  if (!Array.isArray(body.publications) || body.publications.length < 1 || body.publications.length > oldscoinsConfig.maxBatch) {
    throw oldscoinsError("Provide between 1 and " + oldscoinsConfig.maxBatch + " publication references.", "invalid_batch_size");
  }
  return body.publications.map(entry => typeof entry === "string" ? entry : entry && typeof entry.publication === "string" ? entry.publication : null);
}

function oldscoinsSummary(results) {
  return {
    total: results.length,
    ok: results.filter(result => result.status === "ok").length,
    partial: results.filter(result => result.status === "partial").length,
    errors: results.filter(result => !result.ok).length,
    available_indicator: results.filter(result => result.availability?.available === true).length,
    unavailable: results.filter(result => result.availability?.available === false).length,
    availability_unknown: results.filter(result => result.availability?.available == null).length
  };
}

async function oldscoinsResolve(publications, detail, includePrice) {
  const rows = publications.map((publication, index) => {
    try {
      return { index, publication, reference: oldscoinsReference(publication) };
    } catch (error) {
      return { index, publication, error };
    }
  });

  const unique = new Map();
  for (const row of rows) {
    if (row.reference && !unique.has(row.reference.item_id)) unique.set(row.reference.item_id, row.reference);
  }

  const bases = await oldscoinsFetchBaseItems([...unique.keys()]);
  const ids = [...unique.keys()];
  const resolved = await mapWithConcurrency(ids, 2, async id => {
    const ref = unique.get(id);
    const base = bases.get(id) || { error: apiError("No item response was received.", { code: "invalid_item_response", status: 502 }) };
    try {
      return await oldscoinsBuildResult(ref, base, detail, includePrice);
    } catch (error) {
      return oldscoinsFailure(ref.publication, id, error, "item");
    }
  });
  const byId = new Map(ids.map((id, index) => [id, resolved[index]]));

  return rows.map(row => {
    if (row.error) return { index: row.index, ...oldscoinsFailure(row.publication, null, row.error, "reference") };
    const reference = row.reference;
    const result = byId.get(reference.item_id);
    const catalogWarning = "The catalog ID in the input URL does not match the catalog association returned by Mercado Libre.";
    const warnings = result.warnings.filter(warning => warning !== catalogWarning);
    if (result.ok && reference.catalog_id_from_url && reference.catalog_id_from_url !== result.catalog_id) {
      warnings.push(catalogWarning);
    }
    return { ...result, index: row.index, publication: reference.publication, catalog_id_from_url: reference.catalog_id_from_url, warnings };
  });
}

function oldscoinsHandler({ detail, single = false }) {
  return async (req, res) => {
    let publications;
    let includePrice = detail;
    try {
      if (single) {
        if (!req.body || typeof req.body.publication !== "string") throw oldscoinsError("The publication field is required.", "invalid_payload");
        publications = [req.body.publication];
      } else {
        publications = oldscoinsBatchInput(req.body, !detail);
      }
      if (!detail && req.body.include_price !== undefined) {
        if (typeof req.body.include_price !== "boolean") throw oldscoinsError("include_price must be a boolean.", "invalid_payload");
        includePrice = req.body.include_price;
      }
    } catch (error) {
      const info = oldscoinsErrorInfo(error, "reference");
      return res.status(400).json({ ok: false, error: info.code, message: info.message });
    }
    if (oldscoinsInFlight >= oldscoinsConfig.maxConcurrentRequests) {
      res.set("Retry-After", "3");
      return res.status(429).json({ ok: false, error: "oldscoins_busy", message: "Oldscoins is processing other requests. Retry shortly.", retryable: true });
    }

    const requestId = uuidv4();
    const startedAt = Date.now();
    oldscoinsInFlight++;
    res.set("X-Request-Id", requestId);
    logger.info({ request_id: requestId, count: publications.length, operation: detail ? "listing_import" : "availability", include_price: includePrice }, "Oldscoins: request started");

    try {
      const results = await oldscoinsResolve(publications, detail, includePrice);
      const summary = oldscoinsSummary(results);
      const ok = results.some(result => result.ok);
      oldscoinsLastRequest = { request_id: requestId, operation: detail ? "listing_import" : "availability", summary, completed_at: nowIso() };

      for (const result of results) {
        logger.info({
          request_id: requestId,
          index: result.index,
          item_id: result.item_id,
          status: result.status,
          listing_status: result.listing_status || null,
          availability: result.availability.state,
          errors: result.errors.map(error => ({ stage: error.stage, code: error.code, api_http_status: error.api_http_status })),
          price_source: result.price?.source || null,
          description_status: result.description_status || null,
          image_count: Array.isArray(result.images) ? result.images.length : null
        }, "Oldscoins: listing result");
      }

      logger.info({ request_id: requestId, duration_ms: Date.now() - startedAt, ...summary }, "Oldscoins: request finished");
      if (single) {
        const result = results[0];
        const httpStatus = result.ok ? 200 : result.error.http_status;
        if (httpStatus === 429) res.set("Retry-After", "3");
        return res.status(httpStatus).json({ ok: result.ok, request_id: requestId, api_version: oldscoinsApiVersion, result });
      }

      return res.status(200).json({ ok, request_id: requestId, api_version: oldscoinsApiVersion, summary, results });
    } catch (error) {
      logger.error({ request_id: requestId, code: error.code || "unexpected_error", duration_ms: Date.now() - startedAt }, "Oldscoins: request failed");
      const info = oldscoinsErrorInfo(error, "item");
      return res.status(info.http_status).json({ ok: false, request_id: requestId, error: info.code, message: info.message, retryable: info.retryable });
    } finally {
      oldscoinsInFlight--;
    }
  };
}

app.get("/oldscoins/status", requireOldscoins, async (req, res) => {
  try {
    const verification = await verifyMeliApiConnection(false);
    return res.status(verification.ok ? 200 : 503).json({
      ok: verification.ok,
      service: "oldscoins-listing-bridge",
      api_version: oldscoinsApiVersion,
      site_id: "MLA",
      auth_mode: config.meliAuthMode,
      token_present: hasMeliToken(),
      refresh_available: Boolean(meliTokens.refresh_token),
      monitor_api_status: verification.status,
      api_verified: verification.ok,
      global_selling_verified: Boolean(verification.global_selling_verified),
      max_batch: oldscoinsConfig.maxBatch,
      in_flight: oldscoinsInFlight,
      last_request: oldscoinsLastRequest,
      quantity_is_reference: true,
      listing_access: "Verified only when a listing is successfully requested.",
      routes: {
        listing: "POST /oldscoins/listing",
        listings: "POST /oldscoins/listings",
        availability: "POST /oldscoins/availability"
      }
    });
  } catch (error) {
    const info = oldscoinsErrorInfo(error, "item");
    return res.status(info.http_status).json({ ok: false, error: info.code, message: info.message });
  }
});

app.post("/oldscoins/listing", requireOldscoins, oldscoinsHandler({ detail: true, single: true }));
app.post("/oldscoins/listings", requireOldscoins, oldscoinsHandler({ detail: true }));
app.post("/oldscoins/availability", requireOldscoins, oldscoinsHandler({ detail: false }));

logger.info({ enabled: Boolean(oldscoinsConfig.sharedSecret), max_batch: oldscoinsConfig.maxBatch, routes: ["/oldscoins/status", "/oldscoins/listing", "/oldscoins/listings", "/oldscoins/availability"] }, "Oldscoins: listing bridge routes initialized");


app.use((req, res) => {
  res.status(404).json({
    ok: false,
    error: "not_found"
  });
});

app.use((error, req, res, next) => {
  logger.error({ error: error.message }, "Ocurrió un error no controlado en Express");
  res.status(500).json({
    ok: false,
    error: "internal_error"
  });
});

async function startService() {
  try {
    await initializeDatabase();
    if (databaseReady) {
      await loadMeliTokensFromDatabase();
    } else {
      logger.warn({}, "DATABASE_URL no está configurada. Los endpoints legacy seguirán disponibles, pero la cola asíncrona permanecerá deshabilitada.");
    }
  } catch (error) {
    databaseReady = false;
    logger.error({ error: error.message }, "No se pudo inicializar PostgreSQL. Los endpoints legacy seguirán disponibles, pero la cola asíncrona permanecerá deshabilitada.");
  }

  app.listen(config.port, async () => {
    logger.info({
      port: config.port,
      site_id: config.meliSiteId,
      auth_mode: config.meliAuthMode,
      modo: "mercadolibre_api_only_async_jobs",
      database_ready: databaseReady,
      batch_callback_configured: Boolean(config.n8nBatchResultsWebhookUrl),
      credenciales_configuradas: hasMeliCredentials(),
      access_token_presente: hasMeliToken(),
      refresh_token_presente: Boolean(meliTokens.refresh_token),
      concurrencia: config.meliConcurrency,
      concurrencia_productos: config.productConcurrency,
      intervalo_minimo_ms: config.meliMinTimeMs,
      max_intentos_tanda: config.batchMaxAttempts,
      max_intentos_callback: config.callbackMaxAttempts || "sin_limite",
      preflight_obligatorio: config.requireApiPreflight,
      tamano_pagina_catalogo: config.catalogItemsPageSize,
      maximo_paginas_catalogo: config.maxCatalogItemPages,
      cache_resultados_exitosos: config.cacheSuccessfulResults,
      anticipacion_renovacion_ms: config.tokenRefreshLeadMs,
      intervalo_revision_token_ms: config.tokenCheckIntervalMs
    }, "Microservicio iniciado con cola persistente de PostgreSQL");

    const verification = await verifyMeliApiConnection(true);

    if (!verification.ok) {
      logger.warn({
        estado_api: verification.status,
        error_api: verification.error,
        oauth_start_url: `${config.appBaseUrl}/auth/mercadolibre/start`
      }, "El microservicio inició, pero la API de MercadoLibre todavía no está lista");
    }

    setInterval(() => {
      checkAndRefreshMeliToken().catch(error => {
        logger.error({ error: error.message }, "Falló la revisión programada del token de MercadoLibre");
      });
    }, config.tokenCheckIntervalMs).unref();

    setInterval(() => {
      runBatchWorkerCycle().catch(error => {
        logger.error({ error: error.message }, "Falló la ejecución programada del worker de tandas");
      });
    }, config.batchWorkerIntervalMs).unref();

    setInterval(() => {
      runCallbackWorkerCycle().catch(error => {
        logger.error({ error: error.message }, "Falló la ejecución programada del worker de callbacks");
      });
    }, config.callbackWorkerIntervalMs).unref();

    setImmediate(() => runBatchWorkerCycle().catch(() => {}));
    setImmediate(() => runCallbackWorkerCycle().catch(() => {}));
  });
}

startService().catch(error => {
  logger.fatal({ error: error.message }, "Falló el arranque del microservicio");
  process.exit(1);
});
