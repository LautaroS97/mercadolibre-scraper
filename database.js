const { Pool } = require("pg");
const { v4: uuidv4 } = require("uuid");
const crypto = require("crypto");
const { config, logger, GLOBAL_SITE_ID, GLOBAL_SHEET_NAME, GLOBAL_JOB_TYPE, NATIONAL_JOB_TYPE, resolveMarket, assertJobMode, nowIso, apiError } = require("./core");
const jobs = new Map();
let dbPool = null;
let databaseReady = false;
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

async function persistMeliTokens(meliTokens) {
  if (!databaseReady || !dbPool || !meliTokens.access_token) return;
  await dbPool.query(`
    INSERT INTO meli_monitor_state(state_key, state_value, updated_at)
    VALUES ('meli_tokens', $1::jsonb, NOW())
    ON CONFLICT (state_key) DO UPDATE SET state_value = EXCLUDED.state_value, updated_at = NOW()
  `, [JSON.stringify(meliTokens)]);
}

async function loadMeliTokensFromDatabase(meliTokens) {
  if (!databaseReady || !dbPool) return meliTokens;
  const result = await dbPool.query("SELECT state_value FROM meli_monitor_state WHERE state_key = 'meli_tokens'");
  const stored = result.rows[0]?.state_value;
  if (!stored || typeof stored !== "object") return meliTokens;

  return {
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


module.exports = { jobs, publicJob, createEmptyJob, dateToIso, initializeDatabase, saveJob, getPersistentJob, persistMeliTokens, loadMeliTokensFromDatabase, payloadHash, retryDelayMs, ensurePersistentJobForBatch, enqueuePersistentBatch, claimNextBatch, claimNextCallback, refreshJobAggregates, get pool() { return dbPool; }, get ready() { return databaseReady; }, markUnavailable() { databaseReady = false; } };
