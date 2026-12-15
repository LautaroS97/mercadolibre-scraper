const { z } = require("zod");
const db = require("./database");
const { config, logger, GLOBAL_SITE_ID, GLOBAL_SHEET_NAME, GLOBAL_JOB_TYPE, NATIONAL_JOB_TYPE, SUPPORTED_JOB_TYPES, resolveMarket, assertJobMode, nowIso, normalizeEan, safeJobId, isGoogleSheetUrl, requireWp, requireN8n, apiError, mapWithConcurrency } = require("./core");
const { jobs, publicJob, createEmptyJob, dateToIso, saveJob, getPersistentJob, retryDelayMs, enqueuePersistentBatch, claimNextBatch, claimNextCallback, refreshJobAggregates } = require("./database");
const { http, verifyMeliApiConnection } = require("./meli-api");
const { resolveProduct, resolveGlobalProduct, globalFailureResult, resultError } = require("./catalog");
let batchWorkerRunning = false;
let callbackWorkerRunning = false;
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

function startBatchLeaseHeartbeat(batchId) {
  const intervalMs = Math.max(15000, Math.floor(config.batchLeaseMs / 3));
  const timer = setInterval(() => {
    db.pool.query(`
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

    await db.pool.query(`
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

    await db.pool.query(`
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

    await db.pool.query(`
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

    await db.pool.query(`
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

async function runBatchWorkerCycle() {
  if (!db.ready || batchWorkerRunning) return;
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
  if (!db.ready || callbackWorkerRunning) return;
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

function registerRoutes(app) {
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

    return res.status(["ok", "partial_ok"].includes(result.status) ? 200 : (result.api_http_status >= 400 && result.api_http_status < 600 ? result.api_http_status : 404)).json({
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
}

module.exports = { registerRoutes, runBatchWorkerCycle, runCallbackWorkerCycle, countBatchResults };
