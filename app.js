const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const rateLimit = require("express-rate-limit");
const { config, logger, globalSites, GLOBAL_SHEET_NAME, SUPPORTED_JOB_TYPES } = require("./core");
const db = require("./database");
const meli = require("./meli-api");
const monitor = require("./monitor");
const oldscoins = require("./oldscoins");
const diagnostics = require("./diagnostics");
const app = express();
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
app.use(express.urlencoded({extended:false,limit:"8kb"}));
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

meli.registerRoutes(app);
monitor.registerRoutes(app);
oldscoins.registerRoutes(app);
diagnostics.registerRoutes(app);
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
    await db.initializeDatabase();
    if (db.ready) {
      await meli.loadStoredTokens();
    } else {
      logger.warn({}, "DATABASE_URL no está configurada. Los endpoints legacy seguirán disponibles, pero la cola asíncrona permanecerá deshabilitada.");
    }
  } catch (error) {
    db.markUnavailable();
    logger.error({ error: error.message }, "No se pudo inicializar PostgreSQL. Los endpoints legacy seguirán disponibles, pero la cola asíncrona permanecerá deshabilitada.");
  }

  app.listen(config.port, async () => {
    logger.info({
      port: config.port,
      site_id: config.meliSiteId,
      auth_mode: config.meliAuthMode,
      modo: "mercadolibre_api_only_async_jobs",
      database_ready: db.ready,
      batch_callback_configured: Boolean(config.n8nBatchResultsWebhookUrl),
      credenciales_configuradas: meli.hasMeliCredentials(),
      access_token_presente: meli.hasMeliToken(),
      refresh_token_presente: meli.hasRefreshToken(),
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

    const verification = await meli.verifyMeliApiConnection(true);

    if (!verification.ok) {
      logger.warn({
        estado_api: verification.status,
        error_api: verification.error,
        oauth_start_url: `${config.appBaseUrl}/auth/mercadolibre/start`
      }, "El microservicio inició, pero la API de MercadoLibre todavía no está lista");
    }

    setInterval(() => {
      meli.checkAndRefreshMeliToken().catch(error => {
        logger.error({ error: error.message }, "Falló la revisión programada del token de MercadoLibre");
      });
    }, config.tokenCheckIntervalMs).unref();

    setInterval(() => {
      monitor.runBatchWorkerCycle().catch(error => {
        logger.error({ error: error.message }, "Falló la ejecución programada del worker de tandas");
      });
    }, config.batchWorkerIntervalMs).unref();

    setInterval(() => {
      monitor.runCallbackWorkerCycle().catch(error => {
        logger.error({ error: error.message }, "Falló la ejecución programada del worker de callbacks");
      });
    }, config.callbackWorkerIntervalMs).unref();

    setImmediate(() => monitor.runBatchWorkerCycle().catch(() => {}));
    setImmediate(() => monitor.runCallbackWorkerCycle().catch(() => {}));
  });
}


if (require.main === module) startService().catch(error => { logger.fatal({error:error.message},"Falló el arranque del microservicio"); process.exit(1); });
module.exports = {app,startService};
