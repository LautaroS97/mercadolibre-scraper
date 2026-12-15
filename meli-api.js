const axios = require("axios");
const Bottleneck = require("bottleneck");
const crypto = require("crypto");
const db = require("./database");
const { config, logger, marketSites, nowIso, sleep, classifyApiError, apiError, verifySharedSecret, verifyHmac, requireAdmin } = require("./core");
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
let lastTokenRefreshWarningAt = 0;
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

async function exchangeMeliToken(payload) {
  logger.info({ grant_type: payload.grant_type }, "Comienza el intercambio de credenciales OAuth con MercadoLibre");

  const response = await http.post(
    "https://api.mercadolibre.com/oauth/token",
    new URLSearchParams(payload).toString(),
    {
      maxRedirects: 0,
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

  tokenGeneration += 1;
  await db.persistMeliTokens(meliTokens);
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

  if (tokenExpired() || (tokenWillExpireSoon() && meliTokens.refresh_token)) {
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
  if (typeof path !== "string" || !/^\/[a-zA-Z0-9_/-]+$/.test(path) || path.startsWith("//") || path.includes("..")) throw apiError("Invalid API path", {code:"invalid_api_path",status:400});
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
      headers,
      maxRedirects: 0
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

      if (response.status === 401 && auth && options.refreshOn401 !== false && hasMeliCredentials() && meliTokens.refresh_token && attempt === 1) {
        logger.warn({
          operacion: operation,
          endpoint: path
        }, "La API respondió 401 y se intentará renovar el token");
        if (headers.Authorization === `Bearer ${meliTokens.access_token}`) await refreshMeliToken();
        headers.Authorization = `Bearer ${meliTokens.access_token}`;
        continue;
      }

      if (response.status >= 500 && attempt <= maxRetries) { await sleep(1000 * attempt); continue; }

      if (response.status === 429 && attempt <= maxRetries) {
        const rawRetry = response.headers["retry-after"];
        const numericRetry = Number(rawRetry);
        const retryAfter = rawRetry && Number.isFinite(numericRetry) ? numericRetry : rawRetry && Number.isFinite(Date.parse(rawRetry)) ? Math.max(0,(Date.parse(rawRetry)-Date.now())/1000) : 2;
        logger.warn({
          operacion: operation,
          endpoint: path,
          estado_http: response.status,
          espera_segundos: retryAfter,
          intento: attempt
        }, "La API de MercadoLibre aplicó un límite de solicitudes");
        if (retryAfter <= 30) { await sleep(Math.max(1, retryAfter) * 1000); continue; }
      }

      if (response.status < 200 || response.status >= 300) {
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
          upstream_status: response.status,
          endpoint: path,
          operation,
          data: response.data,
          retryable: classified.retryable,
          requires_reauthorization: classified.requires_reauthorization
        });
      }

      return options.withResponse ? {http_status:response.status, data:response.data} : response.data;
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


let tokenGeneration = 0;
async function loadStoredTokens() {
  meliTokens = await db.loadMeliTokensFromDatabase(meliTokens);
  tokenGeneration += 1;
}
function getTokenGeneration() { return tokenGeneration; }
function hasRefreshToken() { return Boolean(meliTokens.refresh_token); }
function getTokenMetadata() {
  return {expires_at: meliTokens.expires_at || null, user_id: meliTokens.user_id || null, has_refresh_token:hasRefreshToken(), expired:tokenExpired()};
}
function getVerification() { return {...apiVerificationCache}; }
function registerRoutes(app) {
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
      database_ready: db.ready,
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

  function oauthStart(req, res) {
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

    for (const [key, value] of authStates) if (Date.now()-value.created_at > 600000) authStates.delete(key);
    if (authStates.size >= 100) return res.status(429).send("Too many OAuth requests. Try again later.");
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
  }
  app.get("/auth/mercadolibre/start", (req,res) => {
    res.set("Cache-Control","no-store");
    const allowed = [process.env.OLDSCOINS_SHARED_SECRET,config.wpSharedSecret,config.n8nSharedSecret].filter(Boolean);
    if (!allowed.length) return res.status(503).send("Configure an existing shared secret before starting OAuth.");
    if (allowed.some(secret => verifySharedSecret(req,secret) && verifyHmac(req,secret))) return oauthStart(req,res);
    return res.send('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Connect Mercado Libre</title></head><body><h1>Connect Mercado Libre</h1><form method="post"><label>Existing shared secret <input name="secret" type="password" required autocomplete="off"></label><button type="submit">Connect</button></form></body></html>');
  });
  app.post("/auth/mercadolibre/start",(req,res) => {
    res.set("Cache-Control","no-store");
    const supplied = typeof req.body?.secret === "string" ? req.body.secret : "";
    if (!supplied || supplied.length > 4096) return res.status(401).send("Unauthorized");
    const allowed = [process.env.OLDSCOINS_SHARED_SECRET,config.wpSharedSecret,config.n8nSharedSecret].filter(Boolean);
    const pseudo = {header:name => name === "x-app-secret" ? supplied : ""};
    if (!allowed.some(secret => verifySharedSecret(pseudo,secret))) return res.status(401).send("Unauthorized");
    return oauthStart(req,res);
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
}

module.exports = { http, meliRequest, hasMeliCredentials, hasMeliToken, hasRefreshToken, getTokenGeneration, getTokenMetadata, getVerification, verifyMeliApiConnection, checkAndRefreshMeliToken, loadStoredTokens, registerRoutes };
