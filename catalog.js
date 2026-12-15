const { config, logger, GLOBAL_SITE_ID, marketSites, globalSites, resolveMarket, nowIso, normalizeEan, isValidEan, apiError, mapWithConcurrency } = require("./core");
const { meliRequest, hasMeliToken, getTokenGeneration } = require("./meli-api");
const productCache = new Map();
let apiDiagnosticCount = 0;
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
  if (productCache.size >= 5000 && !productCache.has(key)) productCache.delete(productCache.keys().next().value);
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
    endpoint: exactPath,
    operation: "buscar_producto_catalogo_por_identificador",
    errors
  };
}

async function fetchCatalogOffers(catalogProductId) {
  const path = `/products/${catalogProductId}/items`;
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
  return list.find(error => String(error.code || "").startsWith("api_")) || list[0] || null;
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

  const cacheKey = `api-v7:${getTokenGeneration()}:${siteId}:ean:${ean}`;
  const cached = cacheGet(cacheKey);

  if (cached) {
    return {
      ...cached,
      row_number: row.row_number,
      served_at: nowIso(),
      cache_hit: true,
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

    if (catalogResult.errors.length) {
      const incomplete = firstCriticalApiError(catalogResult.errors);
      result.status = "partial_ok";
      result.warning = "Some catalog offer pages failed; the returned price is the lowest observed, not a verified complete minimum.";
      result.api_http_status = incomplete?.status || null;
      result.api_endpoint = incomplete?.endpoint || offersEndpoint;
      result.api_error_code = incomplete?.code || "api_error";
      result.retryable = Boolean(incomplete?.retryable);
      result.requires_reauthorization = Boolean(incomplete?.requires_reauthorization);
    } else if (config.cacheSuccessfulResults) {
      cacheSet(cacheKey, result);
    }
    return result;
  }

  const critical = firstCriticalApiError(accumulatedErrors);

  if (critical) {
    return resultError(row, ean, critical.code || "api_error", critical.message, {
      catalog_product_id: catalogProductId,
      item_id: firstItem?.item_id || null,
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

  return buildCatalogOnlyResult(row, ean, {
    catalog_product_id: catalogProductId,
    item_id: null,
    source: "catalog_products_api",
    api_endpoint: offersEndpoint
  });
}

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
    const cacheKey = `cbt-by-marketplace-item:${getTokenGeneration()}:${itemId}`;
    const cached = cacheGet(cacheKey);
    if (cached !== null) {
      const cachedCbt = normalizeCbtItemId(cached.cbt);
      if (cachedCbt) return {value:cachedCbt.slice(3),source:"cbt_item",item_id:cachedCbt};
      continue;
    }

    try {
      const details = await meliRequest(`/marketplace/items/${itemId}`, {
        operation: "obtener_cbt_de_publicacion",
        maxRetries: 0
      });
      const cbt = normalizeCbtItemId(details?.cbt_item_id);
      cacheSet(cacheKey, { cbt });
      if (cbt) return {value:cbt.slice(3),source:"cbt_item",item_id:cbt};
    } catch (error) {
      const status = Number(error.status || 0);
      if ([400, 403, 404].includes(status)) cacheSet(cacheKey, { cbt: "" });
      logger.warn({ item_id: itemId, estado_http: status || null, codigo: error.code || "api_error" },
        "No se obtuvo CBT; se utilizará MLA Catalog si está disponible");
      if ([401, 429].includes(status)) break;
    }
  }

  return {value:fallbackCatalogDigits,source:fallbackCatalogDigits ? "mla_catalog" : null,item_id:null};
}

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
    cbt_source: null,
    cbt_item_id: null,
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
    cbt: cbt.value,
    cbt_source: cbt.source,
    cbt_item_id: cbt.item_id,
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


function strictId(value,type="item") {
  const id = String(value || "").trim().toUpperCase();
  const patterns = {item:/^(MLA|MLB|MLM|MLC|MCO|MPE|MLU)\d{5,15}$/,catalog:/^(MLA|MLB|MLM|MLC|MCO|MPE|MLU)\d{5,15}$/,user_product:/^(MLAU|MLBU|MLMU|MLCU|MCOU|MPEU|MLUU)\d{5,15}$/,cbt:/^CBT\d{5,15}$/};
  if (!patterns[type]?.test(id)) throw apiError("Invalid "+type+" identifier",{code:"invalid_identifier",status:400});
  return id;
}
async function searchCatalog({site_id="MLA",product_identifier,q,domain_id,limit=5}={}) {
  if (!marketSites[site_id]) throw apiError("Unsupported site",{code:"invalid_site_id",status:400});
  if (!product_identifier && !q) throw apiError("Missing search input",{code:"invalid_search",status:400});
  const params = {site_id,status:"active",limit:Math.min(20,Math.max(1,Number(limit)||5))};
  if (product_identifier) params.product_identifier = String(product_identifier);
  else params.q = String(q).trim().slice(0,250);
  if (domain_id) params.domain_id = String(domain_id).slice(0,80);
  return meliRequest("/products/search",{params,operation:"catalog_search",maxRetries:0});
}
function getCatalogProduct(id) { return meliRequest("/products/"+strictId(id,"catalog"),{operation:"catalog_detail",maxRetries:0}); }
function getUserProduct(id) { return meliRequest("/user-products/"+strictId(id,"user_product"),{operation:"user_product_detail",maxRetries:0}); }
function getListing(id, options={}) {return meliRequest("/items/"+strictId(id),{operation:options.operation||"listing_detail",maxRetries:0});}
function getListingDescription(id,options={}) {return meliRequest("/items/"+strictId(id)+"/description",{operation:options.operation||"listing_description",maxRetries:0});}
function getListingPrice(id,options={}) {return meliRequest("/items/"+strictId(id)+"/sale_price",{params:{context:"channel_marketplace"},operation:options.operation||"listing_sale_price",maxRetries:0});}
function getBulkListings(ids,options={}) {
  if (!Array.isArray(ids) || !ids.length || ids.length>20) throw apiError("Invalid list of item IDs",{code:"invalid_identifiers",status:400});
  return meliRequest("/items/bulk",{params:{ids:ids.map(id=>strictId(id)).join(",")},operation:options.operation||"listing_bulk",maxRetries:0});
}
function getCatalogOffersPage(id,limit=5) {return meliRequest("/products/"+strictId(id,"catalog")+"/items",{params:{limit:Math.max(1,Math.min(50,Number(limit)||5)),offset:0},operation:"catalog_offers_sample",maxRetries:0});}
function getMarketplaceItem(id) { const safe=/^CBT/.test(String(id))?strictId(id,"cbt"):strictId(id);return meliRequest("/marketplace/items/"+safe,{operation:"marketplace_item",maxRetries:0}); }
function catalogWinner(raw) {
  const winner=raw?.buy_box_winner;
  if (!winner || typeof winner!=="object") return null;
  const itemId=normalizeItemId(winner.item_id);
  const amount=firstNumber(winner.price,winner.price?.amount);
  const currency=normalizeCurrency(winner.currency_id || winner.price?.currency_id);
  if (!itemId || !Number.isFinite(amount) || amount<=0 || !currency) return null;
  return {item_id:itemId,price:amount,currency_id:currency,source:"catalog_buy_box",is_minimum:false,purchase_guaranteed:false};
}

module.exports = { extractResults, firstString, firstNumber, normalizeCatalogId, normalizeItemId, normalizeCbtItemId, normalizeCatalogProduct, normalizeCatalogOffer, searchProductsByEan, fetchCatalogOffers, resolveProduct, resolveGlobalProduct, globalFailureResult, resultError, strictId, searchCatalog, getCatalogProduct, getUserProduct, getListing, getListingDescription, getListingPrice, getBulkListings, getCatalogOffersPage, getMarketplaceItem, catalogWinner };
