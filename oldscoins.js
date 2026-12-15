const { config, logger, nowIso, apiError, classifyApiError, verifySharedSecret, verifyHmac, mapWithConcurrency } = require("./core");
const { v4: uuidv4 } = require("uuid");
const { hasMeliToken, hasRefreshToken, verifyMeliApiConnection } = require("./meli-api");
const { extractResults, firstString, getListing, getListingDescription, getListingPrice, getBulkListings } = require("./catalog");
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
  const raw = await getListing(id, {operation:"oldscoins_listing_item"});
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
    data = await getBulkListings(ids, {operation:"oldscoins_listing_bulk"});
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
  const raw = await getListingDescription(id,{operation:"oldscoins_listing_description"});
  if (!raw || typeof raw !== "object" || (typeof raw.plain_text !== "string" && typeof raw.text !== "string")) {
    throw apiError("Mercado Libre did not return a description field.", { code: "invalid_description_response", endpoint, status: 502 });
  }
  const plain = typeof raw.plain_text === "string" ? raw.plain_text : "";
  const legacy = typeof raw.text === "string" ? raw.text : "";
  return { text: plain.trim() ? plain : legacy, format: plain.trim() || !legacy ? "plain_text" : "legacy_text", checked_at: nowIso() };
}

async function oldscoinsFetchPrice(id) {
  const endpoint = "/items/" + id + "/sale_price";
  const raw = await getListingPrice(id,{operation:"oldscoins_listing_sale_price"});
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

function registerRoutes(app) {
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
        refresh_available: hasRefreshToken(),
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
}

module.exports = { registerRoutes, oldscoinsReference, oldscoinsResolve, oldscoinsAvailability, requireOldscoins };
