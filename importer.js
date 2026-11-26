// Product importer: paste any product URL → extract title, images, price, variants.
// Strategy (first match wins per field, later sources fill gaps):
//   1. Shopify  — <url>.js JSON endpoint (exact variants/options)
//   2. JSON-LD  — schema.org Product / ProductGroup (most stores, Amazon/Flipkart partially)
//   3. __NEXT_DATA__ — Next.js page state (Meesho and many D2C sites)
//   4. OpenGraph / meta tags — last-resort title/image/price
const dns = require("dns").promises;
const net = require("net");

const UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36";

const COLOR_WORDS = /^(colou?r|shade|colour family)$/i;
const SIZE_WORDS = /^(size|sizes|fit|waist|length|shoe size|ring size)$/i;

/* ---------------- SSRF guard: only public http(s) hosts ---------------- */
function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return (
      a === 10 || a === 127 || a === 0 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    );
  }
  const v = ip.toLowerCase();
  return v === "::1" || v.startsWith("fc") || v.startsWith("fd") || v.startsWith("fe80") || v.startsWith("::ffff:127.");
}

async function assertPublicUrl(raw) {
  let u;
  try { u = new URL(raw); } catch { throw new Error("That doesn't look like a valid link"); }
  if (!/^https?:$/.test(u.protocol)) throw new Error("Only http/https links are supported");
  const { address } = await dns.lookup(u.hostname);
  if (isPrivateIp(address)) throw new Error("That host is not allowed");
  return u;
}

async function fetchText(url, accept = "text/html,application/xhtml+xml") {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 12000);
  try {
    const res = await fetch(url, {
      headers: { "User-Agent": UA, Accept: accept, "Accept-Language": "en-IN,en;q=0.9" },
      redirect: "follow",
      signal: ctrl.signal,
    });
    const body = await res.text();
    return { ok: res.ok, status: res.status, body, finalUrl: res.url };
  } finally {
    clearTimeout(t);
  }
}

/* ---------------- helpers ---------------- */
const decode = (s = "") =>
  String(s)
    .replace(/&amp;/g, "&").replace(/&quot;/g, '"').replace(/&#39;|&#x27;/g, "'")
    .replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&nbsp;/g, " ")
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))
    .trim();

const stripHtml = (s = "") => decode(String(s).replace(/<br\s*\/?>/gi, "\n").replace(/<[^>]+>/g, " ")).replace(/[ \t]+/g, " ").replace(/\n\s*\n+/g, "\n").trim();

const toNum = (v) => {
  if (v == null) return null;
  if (typeof v === "number") return isFinite(v) ? v : null;
  const n = parseFloat(String(v).replace(/[^0-9.]/g, ""));
  return isFinite(n) && n > 0 ? n : null;
};

const uniq = (arr) => [...new Set(arr.filter(Boolean).map((x) => String(x).trim()).filter(Boolean))];

const absUrl = (src, base) => {
  if (!src) return null;
  try { return new URL(String(src).startsWith("//") ? "https:" + src : src, base).href; } catch { return null; }
};

function meta(html, key) {
  const re = new RegExp(
    `<meta[^>]+(?:property|name|itemprop)=["']${key}["'][^>]*content=["']([^"']*)["'][^>]*>|<meta[^>]+content=["']([^"']*)["'][^>]*(?:property|name|itemprop)=["']${key}["'][^>]*>`,
    "i"
  );
  const m = html.match(re);
  return m ? decode(m[1] ?? m[2]) : null;
}

function platformOf(host) {
  const h = host.replace(/^www\./, "");
  if (h.includes("meesho")) return "Meesho";
  if (h.includes("amazon")) return "Amazon";
  if (h.includes("flipkart")) return "Flipkart";
  if (h.includes("myntra")) return "Myntra";
  if (h.includes("ajio")) return "AJIO";
  if (h.includes("aliexpress")) return "AliExpress";
  if (h.includes("indiamart")) return "IndiaMART";
  return h;
}

function emptyResult(url) {
  return { title: "", description: "", images: [], price: null, mrp: null, currency: "INR", colors: [], sizes: [], brand: "", sourceUrl: url, sourcePlatform: "", extractedFrom: [] };
}

function merge(target, src, label) {
  if (!src) return;
  let used = false;
  for (const k of ["title", "description", "brand"]) {
    if (!target[k] && src[k]) { target[k] = src[k]; used = true; }
  }
  for (const k of ["price", "mrp"]) {
    if (target[k] == null && src[k] != null) { target[k] = src[k]; used = true; }
  }
  for (const k of ["images", "colors", "sizes"]) {
    if (src[k]?.length) {
      const before = target[k].length;
      target[k] = uniq([...target[k], ...src[k]]);
      if (target[k].length > before) used = true;
    }
  }
  if (src.currency && target.currency === "INR" && src.currency !== "INR") target.currency = src.currency;
  if (used) target.extractedFrom.push(label);
}

/* ---------------- 1. Shopify ---------------- */
async function tryShopify(u) {
  const m = u.pathname.match(/\/products\/([^/?#]+)/);
  if (!m) return null;
  try {
    const { ok, body } = await fetchText(`${u.origin}/products/${m[1]}.js`, "application/json");
    if (!ok) return null;
    const p = JSON.parse(body);
    const out = { title: p.title, description: stripHtml(p.description), brand: p.vendor, images: (p.images || []).map((i) => absUrl(i, u.href)), colors: [], sizes: [] };
    (p.options || []).forEach((opt, idx) => {
      const name = typeof opt === "string" ? opt : opt.name;
      const values = typeof opt === "string" ? uniq((p.variants || []).map((v) => v[`option${idx + 1}`])) : opt.values;
      if (COLOR_WORDS.test(name)) out.colors = values;
      else if (SIZE_WORDS.test(name)) out.sizes = values;
    });
    // Shopify .js prices are in minor units (paise/cents)
    const v = (p.variants || [])[0];
    out.price = v ? v.price / 100 : p.price / 100;
    out.mrp = v?.compare_at_price ? v.compare_at_price / 100 : null;
    return out;
  } catch {
    return null;
  }
}

/* ---------------- 2. JSON-LD ---------------- */
function collectLd(node, acc) {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) return node.forEach((n) => collectLd(n, acc));
  const type = [].concat(node["@type"] || []).map(String);
  if (type.some((t) => /^(Product|ProductGroup|IndividualProduct)$/i.test(t))) acc.push(node);
  if (node["@graph"]) collectLd(node["@graph"], acc);
}

function fromJsonLd(html, base) {
  const blocks = [...html.matchAll(/<script[^>]+type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)];
  const products = [];
  for (const b of blocks) {
    try { collectLd(JSON.parse(b[1].trim()), products); } catch { /* ignore malformed */ }
  }
  if (!products.length) return null;

  const out = { images: [], colors: [], sizes: [] };
  for (const p of products) {
    out.title ||= decode(p.name || "");
    out.description ||= stripHtml(p.description || "");
    out.brand ||= decode(typeof p.brand === "string" ? p.brand : p.brand?.name || "");
    const imgs = [].concat(p.image || []).map((i) => (typeof i === "string" ? i : i?.url || i?.contentUrl));
    out.images.push(...imgs.map((i) => absUrl(i, base)));
    if (p.color) out.colors.push(...String(p.color).split(/[,/]/));
    if (p.size) out.sizes.push(...[].concat(p.size).map((s) => (typeof s === "string" ? s : s?.name)));

    const variants = [].concat(p.hasVariant || []);
    for (const v of variants) {
      if (v.color) out.colors.push(v.color);
      if (v.size) out.sizes.push(typeof v.size === "string" ? v.size : v.size?.name);
      const vi = [].concat(v.image || []).map((i) => (typeof i === "string" ? i : i?.url));
      out.images.push(...vi.map((i) => absUrl(i, base)));
    }

    const offers = [].concat(p.offers || [], ...variants.map((v) => v.offers || []));
    for (const o of offers) {
      const price = toNum(o.price ?? o.lowPrice);
      if (price && out.price == null) out.price = price;
      if (o.priceCurrency) out.currency ||= o.priceCurrency;
      const high = toNum(o.highPrice);
      if (high && high > (out.price || 0)) out.mrp ||= high;
    }
  }
  out.colors = uniq(out.colors);
  out.sizes = uniq(out.sizes);
  return out;
}

/* ---------------- 3. __NEXT_DATA__ (Meesho & Next.js stores) ---------------- */
function walk(obj, fn, depth = 0, seen = new Set()) {
  if (!obj || typeof obj !== "object" || depth > 14 || seen.has(obj)) return;
  seen.add(obj);
  fn(obj);
  for (const k of Object.keys(obj)) walk(obj[k], fn, depth + 1, seen);
}

function fromNextData(html, base) {
  const m = html.match(/<script[^>]+id=["']__NEXT_DATA__["'][^>]*>([\s\S]*?)<\/script>/i);
  if (!m) return null;
  let data;
  try { data = JSON.parse(m[1]); } catch { return null; }

  // Find the "richest" object that looks like a product: has a name + price-ish + images-ish.
  let best = null, bestScore = 0;
  walk(data, (o) => {
    const name = o.name || o.title || o.product_name;
    if (typeof name !== "string" || name.length < 4) return;
    let score = 1;
    const priceKey = ["price", "min_product_price", "selling_price", "final_price", "discounted_price", "sale_price"].find((k) => toNum(o[k]));
    if (priceKey) score += 3;
    if (Array.isArray(o.images) || Array.isArray(o.product_images) || o.image) score += 2;
    if (o.description || o.full_details || o.product_details) score += 1;
    if (Array.isArray(o.variations) || Array.isArray(o.variants) || Array.isArray(o.suppliers)) score += 1;
    if (score > bestScore) { bestScore = score; best = o; }
  });
  if (!best || bestScore < 4) return null;

  const o = best;
  const out = { images: [], colors: [], sizes: [] };
  out.title = decode(o.name || o.title || o.product_name);
  out.description = stripHtml(o.description || o.full_details || o.product_details || "");
  out.price = toNum(o.min_product_price ?? o.selling_price ?? o.final_price ?? o.discounted_price ?? o.sale_price ?? o.price);
  out.mrp = toNum(o.original_price ?? o.mrp ?? o.mrp_price ?? o.compare_at_price);
  const imgs = [].concat(o.images || [], o.product_images || [], o.image || []);
  out.images = imgs.map((i) => absUrl(typeof i === "string" ? i : i?.url || i?.src || i?.image_url, base));

  // Variations: Meesho uses `variations: [{name:"M"}, ...]`, others use variants with option names
  const vars = [].concat(o.variations || [], o.variants || []);
  for (const v of vars) {
    if (typeof v === "string") { out.sizes.push(v); continue; }
    if (v.color || v.colour) out.colors.push(v.color || v.colour);
    if (v.size) out.sizes.push(v.size);
    else if (v.name && !v.color) out.sizes.push(v.name);
  }
  // Meesho-style key/value attribute lists
  walk(o, (x) => {
    const label = x.name || x.display_name || x.key;
    const val = x.value ?? x.values;
    if (typeof label !== "string" || val == null) return;
    const vals = [].concat(val).map((y) => (typeof y === "string" ? y : y?.name || y?.value)).filter(Boolean);
    if (COLOR_WORDS.test(label)) out.colors.push(...vals);
    if (SIZE_WORDS.test(label)) out.sizes.push(...vals);
  });

  out.colors = uniq(out.colors).slice(0, 20);
  out.sizes = uniq(out.sizes).slice(0, 20);
  return out;
}

/* ---------------- 4. OpenGraph / meta ---------------- */
function fromMeta(html, base) {
  const titleTag = (html.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1];
  const out = {
    title: meta(html, "og:title") || meta(html, "twitter:title") || decode(titleTag || ""),
    description: meta(html, "og:description") || meta(html, "description") || "",
    images: [],
    colors: [],
    sizes: [],
    price: toNum(meta(html, "product:price:amount") || meta(html, "og:price:amount") || meta(html, "price")),
    currency: meta(html, "product:price:currency") || meta(html, "og:price:currency") || undefined,
  };
  const ogImgs = [...html.matchAll(/<meta[^>]+(?:property|name)=["'](?:og:image(?::secure_url)?|twitter:image)["'][^>]*content=["']([^"']+)["']/gi)].map((x) => absUrl(decode(x[1]), base));
  out.images = uniq(ogImgs);
  // Amazon fallbacks
  const amzTitle = (html.match(/id=["']productTitle["'][^>]*>([\s\S]*?)<\/span>/i) || [])[1];
  if (amzTitle) out.title = stripHtml(amzTitle);
  const amzImg = (html.match(/"hiRes":"(https:[^"]+)"/g) || []).map((s) => s.slice(9, -1));
  out.images.push(...amzImg);
  if (!out.price) {
    const amzPrice = (html.match(/class=["']a-price-whole["'][^>]*>([\d,]+)/i) || [])[1];
    out.price = toNum(amzPrice);
  }
  return out;
}

/* ---------------- main ---------------- */
function parseHtml(result, html, base) {
  merge(result, fromJsonLd(html, base), "json-ld");
  merge(result, fromNextData(html, base), "next-data");
  merge(result, fromMeta(html, base), "meta");
}

/**
 * @param rawUrl  product page link
 * @param opts.html    page HTML captured in the admin's own browser (bookmarklet) — used
 *                     instead of a server fetch, which sites like Meesho/Amazon block.
 * @param opts.images  large image URLs seen on that page (bookmarklet extra)
 */
async function importFromUrl(rawUrl, opts = {}) {
  const fromBrowser = typeof opts.html === "string" && opts.html.length > 0;
  // Browser-captured pages are never fetched by us, so only a syntax check is needed.
  let u;
  if (fromBrowser) {
    try { u = new URL(String(rawUrl || "").trim()); } catch { throw new Error("That doesn't look like a valid link"); }
  } else {
    u = await assertPublicUrl(String(rawUrl || "").trim());
  }
  const result = emptyResult(u.href);
  result.sourcePlatform = platformOf(u.hostname);

  let page = { ok: true, status: 200, body: "" };
  if (fromBrowser) {
    // Structured data first, then what's visible on the page (the h1 is a better title
    // than the shortened <title> tag), and meta tags only as the last resort.
    merge(result, fromJsonLd(opts.html, u.href), "json-ld");
    merge(result, fromNextData(opts.html, u.href), "next-data");
    // Visible-page fallbacks the bookmarklet reads from the DOM (h1 + first ₹ amounts)
    merge(result, {
      title: typeof opts.h1 === "string" ? stripHtml(opts.h1).slice(0, 200) : "",
      price: toNum(opts.price),
      mrp: toNum(opts.mrp) > toNum(opts.price) ? toNum(opts.mrp) : null,
      images: Array.isArray(opts.images) ? opts.images.slice(0, 12).map((i) => absUrl(i, u.href)) : [],
      colors: [],
      sizes: Array.isArray(opts.sizes) ? opts.sizes.filter((s) => typeof s === "string").map((s) => s.trim().slice(0, 20)).slice(0, 15) : [],
    }, "page-text");
    merge(result, fromMeta(opts.html, u.href), "meta");
    result.extractedFrom.push("browser");
  } else {
    merge(result, await tryShopify(u), "shopify");
    page = await fetchText(u.href);
    if (page.ok || page.body.length > 2000) parseHtml(result, page.body, page.finalUrl || u.href);
    // Captcha / bot-wall pages ("Amazon.in", "Access Denied") carry no product data
    if (/^(amazon(\.in)?|flipkart|access denied|robot check|just a moment\.*)$/i.test(result.title.trim())) {
      result.title = "";
      page.ok = false;
      page.status = page.status === 200 ? "bot-check" : page.status;
    }
  }

  // Clean title noise like " | Meesho" / " : Amazon.in"
  result.title = result.title.replace(/\s*[|:–-]\s*(Buy Online.*|Meesho|Amazon\.in.*|Flipkart\.com.*|Myntra.*)$/i, "").trim();
  result.images = result.images.filter((i) => /^https?:\/\//.test(i) && !/\.svg(\?|$)/i.test(i)).slice(0, 8);
  result.description = result.description.slice(0, 3000);

  const blocked = !result.title && (!page.ok || fromBrowser);
  if (blocked) {
    const err = new Error(
      fromBrowser
        ? "Couldn't find product details on that page. Fill them in manually."
        : `${result.sourcePlatform} blocks automatic fetching (${page.status}). Use the "Import to store" bookmark on the product page, or fill the details manually.`
    );
    err.blocked = !fromBrowser;
    err.partial = result;
    throw err;
  }
  result.complete = Boolean(result.title && result.price && result.images.length);
  return result;
}

module.exports = { importFromUrl, _internal: { fromJsonLd, fromNextData, fromMeta } };
