// Telegram admin bot.
//
//  • Share a product (link, or photos + caption shared from the Meesho app) → draft →
//    pick a margin with one tap → Publish. Photos are copied to Cloudinary.
//  • Orders, products, settings, customers and stats — all from the chat.
//  • New / cancelled orders are pushed to the admin chats instantly.
//
// Telegram pushes updates to POST /api/telegram/webhook (serverless-friendly). The admin
// pastes the bot token in the admin panel and taps "Connect" — that registers the webhook,
// so there's nothing to configure by hand. Only chats in the allow-list can use the bot,
// and every update must carry the secret we gave Telegram.
const crypto = require("crypto");
const mongoose = require("mongoose");

const TgStateSchema = new mongoose.Schema({
  chatId: { type: String, unique: true },
  draft: { type: Object, default: null },
  draftMsgId: Number,
  awaiting: { type: Object, default: null },
}, { timestamps: true, minimize: false });
const TgState = mongoose.models.TgState || mongoose.model("TgState", TgStateSchema);

// Telegram retries slow webhooks — remember update ids for 2 days so nothing runs twice
const TgUpdateSchema = new mongoose.Schema({ updateId: { type: Number, unique: true }, at: { type: Date, default: Date.now, expires: 60 * 60 * 48 } });
const TgUpdate = mongoose.models.TgUpdate || mongoose.model("TgUpdate", TgUpdateSchema);

// ---- Built-in bot (connects itself on the production backend after every deploy) ----
// Env vars override these: TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_IDS, TELEGRAM_WEBHOOK_HOST
const BUILTIN_TOKEN = process.env.TELEGRAM_BOT_TOKEN || "9193501501:AAGLETNomfWT3v2XrAc3wYq3lxcYe4_IHTE";
const BUILTIN_CHAT_IDS = String(process.env.TELEGRAM_CHAT_IDS || "7994450727").split(/[\s,]+/).filter((x) => /^-?\d{4,}$/.test(x));
const WEBHOOK_HOST = process.env.TELEGRAM_WEBHOOK_HOST || "kara-8bl6.vercel.app";

const BLOCKING_HOSTS = /(^|\.)(meesho|amazon|amzn|flipkart|myntra|ajio)\./i;
const PAGE = 8;
const h = (s = "") => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const money = (n) => "₹" + Math.round(Number(n) || 0).toLocaleString("en-IN");
const cut = (s = "", n = 40) => (String(s).length > n ? String(s).slice(0, n - 1) + "…" : String(s));
const num = (s) => { const v = Number(String(s ?? "").replace(/[^\d.]/g, "")); return isFinite(v) && v > 0 ? v : null; };

/* ------------------------------------------------------------ Telegram API */
async function tg(token, method, payload = {}) {
  const r = await fetch(`https://api.telegram.org/bot${token}/${method}`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
  });
  const j = await r.json().catch(() => ({ ok: false, description: `HTTP ${r.status}` }));
  if (!j.ok) throw Object.assign(new Error(j.description || "Telegram error"), { tg: true });
  return j.result;
}

const kb = (rows) => ({
  inline_keyboard: rows.filter((r) => r && r.length).map((r) => r.filter(Boolean).map(([text, data]) =>
    /^https?:\/\//.test(data) ? { text, url: data } : { text, callback_data: data })),
});

/* ----------------------------------------------------- shared-text parsing */
// Understands what the Meesho app (and most shops) put in a share: name, ₹ prices, MRP, sizes, link.
function parseShared(text = "") {
  const out = {};
  const url = text.match(/https?:\/\/[^\s<>"]+/);
  if (url) out.sourceUrl = url[0].replace(/[),.!]+$/, "");
  const mrp = text.match(/(?:mrp|m\.r\.p\.?)\s*[:\-]?\s*(?:₹|rs\.?|inr)?\s*([\d,]+(?:\.\d+)?)/i);
  if (mrp) out.mrp = num(mrp[1]);
  const prices = [...text.matchAll(/(?:₹|rs\.?\s?|inr\s?)\s*([\d,]+(?:\.\d+)?)/gi)].map((m) => num(m[1])).filter(Boolean);
  const selling = prices.filter((p) => p !== out.mrp);
  if (selling.length) out.costPrice = Math.min(...selling);
  else if (!out.mrp && prices.length) out.costPrice = prices[0];
  if (!out.mrp && selling.length > 1 && Math.max(...selling) > out.costPrice) out.mrp = Math.max(...selling);

  const list = (re) => { const m = text.match(re); return m ? m[1].split(/[,/|]|\s+-\s+/).map((s) => s.trim()).filter((s) => s && s.length <= 20) : null; };
  const sizes = list(/sizes?\s*[:\-]\s*([^\n]+)/i);
  if (sizes) out.sizes = sizes;
  else if (/free\s*size/i.test(text)) out.sizes = ["Free Size"];
  const colors = list(/colou?rs?\s*[:\-]\s*([^\n]+)/i);
  if (colors) out.colors = colors;

  const lines = text.split(/\n+/).map((l) => l.trim()).filter(Boolean);
  const boring = /^(https?:|check out|shop now|download|buy now|order now|available|sizes?\s*[:\-]|colou?rs?\s*[:\-]|mrp|m\.r\.p|price\s*[:\-]|₹|rs\.?\s?\d)/i;
  const title = lines.find((l) => !boring.test(l) && !/meesho|app\b/i.test(l) && /[a-z]{3}/i.test(l) && l.replace(/https?:\/\/\S+/g, "").trim().length >= 4);
  if (title) out.title = title.replace(/https?:\/\/\S+/g, "").replace(/^[^\w(]+/, "").trim().slice(0, 150);
  const desc = lines.filter((l) => l !== title && !/^https?:/i.test(l)).join("\n").replace(/https?:\/\/\S+/g, "").trim();
  if (desc) out.description = desc.slice(0, 1500);
  return out;
}

module.exports = function registerTelegram(app, deps) {
  const { User, Product, Order, auth, adminAuth, cloudinary, importFromUrl, publishProduct, setProductMargin, commerce, hooks, SITE_URL, MARGIN_MIN, MARGIN_MAX, sellingPrice } = deps;
  const bootTasks = deps.bootTasks || [];
  const { getSettings, Setting, adminSetStatus, publicSettings } = commerce;
  const clampMargin = (m) => Math.min(MARGIN_MAX, Math.max(MARGIN_MIN, Math.round(Number(m) || MARGIN_MIN)));

  async function botConfig() {
    await getSettings(); // make sure the row exists
    return Setting.findOne({ key: "store" }).select("+telegramToken +telegramSecret");
  }

  /* ------------------------------------------------------------- formatters */
  const payLabel = (o) => o.paymentStatus === "Refunded" ? "Refunded" : o.paymentStatus === "Refund pending" ? "⚠️ Refund pending"
    : o.paymentMethod === "cod" ? (o.paymentStatus === "Paid" ? "COD · paid" : "Cash on delivery") : o.paymentStatus === "Paid" ? "Paid online" : "Not paid";

  function orderText(o, heading = "") {
    const a = o.address || {};
    const items = (o.products || []).map((p) => {
      const v = [p.size && `Size ${p.size}`, p.color].filter(Boolean).join(" · ");
      return `• ${h(cut(p.title, 60))}${v ? ` (<b>${h(v)}</b>)` : ""} ×${p.quantity} — ${money(p.price * p.quantity)}` +
        (p.sourceUrl ? `\n   ↳ <a href="${h(p.sourceUrl)}">Buy from supplier${p.costPrice ? ` @ ${money(p.costPrice)}` : ""}</a>` : "");
    }).join("\n");
    return [
      heading,
      `🧾 <b>${h(o.orderNumber || String(o._id).slice(-8).toUpperCase())}</b> · <b>${money(o.totalAmount)}</b> · ${payLabel(o)}`,
      `Status: <b>${h(o.status)}</b> · ${new Date(o.createdAt).toLocaleString("en-IN", { day: "numeric", month: "short", hour: "numeric", minute: "2-digit", timeZone: "Asia/Kolkata" })}`,
      "",
      `👤 ${h(a.fullName || "—")}${a.phone ? ` · <code>${h(a.phone)}</code>` : ""}`,
      `📍 ${h([a.addressLine, a.city, a.state].filter(Boolean).join(", "))}${a.pincode ? ` – <code>${h(a.pincode)}</code>` : ""}`,
      "",
      items,
      o.profit != null && o.status !== "Cancelled" ? `\n💰 Profit: <b>${money(o.profit)}</b>` : "",
      o.courier || o.trackingNumber ? `🚚 ${h(o.courier || "")} ${o.trackingNumber ? `<code>${h(o.trackingNumber)}</code>` : ""}` : "",
      o.cancelReason ? `❌ Reason: ${h(o.cancelReason)}` : "",
    ].filter((l) => l !== "").join("\n").replace(/\n{3,}/g, "\n\n");
  }

  function orderKeyboard(o) {
    const id = String(o._id);
    const rows = [];
    if (o.status === "Confirmed") rows.push([["📦 Packing", `os:${id}:Processing`], ["🚚 Shipped", `os:${id}:Shipped`]]);
    if (o.status === "Processing") rows.push([["🚚 Mark shipped", `os:${id}:Shipped`]]);
    if (o.status === "Shipped") rows.push([["✅ Delivered", `os:${id}:Delivered`], ["✏️ Tracking", `os:${id}:Shipped`]]);
    if (["Pending", "Confirmed", "Processing"].includes(o.status)) rows.push([["❌ Cancel order", `oc:${id}`]]);
    rows.push([["🔄 Refresh", `o:${id}`], ["🖥 Admin", `${SITE_URL}/admin/orders`]]);
    return kb(rows);
  }

  function productText(p) {
    const cost = p.costPrice || p.wholesalePrice;
    return [
      `🛍 <b>${h(cut(p.title, 120))}</b>`,
      `Price: <b>${money(p.price)}</b>${p.mrp > p.price ? ` <s>${money(p.mrp)}</s>` : ""}`,
      cost ? `Supplier: ${money(cost)} · Margin: <b>${p.marginPercent ?? Math.round(((p.price - cost) / cost) * 100)}%</b> · Profit ${money(p.price - cost)}` : "Supplier price: not set",
      `Stock: <b>${p.stock ?? "—"}</b>${p.stock === 0 ? " (hidden from sale)" : ""}${p.sizes?.length ? ` · Sizes ${h(p.sizes.join(", "))}` : ""}`,
      p.sourceUrl ? `<a href="${h(p.sourceUrl)}">Supplier link</a> · ` : "",
    ].filter(Boolean).join("\n") + `<a href="${SITE_URL}/products/${p._id}">View in store</a>`;
  }

  function productKeyboard(p) {
    const id = String(p._id);
    return kb([
      [20, 30, 50, 75, 100].filter((m) => m >= MARGIN_MIN && m <= MARGIN_MAX).map((m) => [`${p.marginPercent === m ? "• " : ""}${m}%`, `pm:${id}:${m}`]),
      [["Stock +10", `ps:${id}:+10`], ["Set stock", `pe:${id}:stock`], ["Out of stock", `ps:${id}:0`]],
      [["✏️ Title", `pe:${id}:title`], ["✏️ Supplier ₹", `pe:${id}:cost`]],
      [["🗑 Delete", `pd:${id}`], ["🔄 Refresh", `p:${id}`]],
    ]);
  }

  function draftText(d) {
    const cost = Number(d.costPrice) || 0;
    const margin = clampMargin(d.marginPercent);
    const price = cost ? sellingPrice(cost, margin) : 0;
    const missing = [!d.title && "title", !cost && "supplier price", !d.images?.length && "photos"].filter(Boolean);
    return [
      "📝 <b>New product draft</b>",
      d.title ? `<b>${h(cut(d.title, 150))}</b>` : "<i>No title yet</i>",
      d.sourcePlatform ? `From: ${h(d.sourcePlatform)}` : "",
      "",
      `Supplier price: <b>${cost ? money(cost) : "—"}</b>${d.mrp ? ` · MRP ${money(d.mrp)}` : ""}`,
      `Margin: <b>${margin}%</b>${price ? ` → sells at <b>${money(price)}</b> · profit <b>${money(price - cost)}</b>/order` : ""}`,
      d.colors?.length ? `Colours: ${h(d.colors.join(", "))}` : "",
      d.sizes?.length ? `Sizes: ${h(d.sizes.join(", "))}` : "",
      `Photos: <b>${d.images?.length || 0}</b>${d.category ? ` · Category: ${h(d.category)}` : ""} · Stock: ${d.stock ?? 100}`,
      d.note ? `\nℹ️ ${h(d.note)}` : "",
      missing.length ? `\n⚠️ Still needed: <b>${missing.join(", ")}</b>${!d.images?.length ? "\n📷 Send the product photos here." : ""}` : "\n✅ Ready — tap <b>Publish</b>.",
    ].filter((l) => l !== "").join("\n");
  }

  const draftKeyboard = (d) => kb([
    [20, 30, 50, 75, 100].filter((m) => m >= MARGIN_MIN && m <= MARGIN_MAX).map((m) => [`${clampMargin(d.marginPercent) === m ? "• " : ""}${m}%`, `m:${m}`]),
    [["✏️ Title", "e:title"], ["✏️ Supplier ₹", "e:cost"], ["✏️ MRP", "e:mrp"]],
    [["📏 Sizes", "e:sizes"], ["🎨 Colours", "e:colors"], ["🏷 Category", "e:category"]],
    [["📦 Stock", "e:stock"], ["% Custom margin", "e:margin"]],
    [["✅ Publish", "pub"], ["🗑 Discard", "dis"]],
  ]);

  const MENU = kb([
    [["📊 Stats", "st"], ["📦 To pack", "ol:todo:0"]],
    [["🧾 All orders", "ol:all:0"], ["💳 Unpaid", "ol:unpaid:0"]],
    [["🛍 Products", "pl:0"], ["⚙️ Settings", "set"]],
    [["➕ How to add a product", "help:add"]],
  ]);

  const HELP_ADD = [
    "<b>Add a product</b> — any of these works:",
    "",
    "1️⃣ <b>Meesho app</b>: open the product → <b>Share</b> → Telegram → this bot. Photos, name and price come through.",
    "2️⃣ <b>Photos + caption</b>: send the photos with a caption like:\n<code>Rayon kurta with pockets\n₹349  MRP ₹899\nSizes: S, M, L, XL</code>",
    "3️⃣ <b>A link</b> from most shops (Shopify stores etc.) — I fetch everything. Meesho/Amazon/Flipkart links alone can't be fetched (they block servers), so share from the app or send photos.",
    "",
    "Then tap a margin and <b>Publish</b>. Default margin: /margin 30",
  ].join("\n");

  /* --------------------------------------------------------------- state */
  const getState = async (chatId) => (await TgState.findOne({ chatId })) || new TgState({ chatId });

  async function showDraft(ctx, state, { fresh = false } = {}) {
    const payload = { text: draftText(state.draft), parse_mode: "HTML", reply_markup: draftKeyboard(state.draft), disable_web_page_preview: true };
    if (state.draftMsgId && !fresh) {
      try { await ctx.api("editMessageText", { chat_id: ctx.chatId, message_id: state.draftMsgId, ...payload }); return; }
      catch (e) { if (/not modified/i.test(e.message)) return; }
    }
    const m = await ctx.api("sendMessage", { chat_id: ctx.chatId, ...payload });
    state.draftMsgId = m.message_id;
    state.markModified("draftMsgId");
    await state.save();
  }

  const newDraft = (settings, extra = {}) => ({ images: [], colors: [], sizes: [], stock: 100, marginPercent: clampMargin(settings.telegramDefaultMargin || 30), createdAt: Date.now(), ...extra });

  const platformOf = (url) => {
    try {
      const host = new URL(url).hostname.replace(/^www\./, "");
      const known = host.match(/(meesho|amazon|flipkart|myntra|ajio|aliexpress|indiamart)/i);
      return known ? { meesho: "Meesho", amazon: "Amazon", flipkart: "Flipkart", myntra: "Myntra", ajio: "AJIO", aliexpress: "AliExpress", indiamart: "IndiaMART" }[known[1].toLowerCase()] : host;
    } catch { return ""; }
  };

  function mergeInto(d, src) {
    for (const k of ["title", "description", "sourceUrl", "sourcePlatform"]) if (src[k] && !d[k]) d[k] = src[k];
    if (d.sourceUrl && !d.sourcePlatform) d.sourcePlatform = platformOf(d.sourceUrl);
    if (src.costPrice && !d.costPrice) d.costPrice = src.costPrice;
    if (src.mrp && !d.mrp) d.mrp = src.mrp;
    for (const k of ["colors", "sizes"]) if (src[k]?.length && !d[k]?.length) d[k] = src[k];
    if (src.images?.length) d.images = [...new Set([...(d.images || []), ...src.images])].slice(0, 8);
  }

  async function tryImport(d, url) {
    let host = "";
    try { host = new URL(url).hostname; } catch { return; }
    if (BLOCKING_HOSTS.test(host)) {
      d.sourcePlatform = d.sourcePlatform || host.replace(/^www\./, "").split(".")[0].replace(/^./, (c) => c.toUpperCase());
      if (!d.images?.length) d.note = "This site blocks automatic fetching. Share the product from its app (with photos), or send the photos here.";
      return;
    }
    try {
      const r = await importFromUrl(url);
      mergeInto(d, { ...r, costPrice: r.price });
    } catch (e) {
      if (e.partial) mergeInto(d, { ...e.partial, costPrice: e.partial.price });
      d.note = `Couldn't read everything from that link: ${e.message}`;
    }
  }

  async function telegramImageToCloudinary(ctx, fileId) {
    const f = await ctx.api("getFile", { file_id: fileId });
    const r = await fetch(`https://api.telegram.org/file/bot${ctx.token}/${f.file_path}`);
    if (!r.ok) throw new Error("Couldn't download photo from Telegram");
    const buf = Buffer.from(await r.arrayBuffer());
    const mime = /\.png$/i.test(f.file_path) ? "image/png" : /\.webp$/i.test(f.file_path) ? "image/webp" : "image/jpeg";
    const up = await cloudinary.uploader.upload(`data:${mime};base64,${buf.toString("base64")}`, { folder: "telegram" });
    return up.secure_url;
  }

  /* ------------------------------------------------------------- handlers */
  async function handlePhoto(ctx, msg, state, settings) {
    const photo = msg.photo ? msg.photo[msg.photo.length - 1] : msg.document;
    const ref = `tg:${photo.file_id}`;
    const parsed = parseShared(msg.caption || "");
    const d0 = state.draft;
    const ageOk = d0 && Date.now() - (d0.createdAt || 0) < 30 * 60 * 1000;
    const sameAlbum = d0 && msg.media_group_id && d0.mediaGroupId === msg.media_group_id;
    const startsNew = !d0 || !ageOk || (msg.media_group_id && d0.mediaGroupId && !sameAlbum) || ((parsed.costPrice || parsed.sourceUrl) && d0.images?.length && !sameAlbum);
    if (startsNew) {
      state.draft = newDraft(settings);
      state.draftMsgId = undefined;
    }
    const d = state.draft;
    if (msg.media_group_id) d.mediaGroupId = msg.media_group_id;
    if (!d.images.includes(ref) && d.images.length < 8) d.images.push(ref);
    if (msg.caption) {
      mergeInto(d, parsed);
      if (parsed.sourceUrl && (!d.title || !d.costPrice)) await tryImport(d, parsed.sourceUrl);
    }
    if (d.note && d.images.length) d.note = "";
    state.awaiting = null;
    state.markModified("draft");
    await state.save();
    await showDraft(ctx, state);
  }

  async function handleLink(ctx, text, state, settings) {
    const parsed = parseShared(text);
    state.draft = newDraft(settings);
    state.draftMsgId = undefined;
    mergeInto(state.draft, parsed);
    await ctx.api("sendChatAction", { chat_id: ctx.chatId, action: "typing" }).catch(() => {});
    await tryImport(state.draft, parsed.sourceUrl);
    state.awaiting = null;
    state.markModified("draft");
    await state.save();
    await showDraft(ctx, state, { fresh: true });
  }

  const DRAFT_PROMPTS = {
    title: "Send the product title:",
    cost: "Send the supplier price (what you pay), e.g. <code>349</code>:",
    mrp: "Send the MRP, e.g. <code>899</code> (or 0 to remove):",
    sizes: "Send sizes separated by commas, e.g. <code>S, M, L, XL</code> (or <code>none</code>):",
    colors: "Send colours separated by commas (or <code>none</code>):",
    category: "Send the category name, e.g. <code>Kurtis</code>:",
    stock: "How many in stock? e.g. <code>50</code>:",
    margin: `Send a margin between ${MARGIN_MIN} and ${MARGIN_MAX}, e.g. <code>40</code>:`,
  };

  async function applyAwaiting(ctx, text, state) {
    const aw = state.awaiting;
    const t = text.trim();
    const list = (s) => (/^none$/i.test(s) ? [] : s.split(/[,/|]/).map((x) => x.trim()).filter(Boolean).slice(0, 20));

    if (aw.kind === "draft") {
      const d = state.draft;
      if (!d) { state.awaiting = null; await state.save(); return ctx.reply("That draft is gone. Send a product to start again."); }
      const f = aw.field;
      if (f === "title") d.title = t.slice(0, 150);
      else if (f === "cost") { if (!num(t)) return ctx.reply("Please send a number, e.g. <code>349</code>"); d.costPrice = num(t); }
      else if (f === "mrp") d.mrp = num(t) || null;
      else if (f === "sizes") d.sizes = list(t);
      else if (f === "colors") d.colors = list(t);
      else if (f === "category") d.category = t.slice(0, 60);
      else if (f === "stock") { if (!/^\d+$/.test(t)) return ctx.reply("Please send a whole number"); d.stock = Number(t); }
      else if (f === "margin") { if (!num(t)) return ctx.reply("Please send a number"); d.marginPercent = clampMargin(t); }
      state.awaiting = null;
      state.markModified("draft");
      await state.save();
      return showDraft(ctx, state, { fresh: true });
    }

    if (aw.kind === "tracking") {
      const order = await Order.findById(aw.orderId);
      state.awaiting = null; await state.save();
      if (!order) return ctx.reply("Order not found.");
      let courier = "", trackingNumber = "";
      if (!/^\/?skip$/i.test(t)) {
        const parts = t.split(/\s+/);
        const idx = parts.findIndex((p) => /\d{5,}/.test(p));
        if (idx >= 0) { trackingNumber = parts[idx]; courier = parts.filter((_, i) => i !== idx).join(" "); }
        else courier = t;
      }
      await adminSetStatus(order, "Shipped", { courier, trackingNumber });
      return ctx.reply(orderText(order, "🚚 <b>Marked as shipped</b> — customer emailed."), orderKeyboard(order));
    }

    if (aw.kind === "product") {
      const p = await Product.findById(aw.productId).select("+costPrice +marginPercent +sourceUrl");
      state.awaiting = null; await state.save();
      if (!p) return ctx.reply("Product not found.");
      if (aw.field === "title") { p.title = t.slice(0, 200); await p.save(); }
      if (aw.field === "stock") { if (!/^\d+$/.test(t)) return ctx.reply("Please send a whole number"); p.stock = Number(t); await p.save(); }
      if (aw.field === "cost") {
        if (!num(t)) return ctx.reply("Please send a number");
        await setProductMargin(p._id, p.marginPercent || settingsCache?.telegramDefaultMargin || 30, num(t));
      }
      const fresh = await Product.findById(p._id).select("+costPrice +marginPercent +sourceUrl");
      return ctx.reply(productText(fresh), productKeyboard(fresh));
    }

    if (aw.kind === "codFee") {
      state.awaiting = null; await state.save();
      const s = await getSettings();
      s.codFee = Math.max(0, Number(t.replace(/[^\d.]/g, "")) || 0);
      await s.save();
      return sendSettings(ctx);
    }
    state.awaiting = null; await state.save();
  }
  let settingsCache = null;

  async function sendStats(ctx) {
    const live = { status: { $nin: ["Pending", "Cancelled"] } };
    const startToday = new Date(new Date().toLocaleString("en-US", { timeZone: "Asia/Kolkata" }));
    startToday.setHours(0, 0, 0, 0);
    const istOffset = 5.5 * 3600e3 - new Date().getTimezoneOffset() * -60e3;
    const todayUtc = new Date(startToday.getTime() - istOffset + new Date().getTimezoneOffset() * -60e3 * 0);
    const sum = async (match) => (await Order.aggregate([{ $match: match }, { $group: { _id: null, n: { $sum: 1 }, rev: { $sum: "$totalAmount" }, profit: { $sum: "$profit" } } }]))[0] || { n: 0, rev: 0, profit: 0 };
    const [today, week, all, toShip, unpaid, products, lowStock, customers] = await Promise.all([
      sum({ ...live, createdAt: { $gte: todayUtc } }),
      sum({ ...live, createdAt: { $gte: new Date(Date.now() - 7 * 864e5) } }),
      sum(live),
      Order.countDocuments({ status: { $in: ["Confirmed", "Processing"] } }),
      Order.countDocuments({ status: "Pending" }),
      Product.countDocuments(),
      Product.countDocuments({ stock: { $lte: 3 } }),
      User.countDocuments(),
    ]);
    const line = (label, x) => `${label}: <b>${x.n}</b> orders · ${money(x.rev)} · profit <b>${money(x.profit)}</b>`;
    return ctx.reply([
      "📊 <b>Store stats</b>", "",
      line("Today", today), line("7 days", week), line("All time", all), "",
      `📦 To pack/ship: <b>${toShip}</b> · 💳 Unpaid: ${unpaid}`,
      `🛍 Products: ${products} · ⚠️ Low stock (≤3): ${lowStock} · 👥 Customers: ${customers}`,
    ].join("\n"), kb([[["📦 To pack", "ol:todo:0"], ["🛍 Products", "pl:0"]]]));
  }

  const ORDER_FILTERS = {
    todo: { label: "To pack / ship", q: { status: { $in: ["Confirmed", "Processing"] } } },
    all: { label: "All orders", q: {} },
    unpaid: { label: "Unpaid", q: { status: "Pending" } },
    shipped: { label: "Shipped", q: { status: "Shipped" } },
    delivered: { label: "Delivered", q: { status: "Delivered" } },
    cancelled: { label: "Cancelled", q: { status: "Cancelled" } },
  };

  async function sendOrderList(ctx, key = "todo", page = 0, edit = null, query = null) {
    const f = ORDER_FILTERS[key] || ORDER_FILTERS.todo;
    let q = f.q;
    if (query) {
      const rx = new RegExp(query.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i");
      q = { $or: [{ orderNumber: rx }, { "address.fullName": rx }, { "address.phone": rx }] };
    }
    const [list, total] = await Promise.all([Order.find(q).sort({ createdAt: -1 }).skip(page * PAGE).limit(PAGE), Order.countDocuments(q)]);
    const rows = list.map((o) => [[`${o.status === "Cancelled" ? "❌" : o.status === "Delivered" ? "✅" : o.status === "Shipped" ? "🚚" : o.status === "Pending" ? "💳" : "📦"} ${o.orderNumber || String(o._id).slice(-6)} · ${money(o.totalAmount)} · ${cut(o.address?.fullName || "", 14)}`, `o:${o._id}`]]);
    const nav = [page > 0 && ["◀️ Prev", `ol:${key}:${page - 1}`], (page + 1) * PAGE < total && ["Next ▶️", `ol:${key}:${page + 1}`]].filter(Boolean);
    const text = query ? `🔎 Orders matching “${h(query)}”: <b>${total}</b>` : `🧾 <b>${f.label}</b> — ${total} order${total === 1 ? "" : "s"}${total ? `\nPage ${page + 1} of ${Math.ceil(total / PAGE)}` : ""}`;
    const markup = kb([...rows, nav, !query && [["📦 To pack", "ol:todo:0"], ["🚚 Shipped", "ol:shipped:0"], ["💳 Unpaid", "ol:unpaid:0"]]]);
    return edit ? ctx.edit(edit, text, markup) : ctx.reply(text, markup);
  }

  async function sendProductList(ctx, page = 0, edit = null, query = null) {
    const q = query ? { title: new RegExp(query.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i") } : {};
    const [list, total] = await Promise.all([Product.find(q).sort({ createdAt: -1 }).skip(page * PAGE).limit(PAGE).select("title price stock"), Product.countDocuments(q)]);
    const rows = list.map((p) => [[`${p.stock === 0 ? "⛔ " : ""}${money(p.price)} · ${cut(p.title, 32)}`, `p:${p._id}`]]);
    const nav = [page > 0 && ["◀️ Prev", `pl:${page - 1}`], (page + 1) * PAGE < total && ["Next ▶️", `pl:${page + 1}`]].filter(Boolean);
    const text = `🛍 <b>${query ? `Products matching “${h(query)}”` : "Products"}</b> — ${total}${total ? ` · page ${page + 1}/${Math.ceil(total / PAGE)}` : ""}\nTip: <code>/products kurta</code> to search.`;
    const markup = kb([...rows, nav]);
    return edit ? ctx.edit(edit, text, markup) : ctx.reply(text, markup);
  }

  async function sendSettings(ctx, edit = null) {
    const s = await getSettings();
    const text = [
      "⚙️ <b>Settings</b>", "",
      `Online payment (Razorpay): <b>${s.onlineEnabled ? "ON" : "OFF"}</b> · ${publicSettings(s).razorpayMode === "live" ? "live mode" : "test mode"}`,
      `Cash on delivery: <b>${s.codEnabled ? "ON" : "OFF"}</b>${s.codFee ? ` · charge ${money(s.codFee)}` : ""}`,
      `Default margin for new products: <b>${clampMargin(s.telegramDefaultMargin || 30)}%</b> (change with /margin 40)`,
    ].join("\n");
    const markup = kb([
      [[`${s.onlineEnabled ? "Turn OFF" : "Turn ON"} online pay`, "set:online"], [`${s.codEnabled ? "Turn OFF" : "Turn ON"} COD`, "set:cod"]],
      [["Set COD charge", "set:fee"]],
    ]);
    return edit ? ctx.edit(edit, text, markup) : ctx.reply(text, markup);
  }

  async function sendUser(ctx, query) {
    const rx = new RegExp(query.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i");
    const u = await User.findOne({ $or: [{ email: rx }, { phone: rx }, { name: rx }] });
    if (!u) return ctx.reply("No customer found.");
    const [orders, spent] = await Promise.all([
      Order.countDocuments({ userId: u._id }),
      Order.aggregate([{ $match: { userId: u._id, status: { $nin: ["Pending", "Cancelled"] } } }, { $group: { _id: null, s: { $sum: "$totalAmount" } } }]),
    ]);
    return ctx.reply([
      `👤 <b>${h(u.name)}</b>${u.role === "admin" ? " · admin" : ""}${u.isBanned ? " · ⛔ banned" : ""}`,
      `${h(u.email)}${u.phone ? ` · <code>${h(u.phone)}</code>` : ""}`,
      `Orders: ${orders} · Spent: ${money(spent[0]?.s || 0)} · Joined ${new Date(u.createdAt).toLocaleDateString("en-IN")}`,
    ].join("\n"), u.role === "admin" ? undefined : kb([[[u.isBanned ? "✅ Unban" : "⛔ Ban", `ub:${u._id}`]]]));
  }

  async function handleCommand(ctx, cmd, arg, state, settings) {
    switch (cmd) {
      case "/start": case "/menu":
        return ctx.reply(`👋 <b>Store admin</b>\nShare a product here to list it, or pick an option.`, MENU);
      case "/help":
        return ctx.reply([
          HELP_ADD, "",
          "<b>Commands</b>",
          "/stats — sales & profit",
          "/orders — orders to pack · <code>/orders all|unpaid|shipped|delivered|cancelled</code>",
          "/order <i>SN… / name / phone</i> — find an order",
          "/products <i>search</i> — manage products",
          "/user <i>email or phone</i> — customer, ban/unban",
          "/settings — payments & COD",
          "/margin <i>40</i> — default margin for new products",
          "/cancel — stop what I'm waiting for",
          "/chatid — this chat's ID",
        ].join("\n"));
      case "/stats": return sendStats(ctx);
      case "/orders": return sendOrderList(ctx, ORDER_FILTERS[arg] ? arg : "todo", 0);
      case "/order":
        if (!arg) return ctx.reply("Usage: <code>/order SN2611…</code> or a name/phone");
        return sendOrderList(ctx, "all", 0, null, arg);
      case "/products": return sendProductList(ctx, 0, null, arg || null);
      case "/settings": return sendSettings(ctx);
      case "/user":
        if (!arg) return ctx.reply("Usage: <code>/user asha@example.com</code>");
        return sendUser(ctx, arg);
      case "/margin": {
        if (!num(arg)) return ctx.reply(`Default margin is <b>${clampMargin(settings.telegramDefaultMargin || 30)}%</b>. Change it with <code>/margin 40</code> (${MARGIN_MIN}–${MARGIN_MAX}).`);
        const s = await getSettings();
        s.telegramDefaultMargin = clampMargin(arg);
        await s.save();
        return ctx.reply(`✅ New products will start at <b>${s.telegramDefaultMargin}%</b> margin.`);
      }
      case "/cancel":
        state.awaiting = null; await state.save();
        return ctx.reply("OK, cancelled.");
      case "/chatid":
        return ctx.reply(`This chat's ID: <code>${ctx.chatId}</code>`);
      default:
        return ctx.reply("I don't know that command. Try /help");
    }
  }

  async function handleCallback(ctx, cq, state, settings) {
    const data = cq.data || "";
    const msgId = cq.message?.message_id;
    const [op, a1, a2] = data.split(":");
    const toast = (text) => ctx.api("answerCallbackQuery", { callback_query_id: cq.id, text }).catch(() => {});

    // ---- draft
    if (["m", "e", "pub", "dis"].includes(op)) {
      const d = state.draft;
      if (!d) { await toast("This draft has expired"); return; }
      if (op === "m") { d.marginPercent = clampMargin(a1); state.markModified("draft"); await state.save(); await toast(`Margin ${d.marginPercent}%`); return showDraft(ctx, state); }
      if (op === "e") {
        state.awaiting = { kind: "draft", field: a1 }; await state.save(); await toast("");
        return ctx.reply(DRAFT_PROMPTS[a1] || "Send the new value:", { force_reply: true, input_field_placeholder: a1 });
      }
      if (op === "dis") { state.draft = null; state.draftMsgId = undefined; state.awaiting = null; await state.save(); await toast("Discarded"); return ctx.edit(msgId, "🗑 Draft discarded."); }
      if (op === "pub") {
        if (!d.title || !Number(d.costPrice)) { await toast("Add a title and supplier price first"); return; }
        if (!d.images?.length) { await toast("Send at least one photo first"); return; }
        await toast("Publishing…");
        await ctx.edit(msgId, draftText(d) + "\n\n⏳ <b>Publishing…</b> uploading photos");
        const images = await Promise.all(d.images.map((src) => (src.startsWith("tg:") ? telegramImageToCloudinary(ctx, src.slice(3)).catch(() => null) : src)));
        const r = await publishProduct({ ...d, images: images.filter(Boolean), rehostImages: true, marginPercent: clampMargin(d.marginPercent) });
        state.draft = null; state.draftMsgId = undefined; state.awaiting = null; await state.save();
        const p = await Product.findById(r.product._id).select("+costPrice +marginPercent +sourceUrl");
        return ctx.edit(msgId, `✅ <b>Live on your store!</b>\n\n${productText(p)}`, productKeyboard(p));
      }
    }

    // ---- menus & lists
    if (op === "st") { await toast(""); return sendStats(ctx); }
    if (op === "help") { await toast(""); return ctx.reply(HELP_ADD); }
    if (op === "ol") { await toast(""); return sendOrderList(ctx, a1, Number(a2) || 0, msgId); }
    if (op === "pl") { await toast(""); return sendProductList(ctx, Number(a1) || 0, msgId); }

    // ---- orders
    if (op === "o") {
      const o = await Order.findById(a1);
      await toast("");
      if (!o) return ctx.reply("Order not found.");
      return cq.message?.text?.startsWith("🧾") || cq.message?.text?.includes("Status:") ? ctx.edit(msgId, orderText(o), orderKeyboard(o)) : ctx.reply(orderText(o), orderKeyboard(o));
    }
    if (op === "os") {
      const o = await Order.findById(a1);
      if (!o) { await toast("Order not found"); return; }
      if (a2 === "Shipped") {
        state.awaiting = { kind: "tracking", orderId: String(o._id) }; await state.save(); await toast("");
        return ctx.reply(`🚚 Send the courier and tracking number for <b>${h(o.orderNumber || "")}</b>, e.g.\n<code>Delhivery 1234567890</code>\nor /skip to ship without tracking.`, { force_reply: true });
      }
      try { await adminSetStatus(o, a2); } catch (e) { await toast(e.message); return; }
      await toast(`Marked ${a2}`);
      return ctx.edit(msgId, orderText(o), orderKeyboard(o));
    }
    if (op === "oc") {
      const o = await Order.findById(a1);
      if (!o) { await toast("Order not found"); return; }
      await toast("");
      return ctx.edit(msgId, orderText(o, `⚠️ <b>Cancel this order?</b>${o.paymentStatus === "Paid" ? `\n${money(o.totalAmount)} will be refunded automatically.` : ""}\n`),
        kb([[["Yes — out of stock", `oy:${a1}:stock`], ["Yes — other", `oy:${a1}:other`]], [["« Back", `o:${a1}`]]]));
    }
    if (op === "oy") {
      const o = await Order.findById(a1);
      if (!o) { await toast("Order not found"); return; }
      await adminSetStatus(o, "Cancelled", { note: a2 === "stock" ? "Out of stock at supplier" : "Cancelled by store" });
      await toast(o.paymentStatus === "Refunded" ? "Cancelled & refunded" : "Cancelled");
      return ctx.edit(msgId, orderText(o, "❌ <b>Order cancelled</b> — customer emailed."), orderKeyboard(o));
    }

    // ---- products
    if (["p", "pm", "ps", "pe", "pd", "py"].includes(op)) {
      const p = await Product.findById(a1).select("+costPrice +marginPercent +sourceUrl");
      if (!p) { await toast("Product not found"); return; }
      if (op === "pm") {
        try { await setProductMargin(p._id, a2); } catch (e) { await toast(e.message); return; }
        await toast(`Margin ${a2}%`);
      }
      if (op === "ps") {
        p.stock = a2.startsWith("+") ? (p.stock || 0) + Number(a2.slice(1)) : Number(a2);
        await p.save();
        await toast(`Stock: ${p.stock}`);
      }
      if (op === "pe") {
        state.awaiting = { kind: "product", productId: String(p._id), field: a2 }; await state.save(); await toast("");
        return ctx.reply({ title: "Send the new title:", stock: "Send the stock quantity:", cost: "Send the new supplier price (selling price is recalculated with the same margin):" }[a2], { force_reply: true });
      }
      if (op === "pd") { await toast(""); return ctx.edit(msgId, `🗑 <b>Delete “${h(cut(p.title, 60))}”?</b>\nThis can't be undone.`, kb([[["Yes, delete", `py:${a1}`], ["« Back", `p:${a1}`]]])); }
      if (op === "py") { await Product.deleteOne({ _id: p._id }); await toast("Deleted"); return ctx.edit(msgId, `🗑 Deleted “${h(cut(p.title, 60))}”.`); }
      if (op === "p") await toast("");
      const fresh = await Product.findById(a1).select("+costPrice +marginPercent +sourceUrl");
      return cq.message?.text?.startsWith("🛍") || cq.message?.text?.startsWith("✅") ? ctx.edit(msgId, productText(fresh), productKeyboard(fresh)) : ctx.reply(productText(fresh), productKeyboard(fresh));
    }

    // ---- settings & users
    if (op === "set") {
      if (!a1) { await toast(""); return sendSettings(ctx); }
      const s = await getSettings();
      if (a1 === "fee") { state.awaiting = { kind: "codFee" }; await state.save(); await toast(""); return ctx.reply("Send the COD charge in ₹ (0 for free):", { force_reply: true }); }
      if (a1 === "cod") s.codEnabled = !s.codEnabled;
      if (a1 === "online") s.onlineEnabled = !s.onlineEnabled;
      if (!s.codEnabled && !s.onlineEnabled) { await toast("Keep at least one payment method on"); return; }
      await s.save();
      await toast("Saved");
      return sendSettings(ctx, msgId);
    }
    if (op === "ub") {
      const u = await User.findById(a1);
      if (!u || u.role === "admin") { await toast("Can't change this user"); return; }
      u.isBanned = !u.isBanned; await u.save();
      await toast(u.isBanned ? "Banned" : "Unbanned");
      return ctx.edit(msgId, `👤 <b>${h(u.name)}</b> is now ${u.isBanned ? "⛔ banned" : "✅ active"}.`);
    }
    await toast("");
  }

  /* ---------------------------------------------------------------- webhook */
  app.post("/api/telegram/webhook", async (req, res) => {
    let settings;
    try { settings = await botConfig(); } catch { return res.sendStatus(200); }
    if (!settings?.telegramToken || !settings.telegramSecret) return res.sendStatus(200);
    const secret = req.get("x-telegram-bot-api-secret-token") || "";
    if (secret.length !== settings.telegramSecret.length || !crypto.timingSafeEqual(Buffer.from(secret), Buffer.from(settings.telegramSecret))) {
      return res.sendStatus(401);
    }
    const update = req.body || {};
    try { await TgUpdate.create({ updateId: update.update_id }); } catch { return res.sendStatus(200); } // already handled

    const msg = update.message;
    const cq = update.callback_query;
    const chat = msg?.chat || cq?.message?.chat;
    if (!chat) return res.sendStatus(200);
    const chatId = String(chat.id);
    const token = settings.telegramToken;
    settingsCache = settings;
    const api = (m, p) => tg(token, m, p);
    const ctx = {
      chatId, token, api,
      reply: (text, markup) => api("sendMessage", { chat_id: chatId, text, parse_mode: "HTML", disable_web_page_preview: true, ...(markup ? { reply_markup: markup } : {}) }),
      edit: (message_id, text, markup) => api("editMessageText", { chat_id: chatId, message_id, text, parse_mode: "HTML", disable_web_page_preview: true, ...(markup ? { reply_markup: markup } : {}) })
        .catch((e) => { if (!/not modified/i.test(e.message)) return api("sendMessage", { chat_id: chatId, text, parse_mode: "HTML", disable_web_page_preview: true, ...(markup ? { reply_markup: markup } : {}) }); }),
    };

    try {
      const allowed = (settings.telegramChatIds || []).map(String);
      const text = (msg?.text || "").trim();

      // Linking a chat with the one-time code from the admin panel (t.me/bot?start=CODE)
      if (!allowed.includes(chatId)) {
        const code = text.match(/^\/start\s+(\S+)/)?.[1];
        if (code && settings.telegramClaimCode && code === settings.telegramClaimCode) {
          await Setting.updateOne({ key: "store" }, { $addToSet: { telegramChatIds: chatId }, $set: { telegramClaimCode: crypto.randomBytes(6).toString("hex") } });
          await ctx.reply("✅ <b>Connected!</b> This chat now controls your store.\n\n" + HELP_ADD, MENU);
        } else if (msg) {
          await ctx.reply(`🔒 This is a private store bot.\nYour chat ID is <code>${chatId}</code> — the store owner can add it in Admin → Settings → Telegram.`);
        } else if (cq) {
          await api("answerCallbackQuery", { callback_query_id: cq.id, text: "Not authorised" }).catch(() => {});
        }
        return res.sendStatus(200);
      }

      const state = await getState(chatId);
      if (cq) await handleCallback(ctx, cq, state, settings);
      else if (msg?.photo || (msg?.document && /^image\//.test(msg.document.mime_type || ""))) await handlePhoto(ctx, msg, state, settings);
      else if (text.startsWith("/")) {
        const [, cmd, arg] = text.match(/^(\/\w+)(?:@\w+)?\s*([\s\S]*)$/) || [];
        if (state.awaiting && /^\/skip$/i.test(cmd)) await applyAwaiting(ctx, "skip", state);
        else await handleCommand(ctx, (cmd || "").toLowerCase(), (arg || "").trim(), state, settings);
      } else if (text && state.awaiting) await applyAwaiting(ctx, text, state);
      else if (/https?:\/\//i.test(text)) await handleLink(ctx, text, state, settings);
      else if (text) {
        // Pasted share text without a link or photos — start a draft from it
        const parsed = parseShared(text);
        if (parsed.costPrice || parsed.title?.length > 6) {
          state.draft = newDraft(settings); state.draftMsgId = undefined;
          mergeInto(state.draft, parsed); state.markModified("draft"); await state.save();
          await showDraft(ctx, state, { fresh: true });
        } else await ctx.reply("Send me a product (link or photos), or pick an option:", MENU);
      }
    } catch (e) {
      console.error("TELEGRAM:", e);
      await ctx.reply(`⚠️ Something went wrong: ${h(e.message)}`).catch(() => {});
    }
    res.sendStatus(200);
  });

  /* ------------------------------------------------------- order notifications */
  async function broadcast(text, markup) {
    const s = await botConfig();
    if (!s?.telegramToken || !s.telegramChatIds?.length) return;
    await Promise.all(s.telegramChatIds.map((chat_id) =>
      tg(s.telegramToken, "sendMessage", { chat_id, text, parse_mode: "HTML", disable_web_page_preview: true, ...(markup ? { reply_markup: markup } : {}) })
        .catch((e) => console.error("TELEGRAM notify:", e.message))));
  }
  hooks.orderConfirmed.push((o) => broadcast(orderText(o, `🛒 <b>New order!</b> ${o.paymentMethod === "cod" ? "(Cash on delivery)" : "(Paid online)"}\n`), orderKeyboard(o)));
  hooks.orderCancelled.push((o, by) => by === "customer" && broadcast(orderText(o, `❌ <b>Customer cancelled</b>${o.paymentStatus === "Refund pending" ? "\n⚠️ Automatic refund failed — refund from Razorpay." : ""}\n`)));

  /* ------------------------------------------------------- admin panel API */
  const status = async (req) => {
    const s = await botConfig();
    return {
      connected: Boolean(s.telegramToken),
      botUsername: s.telegramBotUsername || "",
      chatIds: s.telegramChatIds || [],
      defaultMargin: clampMargin(s.telegramDefaultMargin || 30),
      connectLink: s.telegramToken && s.telegramBotUsername && s.telegramClaimCode ? `https://t.me/${s.telegramBotUsername}?start=${s.telegramClaimCode}` : "",
    };
  };

  app.get("/api/admin/telegram", auth, adminAuth, async (req, res) => res.json(await status(req)));

  app.post("/api/admin/telegram/connect", auth, adminAuth, async (req, res) => {
    try {
      const token = String(req.body.token || "").trim();
      if (!/^\d{5,}:[\w-]{30,}$/.test(token)) return res.status(400).json({ message: "That doesn't look like a bot token. Copy it from @BotFather (it looks like 123456:ABC-…)." });
      const me = await tg(token, "getMe");
      const secret = crypto.randomBytes(24).toString("hex");
      const host = req.get("x-forwarded-host") || req.get("host");
      const url = `https://${host}/api/telegram/webhook`;
      await tg(token, "setWebhook", { url, secret_token: secret, allowed_updates: ["message", "callback_query"], max_connections: 1, drop_pending_updates: true });
      await tg(token, "setMyCommands", { commands: [
        { command: "menu", description: "Main menu" }, { command: "orders", description: "Orders to pack" },
        { command: "stats", description: "Sales & profit" }, { command: "products", description: "Manage products" },
        { command: "order", description: "Find an order" }, { command: "user", description: "Find a customer" },
        { command: "settings", description: "Payments & COD" }, { command: "margin", description: "Default margin" },
        { command: "help", description: "How to use" },
      ] }).catch(() => {});
      const ids = String(req.body.chatIds || "").split(/[\s,]+/).map((x) => x.trim()).filter((x) => /^-?\d{4,}$/.test(x));
      const s = await botConfig();
      s.telegramToken = token;
      s.telegramSecret = secret;
      s.telegramBotUsername = me.username;
      s.telegramClaimCode = crypto.randomBytes(6).toString("hex");
      s.telegramWebhookUrl = url;
      s.telegramDisabled = false;
      if (ids.length) s.telegramChatIds = [...new Set([...(s.telegramChatIds || []), ...ids])];
      await s.save();
      for (const chat_id of ids) {
        await tg(token, "sendMessage", { chat_id, text: "✅ <b>Store bot connected.</b> Send /menu to start.", parse_mode: "HTML" }).catch(() => {});
      }
      res.json(await status(req));
    } catch (e) {
      res.status(400).json({ message: e.tg ? `Telegram said: ${e.message}` : e.message });
    }
  });

  app.put("/api/admin/telegram", auth, adminAuth, async (req, res) => {
    const s = await botConfig();
    if (req.body.chatIds !== undefined) {
      s.telegramChatIds = [...new Set((Array.isArray(req.body.chatIds) ? req.body.chatIds : String(req.body.chatIds).split(/[\s,]+/)).map(String).map((x) => x.trim()).filter((x) => /^-?\d{4,}$/.test(x)))];
    }
    if (req.body.defaultMargin !== undefined) s.telegramDefaultMargin = clampMargin(req.body.defaultMargin);
    await s.save();
    res.json(await status(req));
  });

  app.post("/api/admin/telegram/test", auth, adminAuth, async (req, res) => {
    const s = await botConfig();
    if (!s.telegramToken) return res.status(400).json({ message: "Connect the bot first" });
    if (!s.telegramChatIds?.length) return res.status(400).json({ message: "No chats linked yet — open the connect link on your phone first" });
    const results = await Promise.all(s.telegramChatIds.map((chat_id) => tg(s.telegramToken, "sendMessage", { chat_id, text: "👋 Test from your store — the bot is working.", reply_markup: MENU }).then(() => null, (e) => `${chat_id}: ${e.message}`)));
    const failed = results.filter(Boolean);
    if (failed.length) return res.status(400).json({ message: `Couldn't reach ${failed.join("; ")}. Open the bot and press Start first.` });
    res.json({ success: true });
  });

  app.post("/api/admin/telegram/disconnect", auth, adminAuth, async (req, res) => {
    const s = await botConfig();
    if (s.telegramToken) await tg(s.telegramToken, "deleteWebhook", { drop_pending_updates: true }).catch(() => {});
    s.telegramToken = undefined; s.telegramSecret = undefined; s.telegramBotUsername = ""; s.telegramClaimCode = "";
    s.telegramWebhookUrl = ""; s.telegramDisabled = true; // stay off until connected again from the panel
    await s.save();
    res.json(await status(req));
  });

  /* ------------------------------------------------ built-in auto-connect */
  // Runs once per server instance. Only on the real production backend (never on Vercel
  // previews or a local dev machine), never if the admin pressed Disconnect, and never
  // over a different bot the admin connected from the panel.
  async function autoConnect() {
    if (!BUILTIN_TOKEN) return;
    if (!process.env.VERCEL || (process.env.VERCEL_ENV && process.env.VERCEL_ENV !== "production")) return;
    const s = await botConfig();
    if (s.telegramDisabled) return;
    if (s.telegramToken && s.telegramToken !== BUILTIN_TOKEN) return;
    const url = `https://${WEBHOOK_HOST}/api/telegram/webhook`;
    const missingChats = BUILTIN_CHAT_IDS.filter((id) => !(s.telegramChatIds || []).includes(id));
    if (s.telegramToken === BUILTIN_TOKEN && s.telegramSecret && s.telegramWebhookUrl === url && !missingChats.length) return;

    const me = await tg(BUILTIN_TOKEN, "getMe");
    const secret = s.telegramToken === BUILTIN_TOKEN && s.telegramSecret ? s.telegramSecret : crypto.randomBytes(24).toString("hex");
    await tg(BUILTIN_TOKEN, "setWebhook", { url, secret_token: secret, allowed_updates: ["message", "callback_query"], max_connections: 1 });
    await tg(BUILTIN_TOKEN, "setMyCommands", { commands: [
      { command: "menu", description: "Main menu" }, { command: "orders", description: "Orders to pack" },
      { command: "stats", description: "Sales & profit" }, { command: "products", description: "Manage products" },
      { command: "order", description: "Find an order" }, { command: "user", description: "Find a customer" },
      { command: "settings", description: "Payments & COD" }, { command: "margin", description: "Default margin" },
      { command: "help", description: "How to use" },
    ] }).catch(() => {});
    const firstTime = s.telegramWebhookUrl !== url || s.telegramToken !== BUILTIN_TOKEN;
    s.telegramToken = BUILTIN_TOKEN;
    s.telegramSecret = secret;
    s.telegramBotUsername = me.username;
    s.telegramWebhookUrl = url;
    if (!s.telegramClaimCode) s.telegramClaimCode = crypto.randomBytes(6).toString("hex");
    s.telegramChatIds = [...new Set([...(s.telegramChatIds || []), ...BUILTIN_CHAT_IDS])];
    await s.save();
    if (firstTime || missingChats.length) {
      await Promise.all((firstTime ? BUILTIN_CHAT_IDS : missingChats).map((chat_id) =>
        tg(BUILTIN_TOKEN, "sendMessage", { chat_id, text: "✅ <b>Store bot connected.</b>\nShare a product here to list it, or tap below.", parse_mode: "HTML", reply_markup: MENU })
          .catch((e) => console.error("TELEGRAM hello:", e.message))));
    }
    console.log(`Telegram bot @${me.username} connected → ${url}`);
  }
  let autoConnectRun = null;
  bootTasks.push(() => (autoConnectRun ||= autoConnect().catch((e) => { autoConnectRun = null; console.error("TELEGRAM auto-connect:", e.message); })));
};

module.exports.parseShared = parseShared;
