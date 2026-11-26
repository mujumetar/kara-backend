// Accounts, checkout, payments (Razorpay + COD), order lifecycle and store settings.
// Registered from index.js via require("./commerce")(app, deps).
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");

const ORDER_STATUSES = ["Pending", "Confirmed", "Processing", "Shipped", "Delivered", "Cancelled"];
const CANCELLABLE = ["Pending", "Confirmed", "Processing"];
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

const escapeRegex = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const round2 = (n) => Math.round(Number(n) * 100) / 100;
const sha256 = (s) => crypto.createHash("sha256").update(String(s)).digest("hex");
const safeEqual = (a, b) => {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};
const inr = (n) => "₹" + Math.round(Number(n) || 0).toLocaleString("en-IN");

/* ------------------------------------------------------------ settings model */
const SettingSchema = new mongoose.Schema({
  key: { type: String, unique: true, default: "store" },
  codEnabled: { type: Boolean, default: true },
  onlineEnabled: { type: Boolean, default: true },
  codFee: { type: Number, default: 0, min: 0 },
  // Telegram bot (token and webhook secret never leave the server)
  telegramToken: { type: String, select: false },
  telegramSecret: { type: String, select: false },
  telegramBotUsername: String,
  telegramChatIds: { type: [String], default: [] },
  telegramClaimCode: String,
  telegramDefaultMargin: { type: Number, default: 30 },
  telegramWebhookUrl: String,
  telegramDisabled: { type: Boolean, default: false },
}, { timestamps: true });
const Setting = mongoose.models.Setting || mongoose.model("Setting", SettingSchema);

async function getSettings() {
  return (await Setting.findOne({ key: "store" })) || (await Setting.create({ key: "store" }));
}

module.exports = function registerCommerce(app, deps) {
  const { User, Product, Order, EmailTemplate, auth, adminAuth, sendEmail, getRazorpay, renderTemplate, upload, JWT_SECRET, SITE_URL } = deps;
  const hooks = deps.hooks || { orderConfirmed: [], orderCancelled: [] };
  // Awaited so notifications finish before the serverless request ends; never throws.
  const runHooks = async (name, ...args) => {
    await Promise.all((hooks[name] || []).map((fn) => Promise.resolve().then(() => fn(...args)).catch((e) => console.error(`hook ${name}:`, e.message))));
  };

  const RZP_KEY_ID = () => process.env.RAZORPAY_KEY || "rzp_test_RziTV0f7RSbzDC";
  const RZP_SECRET = () => process.env.RAZORPAY_SECRET || "9oRhO0RA8UZeq8DW78bVupv3";

  const signToken = (user) => jwt.sign({ id: user._id }, JWT_SECRET, { expiresIn: "30d" });
  const publicUser = (u) => {
    const o = u.toObject ? u.toObject() : { ...u };
    delete o.password; delete o.resetCodeHash; delete o.resetCodeExpires; delete o.resetAttempts;
    return o;
  };

  /* ------------------------------------------------------------- email helpers */
  const layout = (title, body) => `<!doctype html><html><body style="margin:0;background:#f6f6f8;font-family:Segoe UI,Arial,sans-serif;color:#16161d">
  <div style="max-width:560px;margin:24px auto;background:#fff;border-radius:16px;overflow:hidden;border:1px solid #e8e8ee">
  <div style="background:#d6246e;color:#fff;padding:20px 24px;font-weight:800;font-size:18px">sndropshipping</div>
  <div style="padding:24px"><h2 style="margin:0 0 12px;font-size:20px">${title}</h2>${body}</div>
  <div style="padding:16px 24px;background:#fafafa;color:#6b6b7b;font-size:12px">Questions? Reply to this email or visit <a href="${SITE_URL}" style="color:#d6246e">${SITE_URL.replace(/^https?:\/\//, "")}</a></div>
  </div></body></html>`;

  const itemsTable = (order) => `<table style="width:100%;border-collapse:collapse;font-size:14px">${order.products.map((p) =>
    `<tr><td style="padding:8px 0;border-bottom:1px solid #f1f1f5">${p.title}${p.size || p.color ? `<br><span style="color:#6b6b7b;font-size:12px">${[p.size, p.color].filter(Boolean).join(" · ")}</span>` : ""}</td>
     <td style="padding:8px 0;border-bottom:1px solid #f1f1f5;text-align:right;white-space:nowrap">${p.quantity} × ${inr(p.price)}</td></tr>`).join("")}
     <tr><td style="padding:10px 0;font-weight:700">Total</td><td style="padding:10px 0;text-align:right;font-weight:800">${inr(order.totalAmount)}</td></tr></table>`;

  // Use the admin's template for `key` when one exists, otherwise a built-in one. Never throws.
  async function notify(to, key, data, fallback) {
    if (!to) return;
    try {
      const t = await EmailTemplate.findOne({ key: key.toLowerCase(), isActive: true });
      if (t) await sendEmail({ to, subject: renderTemplate(t.subject, data), html: renderTemplate(t.html, data) });
      else await sendEmail({ to, subject: fallback.subject, html: layout(fallback.title, fallback.body) });
    } catch (e) {
      console.error(`EMAIL ${key} failed:`, e.message);
    }
  }

  const orderEmailData = (order, user) => ({
    name: user?.name || order.address?.fullName || "Customer",
    orderId: order.orderNumber || String(order._id),
    orderNumber: order.orderNumber || String(order._id).slice(-8).toUpperCase(),
    amount: order.totalAmount,
    status: order.status,
    trackingNumber: order.trackingNumber || "",
    courier: order.courier || "",
    orderUrl: `${SITE_URL}/orders/${order._id}`,
  });

  async function emailOrderConfirmed(order) {
    const user = await User.findById(order.userId);
    const d = orderEmailData(order, user);
    await notify(user?.email, "orderConfirmed", d, {
      subject: `Order ${d.orderNumber} confirmed`,
      title: `Thanks, ${d.name}! Your order is confirmed.`,
      body: `<p style="color:#3b3b48">Order <b>${d.orderNumber}</b> · ${order.paymentMethod === "cod" ? "Cash on delivery" : "Paid online"}</p>${itemsTable(order)}
             <p><a href="${d.orderUrl}" style="display:inline-block;background:#d6246e;color:#fff;text-decoration:none;padding:12px 20px;border-radius:10px;font-weight:700">Track your order</a></p>`,
    });
  }

  /* ------------------------------------------------------------- order helpers */
  const orderNumber = () => {
    const d = new Date();
    const ymd = `${String(d.getFullYear()).slice(2)}${String(d.getMonth() + 1).padStart(2, "0")}${String(d.getDate()).padStart(2, "0")}`;
    return `SN${ymd}${crypto.randomBytes(3).toString("hex").toUpperCase()}`;
  };

  const pushStatus = (order, status, note = "") => {
    order.status = status;
    order.statusHistory = [...(order.statusHistory || []), { status, note, at: new Date() }];
  };

  async function deductStock(order) {
    if (order.stockDeducted) return;
    for (const p of order.products) {
      if (!mongoose.isValidObjectId(p._id)) continue;
      await Product.updateOne({ _id: p._id }, { $inc: { stock: -p.quantity, baseOrderCount: p.quantity } });
    }
    await Product.updateMany({ _id: { $in: order.products.map((p) => p._id).filter(mongoose.isValidObjectId) }, stock: { $lt: 0 } }, { $set: { stock: 0 } });
    order.stockDeducted = true;
  }

  async function restock(order) {
    if (!order.stockDeducted) return;
    for (const p of order.products) {
      if (!mongoose.isValidObjectId(p._id)) continue;
      await Product.updateOne({ _id: p._id }, { $inc: { stock: p.quantity, baseOrderCount: -p.quantity } });
    }
    order.stockDeducted = false;
  }

  // Idempotent: safe to call from both the browser callback and the webhook.
  async function markPaid(order, paymentId, note = "Payment received") {
    if (order.paymentStatus === "Paid") return order;
    order.paymentStatus = "Paid";
    order.razorpayPaymentId = paymentId;
    order.paymentId = paymentId;
    if (order.status === "Pending") pushStatus(order, "Confirmed", note);
    await deductStock(order);
    await order.save();
    await User.updateOne({ _id: order.userId }, { $set: { cart: [] } });
    await emailOrderConfirmed(order);
    await runHooks("orderConfirmed", order);
    return order;
  }

  async function confirmCod(order) {
    if (order.status !== "Pending") return order;
    order.paymentMethod = "cod";
    order.paymentStatus = "COD";
    order.paymentId = "COD";
    pushStatus(order, "Confirmed", "Cash on delivery order placed");
    await deductStock(order);
    await order.save();
    await User.updateOne({ _id: order.userId }, { $set: { cart: [] } });
    await emailOrderConfirmed(order);
    await runHooks("orderConfirmed", order);
    return order;
  }

  async function createRazorpayOrder(order) {
    const rzpOrder = await getRazorpay().orders.create({
      amount: Math.round(order.totalAmount * 100),
      currency: "INR",
      receipt: order.orderNumber || String(order._id).slice(-12),
      notes: { orderId: String(order._id), orderNumber: order.orderNumber || "" },
    });
    order.razorpayOrderId = rzpOrder.id;
    await order.save();
    return rzpOrder;
  }

  const rzpPayload = (order, user) => ({
    keyId: RZP_KEY_ID(),
    razorpayOrderId: order.razorpayOrderId,
    amount: Math.round(order.totalAmount * 100),
    currency: "INR",
    orderId: order._id,
    orderNumber: order.orderNumber,
    prefill: { name: order.address?.fullName || user?.name, email: user?.email, contact: order.address?.phone || user?.phone },
  });

  async function cancelOrder(order, by, reason) {
    if (order.status === "Cancelled") return order;
    // Online payment already taken → refund through Razorpay; leave a flag for the admin if that fails.
    if (order.paymentStatus === "Paid" && order.razorpayPaymentId) {
      try {
        const refund = await getRazorpay().payments.refund(order.razorpayPaymentId, { amount: Math.round(order.totalAmount * 100), notes: { orderNumber: order.orderNumber || "" } });
        order.refundId = refund.id;
        order.paymentStatus = "Refunded";
      } catch (e) {
        console.error("REFUND failed:", e?.error?.description || e.message);
        order.paymentStatus = "Refund pending";
      }
    }
    await restock(order);
    order.cancelReason = reason || "";
    pushStatus(order, "Cancelled", `Cancelled by ${by}${reason ? `: ${reason}` : ""}`);
    await order.save();
    const user = await User.findById(order.userId);
    const d = orderEmailData(order, user);
    await notify(user?.email, "orderCancelled", d, {
      subject: `Order ${d.orderNumber} cancelled`,
      title: "Your order has been cancelled",
      body: `<p>Order <b>${d.orderNumber}</b> was cancelled${reason ? ` (${reason})` : ""}.</p>${order.paymentStatus === "Refunded" ? `<p>Your refund of <b>${inr(order.totalAmount)}</b> has been started and usually reaches your account in 5–7 working days.</p>` : order.paymentStatus === "Refund pending" ? "<p>We'll process your refund shortly.</p>" : ""}`,
    });
    await runHooks("orderCancelled", order, by);
    return order;
  }

  const ownOrder = async (req, res) => {
    if (!mongoose.isValidObjectId(req.params.id || req.body.orderId)) { res.status(400).json({ message: "Invalid order" }); return null; }
    const order = await Order.findById(req.params.id || req.body.orderId);
    if (!order || (String(order.userId) !== String(req.user.id) && req.user.role !== "admin")) {
      res.status(404).json({ message: "Order not found" });
      return null;
    }
    return order;
  };

  /* ============================================================== ACCOUNTS */
  app.post("/api/register", async (req, res) => {
    try {
      const name = String(req.body.name || "").trim();
      const email = String(req.body.email || "").trim().toLowerCase();
      const password = String(req.body.password || "");
      const phone = String(req.body.phone || "").trim();
      if (!name) return res.status(400).json({ message: "Please enter your name" });
      if (!EMAIL_RE.test(email)) return res.status(400).json({ message: "Please enter a valid email" });
      if (password.length < 6) return res.status(400).json({ message: "Password must be at least 6 characters" });
      if (await User.findOne({ email: new RegExp(`^${escapeRegex(email)}$`, "i") })) {
        return res.status(400).json({ message: "An account with this email already exists. Sign in instead." });
      }
      // Only whitelisted fields — role/supercoins/isBanned can never come from the client
      const user = await User.create({ name, email, phone, password: await bcrypt.hash(password, 10) });
      notify(email, "welcomeuser", { name, websiteUrl: SITE_URL, year: new Date().getFullYear() }, {
        subject: "Welcome to sndropshipping", title: `Welcome, ${name}!`,
        body: `<p>Your account is ready. Start shopping at <a href="${SITE_URL}" style="color:#d6246e">${SITE_URL.replace(/^https?:\/\//, "")}</a>.</p>`,
      });
      res.json({ token: signToken(user), user: publicUser(user) });
    } catch (error) {
      console.error("REGISTER ERROR:", error.message);
      if (error.code === 11000) return res.status(400).json({ message: "An account with this email already exists" });
      res.status(500).json({ message: "Couldn't create your account. Please try again." });
    }
  });

  app.post("/api/login", async (req, res) => {
    try {
      const email = String(req.body.email || "").trim();
      const password = String(req.body.password || "");
      if (!email || !password) return res.status(400).json({ message: "Enter your email and password" });
      const user = await User.findOne({ email: new RegExp(`^${escapeRegex(email)}$`, "i") }).select("+password");
      // Same message for unknown email and wrong password (no account enumeration)
      if (!user || !user.password || !(await bcrypt.compare(password, user.password))) {
        return res.status(400).json({ message: "Incorrect email or password" });
      }
      if (user.isBanned) return res.status(403).json({ message: "This account has been suspended. Contact support." });
      res.json({ token: signToken(user), user: publicUser(user) });
    } catch (error) {
      console.error("LOGIN ERROR:", error.message);
      res.status(500).json({ message: "Sign-in failed. Please try again." });
    }
  });

  app.post("/api/auth/forgot", async (req, res) => {
    const generic = { success: true, message: "If an account exists for that email, a 6-digit code has been sent." };
    try {
      const email = String(req.body.email || "").trim();
      const user = await User.findOne({ email: new RegExp(`^${escapeRegex(email)}$`, "i") }).select("+resetCodeExpires");
      if (!user) return res.json(generic);
      // At most one code per minute
      if (user.resetCodeExpires && user.resetCodeExpires - Date.now() > 14 * 60 * 1000) return res.json(generic);
      const code = String(crypto.randomInt(100000, 1000000));
      user.resetCodeHash = sha256(`${user._id}:${code}`);
      user.resetCodeExpires = new Date(Date.now() + 15 * 60 * 1000);
      user.resetAttempts = 0;
      await user.save();
      await notify(user.email, "passwordReset", { name: user.name, code }, {
        subject: `${code} is your sndropshipping reset code`,
        title: "Reset your password",
        body: `<p>Use this code to set a new password. It expires in 15 minutes.</p>
               <p style="font-size:32px;font-weight:800;letter-spacing:8px;margin:16px 0">${code}</p>
               <p style="color:#6b6b7b;font-size:13px">Didn't ask for this? You can ignore this email — your password won't change.</p>`,
      });
      res.json(generic);
    } catch (error) {
      console.error("FORGOT ERROR:", error.message);
      res.json(generic);
    }
  });

  app.post("/api/auth/reset", async (req, res) => {
    try {
      const email = String(req.body.email || "").trim();
      const code = String(req.body.code || "").trim();
      const password = String(req.body.password || "");
      if (password.length < 6) return res.status(400).json({ message: "Password must be at least 6 characters" });
      const user = await User.findOne({ email: new RegExp(`^${escapeRegex(email)}$`, "i") })
        .select("+resetCodeHash +resetCodeExpires +resetAttempts");
      const invalid = () => res.status(400).json({ message: "That code is wrong or has expired. Request a new one." });
      if (!user || !user.resetCodeHash || !user.resetCodeExpires || user.resetCodeExpires < new Date()) return invalid();
      if ((user.resetAttempts || 0) >= 5) return res.status(429).json({ message: "Too many attempts. Request a new code." });
      if (!safeEqual(user.resetCodeHash, sha256(`${user._id}:${code}`))) {
        user.resetAttempts = (user.resetAttempts || 0) + 1;
        await user.save();
        return invalid();
      }
      user.password = await bcrypt.hash(password, 10);
      user.resetCodeHash = undefined;
      user.resetCodeExpires = undefined;
      user.resetAttempts = 0;
      await user.save();
      if (user.isBanned) return res.status(403).json({ message: "This account has been suspended." });
      res.json({ token: signToken(user), user: publicUser(user) });
    } catch (error) {
      console.error("RESET ERROR:", error.message);
      res.status(500).json({ message: "Couldn't reset password. Please try again." });
    }
  });

  app.post("/api/auth/change-password", auth, async (req, res) => {
    try {
      const { currentPassword = "", newPassword = "" } = req.body;
      if (String(newPassword).length < 6) return res.status(400).json({ message: "New password must be at least 6 characters" });
      const user = await User.findById(req.user.id).select("+password");
      if (!(await bcrypt.compare(String(currentPassword), user.password || ""))) {
        return res.status(400).json({ message: "Current password is incorrect" });
      }
      user.password = await bcrypt.hash(String(newPassword), 10);
      await user.save();
      res.json({ success: true });
    } catch (error) {
      res.status(500).json({ message: "Couldn't change password" });
    }
  });

  app.get("/api/profile", auth, async (req, res) => {
    try {
      const user = await User.findById(req.user.id);
      const orders = await Order.find({ userId: req.user.id }).sort({ createdAt: -1 });
      res.json({ ...publicUser(user), orders });
    } catch (error) {
      res.status(500).json({ message: "Failed to fetch profile" });
    }
  });

  app.put("/api/profile", auth, upload.single("profileImage"), async (req, res) => {
    try {
      const update = {};
      if (typeof req.body.name === "string" && req.body.name.trim()) update.name = req.body.name.trim().slice(0, 80);
      if (typeof req.body.phone === "string") update.phone = req.body.phone.trim().slice(0, 15);
      if (req.file) update.profileImage = req.file.path;
      const user = await User.findByIdAndUpdate(req.user.id, update, { new: true });
      res.json(publicUser(user));
    } catch (error) {
      res.status(500).json({ message: "Failed to update profile" });
    }
  });

  /* ============================================================== SETTINGS */
  const publicSettings = (s) => ({
    codEnabled: s.codEnabled,
    onlineEnabled: s.onlineEnabled,
    codFee: s.codFee || 0,
    razorpayMode: RZP_KEY_ID().startsWith("rzp_live_") ? "live" : "test",
  });

  app.get("/api/settings", async (req, res) => {
    try { res.json(publicSettings(await getSettings())); }
    catch { res.json({ codEnabled: true, onlineEnabled: true, codFee: 0, razorpayMode: "test" }); }
  });

  app.get("/api/admin/settings", auth, adminAuth, async (req, res) => {
    const s = await getSettings();
    res.json({ ...publicSettings(s), webhookConfigured: Boolean(process.env.RAZORPAY_WEBHOOK_SECRET), webhookUrl: `${req.protocol}://${req.get("host")}/api/payment/webhook` });
  });

  app.put("/api/admin/settings", auth, adminAuth, async (req, res) => {
    const s = await getSettings();
    if (typeof req.body.codEnabled === "boolean") s.codEnabled = req.body.codEnabled;
    if (typeof req.body.onlineEnabled === "boolean") s.onlineEnabled = req.body.onlineEnabled;
    if (req.body.codFee !== undefined) s.codFee = Math.max(0, Number(req.body.codFee) || 0);
    if (!s.codEnabled && !s.onlineEnabled) return res.status(400).json({ message: "Keep at least one payment method on" });
    await s.save();
    res.json(publicSettings(s));
  });

  /* ============================================================== CHECKOUT */
  app.post("/api/checkout", auth, async (req, res) => {
    try {
      const method = req.body.paymentMethod === "cod" ? "cod" : "online";
      const settings = await getSettings();
      if (method === "cod" && !settings.codEnabled) return res.status(400).json({ message: "Cash on delivery isn't available right now" });
      if (method === "online" && !settings.onlineEnabled) return res.status(400).json({ message: "Online payment isn't available right now" });

      const a = req.body.address || {};
      const address = {
        fullName: String(a.fullName || "").trim(),
        phone: String(a.phone || "").replace(/\D/g, "").slice(-10),
        addressLine: String(a.addressLine || "").trim(),
        city: String(a.city || "").trim(),
        state: String(a.state || "").trim(),
        pincode: String(a.pincode || "").trim(),
        country: String(a.country || "India").trim(),
      };
      const user = await User.findById(req.user.id);
      if (!address.phone && user.phone) address.phone = String(user.phone).replace(/\D/g, "").slice(-10);
      if (!address.fullName || !address.addressLine || !address.city) return res.status(400).json({ message: "Please complete your delivery address" });
      if (!/^\d{6}$/.test(address.pincode)) return res.status(400).json({ message: "Please enter a valid 6-digit pincode" });
      if (!/^\d{10}$/.test(address.phone)) return res.status(400).json({ message: "Please add a 10-digit mobile number for delivery updates" });
      if (!user.cart?.length) return res.status(400).json({ message: "Your cart is empty" });

      const dbProducts = await Product.find({ _id: { $in: user.cart.map((i) => i.productId).filter(mongoose.isValidObjectId) } }).select("+costPrice +sourceUrl");
      const byId = Object.fromEntries(dbProducts.map((p) => [String(p._id), p]));
      const products = [];
      for (const item of user.cart) {
        const p = byId[item.productId];
        if (!p) continue;
        const qty = Math.max(1, Number(item.quantity) || 1);
        if (typeof p.stock === "number" && p.stock < qty) {
          return res.status(409).json({ message: p.stock > 0 ? `Only ${p.stock} left of “${p.title}”. Please reduce the quantity.` : `“${p.title}” just went out of stock. Please remove it from your cart.` });
        }
        products.push({
          _id: String(p._id), title: p.title, price: Number(p.price), quantity: qty, image: p.images?.[0],
          size: item.size || "", color: item.color || "",
          costPrice: p.costPrice ?? p.wholesalePrice ?? null, sourceUrl: p.sourceUrl || null,
        });
      }
      if (!products.length) return res.status(400).json({ message: "Products in your cart are no longer available" });

      const subtotal = products.reduce((s, p) => s + p.price * p.quantity, 0);
      const codFee = method === "cod" ? settings.codFee || 0 : 0;
      const totalAmount = round2(subtotal + codFee);
      const totalCost = products.reduce((s, p) => s + (p.costPrice ?? p.price) * p.quantity, 0);

      // Re-use this customer's unpaid order instead of piling up abandoned ones
      let order = await Order.findOne({ userId: user._id, status: "Pending", paymentStatus: "Pending" });
      const fields = {
        products, address, subtotal, codFee, totalAmount, totalCost,
        profit: round2(totalAmount - codFee - totalCost),
        paymentMethod: method, razorpayOrderId: null,
      };
      if (order) order.set(fields);
      else order = new Order({ ...fields, userId: user._id, orderNumber: orderNumber(), status: "Pending", paymentStatus: "Pending", statusHistory: [{ status: "Pending", note: "Order created", at: new Date() }] });
      await order.save();

      // Remember the address for next time
      const key = (x) => `${x.fullName}|${x.addressLine}|${x.pincode}`.toLowerCase();
      if (!(user.addresses || []).some((x) => key(x) === key(address))) {
        await User.updateOne({ _id: user._id }, { $push: { addresses: address } });
      }

      if (method === "cod") {
        await confirmCod(order);
        return res.json({ success: true, paymentMethod: "cod", orderId: order._id, orderNumber: order.orderNumber, amount: totalAmount });
      }

      try {
        await createRazorpayOrder(order);
      } catch (e) {
        console.error("RAZORPAY create:", e?.error || e.message);
        return res.status(502).json({ message: "Online payment is unavailable right now. Please try again or choose cash on delivery.", orderId: order._id });
      }
      res.json({ success: true, paymentMethod: "online", ...rzpPayload(order, user) });
    } catch (error) {
      console.error("CHECKOUT ERROR:", error);
      res.status(500).json({ message: "Checkout failed. Please try again." });
    }
  });

  /* ============================================================== PAYMENTS */
  // Retry payment for an unpaid order (e.g. customer closed the Razorpay window)
  app.post("/api/payment/create-order", auth, async (req, res) => {
    try {
      const order = await ownOrder(req, res);
      if (!order) return;
      if (order.paymentStatus === "Paid") return res.status(400).json({ message: "This order is already paid" });
      if (order.status !== "Pending") return res.status(400).json({ message: "This order can't be paid anymore" });
      order.paymentMethod = "online";
      await createRazorpayOrder(order);
      res.json(rzpPayload(order, await User.findById(order.userId)));
    } catch (error) {
      console.error("RAZORPAY create-order:", error?.error || error.message);
      res.status(502).json({ message: "Online payment is unavailable right now", detail: error?.error?.description || error.message });
    }
  });

  app.post("/api/payment/verify", auth, async (req, res) => {
    try {
      const { razorpay_order_id, razorpay_payment_id, razorpay_signature } = req.body;
      const order = await ownOrder(req, res);
      if (!order) return;
      if (!razorpay_order_id || razorpay_order_id !== order.razorpayOrderId) return res.status(400).json({ message: "Payment doesn't match this order" });
      const expected = crypto.createHmac("sha256", RZP_SECRET()).update(`${razorpay_order_id}|${razorpay_payment_id}`).digest("hex");
      if (!safeEqual(expected, razorpay_signature || "")) return res.status(400).json({ message: "Payment verification failed" });
      await markPaid(order, razorpay_payment_id, "Paid online via Razorpay");
      res.json({ success: true, orderId: order._id, orderNumber: order.orderNumber });
    } catch (error) {
      console.error("VERIFY ERROR:", error);
      res.status(500).json({ message: "Payment verification failed" });
    }
  });

  // Server-to-server confirmation from Razorpay — catches payments where the customer closed the tab.
  app.post("/api/payment/webhook", async (req, res) => {
    const secret = process.env.RAZORPAY_WEBHOOK_SECRET;
    if (!secret) return res.status(503).json({ message: "Webhook not configured" });
    const sig = req.headers["x-razorpay-signature"];
    const expected = crypto.createHmac("sha256", secret).update(req.rawBody || Buffer.from("")).digest("hex");
    if (!sig || !safeEqual(expected, sig)) return res.status(400).json({ message: "Bad signature" });
    try {
      const { event, payload } = req.body;
      const payment = payload?.payment?.entity;
      const rzpOrderId = payment?.order_id || payload?.order?.entity?.id;
      if (rzpOrderId) {
        const order = await Order.findOne({ razorpayOrderId: rzpOrderId });
        if (order && (event === "payment.captured" || event === "order.paid")) await markPaid(order, payment?.id || order.razorpayPaymentId, "Payment confirmed by Razorpay");
        if (order && event === "payment.failed" && order.paymentStatus === "Pending") {
          order.lastPaymentError = payment?.error_description || "Payment failed";
          await order.save();
        }
      }
      res.json({ ok: true });
    } catch (e) {
      console.error("WEBHOOK ERROR:", e);
      res.status(500).json({ message: "Webhook handling failed" });
    }
  });

  // Kept for older clients: confirm an existing unpaid order as cash on delivery
  app.post("/api/payment/cod", auth, async (req, res) => {
    try {
      const order = await ownOrder(req, res);
      if (!order) return;
      if (!(await getSettings()).codEnabled) return res.status(400).json({ message: "Cash on delivery isn't available right now" });
      if (order.paymentStatus === "Paid") return res.status(400).json({ message: "This order is already paid" });
      await confirmCod(order);
      res.json({ success: true, order });
    } catch (error) {
      res.status(500).json({ message: "COD confirmation failed" });
    }
  });

  /* ============================================================== ORDERS */
  app.get("/api/orders", auth, async (req, res) => {
    try { res.json(await Order.find({ userId: req.user.id }).sort({ createdAt: -1 }).select("-products.costPrice -products.sourceUrl -totalCost -profit")); }
    catch { res.status(500).json({ message: "Failed to fetch orders" }); }
  });

  app.get("/api/orders/:id", auth, async (req, res) => {
    try {
      const order = await ownOrder(req, res);
      if (!order) return;
      const o = order.toObject();
      if (req.user.role !== "admin") {
        delete o.totalCost; delete o.profit;
        o.products = o.products.map(({ costPrice, sourceUrl, ...p }) => p);
      }
      res.json(o);
    } catch { res.status(500).json({ message: "Failed to fetch order" }); }
  });

  app.post("/api/orders/:id/cancel", auth, async (req, res) => {
    try {
      const order = await ownOrder(req, res);
      if (!order) return;
      if (!CANCELLABLE.includes(order.status)) return res.status(400).json({ message: `Orders that are ${order.status.toLowerCase()} can't be cancelled` });
      await cancelOrder(order, "customer", String(req.body.reason || "").slice(0, 200));
      res.json({ success: true, order });
    } catch (error) {
      console.error("CANCEL ERROR:", error);
      res.status(500).json({ message: "Couldn't cancel the order" });
    }
  });

  /* ============================================================== ADMIN ORDERS */
  app.get("/api/admin/orders", auth, adminAuth, async (req, res) => {
    try {
      const { search, status } = req.query;
      const filter = {};
      if (status && ORDER_STATUSES.includes(status)) filter.status = status;
      if (search) {
        const rx = new RegExp(escapeRegex(search), "i");
        const users = await User.find({ $or: [{ name: rx }, { email: rx }] }).select("_id");
        filter.$or = [{ orderNumber: rx }, { "address.fullName": rx }, { "address.phone": rx }, { userId: { $in: users.map((u) => u._id) } }];
        if (mongoose.isValidObjectId(search)) filter.$or.push({ _id: search });
      }
      res.json(await Order.find(filter).sort({ createdAt: -1 }).limit(500).populate("userId", "name email phone"));
    } catch (error) {
      console.error(error);
      res.status(500).json({ message: "Failed to fetch admin orders" });
    }
  });

  async function adminSetStatus(order, status, { trackingNumber, courier, note } = {}) {
    if (!ORDER_STATUSES.includes(status)) throw Object.assign(new Error("Invalid status"), { status: 400 });
    if (typeof trackingNumber === "string") order.trackingNumber = trackingNumber.trim();
    if (typeof courier === "string") order.courier = courier.trim();
    if (status === "Cancelled") return cancelOrder(order, "store", note);
    if (order.status === "Cancelled") throw Object.assign(new Error("Cancelled orders can't be reopened"), { status: 400 });
    if (status !== order.status) {
      pushStatus(order, status, note || "");
      if (status !== "Pending") await deductStock(order);
      if (status === "Delivered" && order.paymentMethod === "cod") order.paymentStatus = "Paid";
    }
    await order.save();

    if (["Shipped", "Delivered"].includes(status)) {
      const user = await User.findById(order.userId);
      const d = orderEmailData(order, user);
      await notify(user?.email, status === "Shipped" ? "orderShipped" : "orderDelivered", d, status === "Shipped"
        ? { subject: `Order ${d.orderNumber} has shipped`, title: "Your order is on the way 🚚",
            body: `<p>Order <b>${d.orderNumber}</b> has been shipped${order.courier ? ` with <b>${order.courier}</b>` : ""}.</p>${order.trackingNumber ? `<p>Tracking number: <b>${order.trackingNumber}</b></p>` : ""}<p><a href="${d.orderUrl}" style="color:#d6246e">View order</a></p>` }
        : { subject: `Order ${d.orderNumber} delivered`, title: "Delivered! 🎉",
            body: `<p>Order <b>${d.orderNumber}</b> has been delivered. We hope you love it — you can rate it from <a href="${d.orderUrl}" style="color:#d6246e">your order page</a>.</p>` });
    }
    return order;
  }

  app.patch("/api/admin/orders/:id/status", auth, adminAuth, async (req, res) => {
    try {
      const order = await Order.findById(req.params.id);
      if (!order) return res.status(404).json({ message: "Order not found" });
      const { status, trackingNumber, courier, note } = req.body;
      res.json(await adminSetStatus(order, status, { trackingNumber, courier, note }));
    } catch (error) {
      if (error.status) return res.status(error.status).json({ message: error.message });
      console.error(error);
      res.status(500).json({ message: "Failed to update order status" });
    }
  });

  return { adminSetStatus, cancelOrder, getSettings, publicSettings, Setting };
};

module.exports.Setting = Setting;
