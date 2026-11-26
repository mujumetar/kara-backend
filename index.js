const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const multer = require("multer");
const Razorpay = require("razorpay");
const crypto = require("crypto");
const { CloudinaryStorage } = require("multer-storage-cloudinary");
const cloudinary = require("cloudinary").v2;
const twilio = require("twilio");
const nodemailer = require("nodemailer");
const cors = require("cors");
const serverless = require("serverless-http");
require('dotenv').config();
const { importFromUrl } = require("./importer");
const app = express();

/* ================= BULLETPROOF CORS MIDDLEWARE ================= */
const allowedOrigins = [
  "https://www.sndropshipping.com",
  "https://sndropshipping.com",
  "https://kara-ent.vercel.app",
  "http://127.0.0.1:5173",
  "http://localhost:5174",
  "http://127.0.0.1:5174",
  "http://localhost:5175",
  "http://127.0.0.1:5175",
];

app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin && (allowedOrigins.includes(origin) || origin.endsWith(".vercel.app") || origin.includes("localhost") || origin.includes("127.0.0.1"))) {
    res.setHeader("Access-Control-Allow-Origin", origin);
  } else if (origin) {
    res.setHeader("Access-Control-Allow-Origin", origin);
  } else {
    res.setHeader("Access-Control-Allow-Origin", "*");
  }
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Requested-With, Accept, Origin");
  res.setHeader("Access-Control-Allow-Credentials", "true");

  // Instantly respond 200 to OPTIONS preflight requests so Vercel serverless never blocks them
  if (req.method === "OPTIONS") {
    return res.status(200).end();
  }
  next();
});

app.use(express.json({ limit: "20mb" }));
app.use(express.urlencoded({ extended: true, limit: "20mb" }));

// Ensure DB is connected before every request
app.use(async (req, res, next) => {
  try {
    await dbConnect();
    next();
  } catch (err) {
    console.error("DB connection failed:", err.message);
    res.status(503).json({ message: "Database unavailable", detail: err.message });
  }
});

/* ================= CONFIG ================= */
const JWT_SECRET = process.env.JWT_SECRET || "flipkart_secret";

// Lazy-initialize Twilio — only when SMS is actually needed
let _twilioClient = null;
const getTwilioClient = () => {
  if (!_twilioClient) {
    _twilioClient = twilio(
      process.env.TWILIO_SID || 'AC8cef5806b7ff1158a3f8b1cab10d580f',
      process.env.TWILIO_AUTH_TOKEN || '91f6a0ce2de2d16e683620c6049f76bb'
    );
  }
  return _twilioClient;
};
const TWILIO_PHONE = process.env.TWILIO_PHONE || '+12055457341';


/* ================= CLOUDINARY ================= */
cloudinary.config({
  cloud_name: process.env.CLOUDINARY_NAME || "dlzy4t3i3",
  api_key: process.env.CLOUDINARY_KEY || "983945937919249",
  api_secret: process.env.CLOUDINARY_SECRET || "_DmbWP5XAr0O1ji7uubfb86rZbY",
});

let storage;
try {
  storage = new CloudinaryStorage({
    cloudinary,
    params: { folder: "flipkart", allowed_formats: ["jpg", "png", "jpeg"] },
  });
} catch (e) {
  console.error("Cloudinary storage init failed:", e.message);
  storage = multer.memoryStorage();
}

const upload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024 }
});


/* ================= RAZORPAY ================= */
// Lazy-initialize Razorpay — only when payment routes are called
let _razorpay = null;
const getRazorpay = () => {
  if (!_razorpay) {
    _razorpay = new Razorpay({
      key_id: process.env.RAZORPAY_KEY || "rzp_test_RziTV0f7RSbzDC",
      key_secret: process.env.RAZORPAY_SECRET || "9oRhO0RA8UZeq8DW78bVupv3"
    });
  }
  return _razorpay;
};

/* ================= MODELS ================= */
const UserSchema = new mongoose.Schema({
  name: String,
  email: { type: String, unique: true },
  password: String,
  phone: String,
  role: { type: String, default: "user" },
  isBanned: { type: Boolean, default: false },
  profileImage: String,
  supercoins: { type: Number, default: 0 },
  addresses: { type: Array, default: [] },
  cart: [{
    key: String, // productId|size|color — one line per variant
    productId: String,
    title: String,
    price: Number,
    quantity: { type: Number, default: 1 },
    image: String,
    size: String,
    color: String
  }]
}, { timestamps: true });

const User = mongoose.models.User || mongoose.model("User", UserSchema);

const CategorySchema = new mongoose.Schema({
  name: String,
  subcategories: [String]
});
const Category = mongoose.models.Category || mongoose.model("Category", CategorySchema);

const ProductSchema = new mongoose.Schema({
  title: { type: String, required: true },
  price: { type: Number, required: true },
  wholesalePrice: { type: Number, default: null },
  mrp: { type: Number, default: null },
  // Reseller fields — never sent to the public storefront (select:false)
  costPrice: { type: Number, default: null, select: false },
  marginPercent: { type: Number, default: null, select: false },
  sourceUrl: { type: String, default: null, select: false },
  sourcePlatform: { type: String, default: null, select: false },
  images: [String],
  category: String,
  subcategory: String,
  description: String,
  stock: Number,
  sizes: [String],
  colors: [String],
  baseOrderCount: { type: Number, default: 0 },
  reviews: [{
    userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    name: String,
    rating: { type: Number, min: 1, max: 5 },
    comment: String,
    isAdminReview: { type: Boolean, default: false },
    comments: [{
      userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
      name: String,
      comment: String,
      createdAt: { type: Date, default: Date.now }
    }],
    createdAt: { type: Date, default: Date.now }
  }],
  avgRating: { type: Number, default: 0 }
}, { timestamps: true });

const Product = mongoose.models.Product || mongoose.model("Product", ProductSchema);

const renderTemplate = (html, data = {}) => html.replace(/\{\{(.*?)\}\}/g, (_, key) => data[key.trim()] ?? "");

const OrderSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: "User" },
  products: [{
    _id: String,
    title: String,
    price: Number,
    quantity: Number,
    image: String,
    size: String,
    color: String,
    costPrice: Number,
    sourceUrl: String
  }],
  address: Object,
  totalCost: { type: Number, default: 0 },
  profit: { type: Number, default: 0 },
  paymentId: String,
  totalAmount: { type: Number, required: true },
  status: {
    type: String,
    enum: ["Pending", "Processing", "Confirmed", "Shipped", "Delivered"],
    default: "Pending"
  }
}, { timestamps: true });

const Order = mongoose.models.Order || mongoose.model("Order", OrderSchema);

const SliderSchema = new mongoose.Schema({
  title: String,
  image: String,
  link: String
});
const Slider = mongoose.models.Slider || mongoose.model("Slider", SliderSchema);


let cached = global.mongoose;
if (!cached) cached = global.mongoose = { conn: null, promise: null };

async function dbConnect() {
  if (cached.conn) return cached.conn;

  const uri = process.env.MONGO_URI || "mongodb+srv://muzammilmetar82_db_user:3oc9jc3eQT7SD5oQ@kara.nwlx3hc.mongodb.net/?appName=kara";

  if (!cached.promise) {
    cached.promise = mongoose.connect(uri, {
      maxPoolSize: 10,
      serverSelectionTimeoutMS: 30000,
      socketTimeoutMS: 45000,
    }).then(m => {
      console.log("MongoDB connected");
      return m;
    }).catch(err => {
      cached.promise = null;
      throw err;
    });
  }

  try {
    cached.conn = await cached.promise;
  } catch (err) {
    cached.promise = null;
    throw err;
  }
  return cached.conn;
}


const EmailTemplateSchema = new mongoose.Schema({
  name: { type: String, required: true },
  key: { type: String, required: true, unique: true, trim: true, lowercase: true },
  subject: { type: String, required: true },
  html: { type: String, required: true },
  variables: [String],
  isActive: { type: Boolean, default: true },
  type: { type: String, enum: ["transactional", "marketing"], default: "transactional", required: true }
}, { timestamps: true });

const EmailTemplate = mongoose.models.EmailTemplate || mongoose.model("EmailTemplate", EmailTemplateSchema);

/* ================= MIDDLEWARE ================= */
const auth = async (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).json({ message: "No token" });
  const token = authHeader.startsWith("Bearer ") ? authHeader.split(" ")[1] : authHeader;
  try {
    await dbConnect();
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await User.findById(decoded.id);
    if (!user) return res.status(401).json({ message: "User not found" });
    if (user.isBanned) return res.status(403).json({ message: "User is banned" });
    req.user = { id: user._id };
    next();
  } catch (err) {
    res.status(401).json({ message: "Invalid token" });
  }
};

const adminAuth = async (req, res, next) => {
  try {
    await dbConnect();
    const user = await User.findById(req.user.id);
    if (!user || user.role !== "admin")
      return res.status(403).json({ message: "Admin only" });
    next();
  } catch (err) {
    res.status(500).json({ message: "Admin auth failed" });
  }
};


/* ================= EMAIL ================= */
const mailer = nodemailer.createTransport({
  service: "gmail",
  auth: {
    user: process.env.MAIL_USER || "karaentonline@gmail.com",
    pass: process.env.MAIL_PASS || "qayz eeiy xika wayy"
  }
});
const sendEmail = async ({ to, subject, html }) => {
  await mailer.sendMail({ from: `"Kara Store" <no-reply@karaenterprises.com>`, to, subject, html });
};

/* ================= ROUTES ================= */
/* ---------- HEALTH CHECK ---------- */
app.get("/api/health", async (req, res) => {
  try {
    await dbConnect();
    res.json({ status: "ok", db: "connected" });
  } catch (err) {
    res.status(500).json({ status: "error", message: err.message });
  }
});

/* ---------- AUTH ---------- */
app.post("/api/register", async (req, res) => {
  try {
    await dbConnect();
    const hashed = await bcrypt.hash(req.body.password, 10);
    const user = await User.create({ ...req.body, password: hashed });

    // WELCOME EMAIL
    try {
      const template = await EmailTemplate.findOne({ key: "welcomeuser", isActive: true });
      if (template) {
        const html = renderTemplate(template.html, {
          name: user.name || "Customer",
          websiteUrl: "https://karaenterprises.com",
          year: new Date().getFullYear()
        });
        await sendEmail({ to: user.email, subject: template.subject, html });
      }
    } catch (emailError) {
      console.error("WELCOME EMAIL ERROR:", emailError);
    }

    res.json(user);
  } catch (error) {
    console.error("REGISTER ERROR:", error);
    if (error.code === 11000) res.status(400).json({ message: "Email already exists" });
    else res.status(500).json({ message: "Failed to register user", detail: error.message });
  }
});

app.post("/api/login", async (req, res) => {
  try {
    await dbConnect();
    console.log("Login payload:", req.body);

    const user = await User.findOne({ email: req.body.email });
    if (!user) return res.status(400).json({ message: "User not found" });
    if (user.isBanned) return res.status(403).json({ message: "Your account is banned" });

    const match = await bcrypt.compare(req.body.password, user.password);
    if (!match) return res.status(400).json({ message: "Wrong password" });

    const token = jwt.sign({ id: user._id }, JWT_SECRET, { expiresIn: "7d" });
    res.json({ token, user });
  } catch (error) {
    console.error("LOGIN ERROR:", error);
    res.status(500).json({ message: error.message });
  }
});

app.get("/api/admin/users", auth, adminAuth, async (req, res) => {
  try {
    const { search } = req.query;
    let filter = {};
    if (search) {
      filter = { $or: [{ name: { $regex: search, $options: 'i' } }, { email: { $regex: search, $options: 'i' } }] };
    }
    const users = await User.find(filter).sort({ createdAt: -1 });
    res.json(users);
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to fetch users" });
  }
});


app.patch("/api/admin/users/:id/ban", auth, adminAuth, async (req, res) => {
  try {
    const user = await User.findById(req.params.id);
    if (!user) return res.status(404).json({ message: "User not found" });

    user.isBanned = !user.isBanned;
    await user.save();

    // Send email notification for ban/unban using template
    const status = user.isBanned ? 'banned' : 'unbanned';
    const key = `account${status.charAt(0).toUpperCase() + status.slice(1)}`;
    const template = await EmailTemplate.findOne({ key, isActive: true });
    if (template) {
      const html = renderTemplate(template.html, { name: user.name });
      await sendEmail({
        to: user.email,
        subject: template.subject,
        html
      });
    }

    res.json({
      success: true,
      isBanned: user.isBanned,
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to update user ban status" });
  }
});


/* ================= SMS NOTIFICATIONS ================= */
async function sendAdminSMS(message) {
  try {
    const admins = await User.find({ role: "admin" });
    if (admins.length === 0) {
      console.log("No admins found for SMS");
      return;
    }

    for (const admin of admins) {
      if (admin.phone) {
        try {
          await getTwilioClient().messages.create({
            body: message,
            from: process.env.TWILIO_PHONE,
            to: admin.phone
          });
          console.log(`SMS sent to ${admin.phone}`);
        } catch (smsError) {
          console.error(`SMS failed for ${admin.phone}:`, smsError);
        }
      }
    }
  } catch (error) {
    console.error("Error in sendAdminSMS:", error);
  }
}

app.post("/api/admin/email-templates", auth, adminAuth, async (req, res) => {
  try {
    const template = await EmailTemplate.create(req.body);
    res.json(template);
  } catch (error) {
    console.error("EMAIL TEMPLATE ERROR:", error);

    // 👇 send actual reason to frontend
    res.status(400).json({
      message: error.message,
      errors: error.errors
    });
  }
});

// Bulk send marketing email to all non-banned users
app.post("/api/admin/email/marketing-bulk", auth, adminAuth, async (req, res) => {
  try {
    const { templateKey } = req.body;

    const template = await EmailTemplate.findOne({
      key: templateKey,
      type: "marketing",          // Important: only allow marketing type
      isActive: true,
    });

    if (!template) {
      return res.status(404).json({ message: "Marketing template not found or not allowed" });
    }

    const users = await User.find({ isBanned: false, email: { $exists: true } });

    let sentCount = 0;

    for (const user of users) {
      try {
        const html = renderTemplate(template.html, {
          name: user.name || "Customer",
          // You can pass more data from frontend if needed
        });

        await sendEmail({
          to: user.email,
          subject: template.subject,
          html,
        });

        sentCount++;
      } catch (emailErr) {
        console.error(`Failed to send to ${user.email}:`, emailErr);
      }
    }

    res.json({
      success: true,
      sent: sentCount,
      totalUsers: users.length,
      message: `Sent to ${sentCount} users`,
    });
  } catch (error) {
    console.error("Bulk marketing email error:", error);
    res.status(500).json({ message: "Failed to send bulk marketing email" });
  }
});
app.get("/api/admin/email-templates", auth, adminAuth, async (req, res) => {
  try {
    res.json(await EmailTemplate.find().sort({ createdAt: -1 }));
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to fetch email templates" });
  }
});
app.put("/api/admin/email-templates/:id", auth, adminAuth, async (req, res) => {
  try {
    const template = await EmailTemplate.findByIdAndUpdate(
      req.params.id,
      req.body,
      { new: true }
    );
    if (!template) return res.status(404).json({ message: "Template not found" });
    res.json(template);
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to update email template" });
  }
});
app.delete("/api/admin/email-templates/:id", auth, adminAuth, async (req, res) => {
  try {
    await EmailTemplate.findByIdAndDelete(req.params.id);
    res.json({ success: true });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to delete email template" });
  }
});



app.post("/api/admin/email/promo", auth, adminAuth, async (req, res) => {
  try {
    const { templateKey, data } = req.body;

    const template = await EmailTemplate.findOne({
      key: templateKey,
      isActive: true
    });

    if (!template)
      return res.status(404).json({ message: "Template not found" });

    const users = await User.find({ isBanned: false });

    for (const user of users) {
      const html = renderTemplate(template.html, {
        name: user.name,
        ...data
      });

      await sendEmail({
        to: user.email,
        subject: template.subject,
        html
      });
    }

    res.json({ success: true, sent: users.length });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to send promo emails" });
  }
});

app.post("/api/admin/email/payment-reminder", auth, adminAuth, async (req, res) => {
  try {
    const template = await EmailTemplate.findOne({
      key: "paymentReminder",
      isActive: true
    });

    if (!template) return res.status(404).json({ message: "Template not found" });

    const orders = await Order.find({ status: "Pending" }).populate("userId");

    for (const order of orders) {
      if (!order.userId?.email) continue;

      const html = renderTemplate(template.html, {
        name: order.userId.name,
        amount: order.totalAmount
      });

      await sendEmail({
        to: order.userId.email,
        subject: template.subject,
        html
      });
    }

    res.json({ success: true });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to send payment reminders" });
  }
});





/* ================= PROFILE ================= */
app.get("/api/profile", auth, async (req, res) => {
  try {
    const user = await User.findById(req.user.id);
    const orders = await Order.find({ userId: req.user.id });
    res.json({ ...user.toObject(), orders });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to fetch profile" });
  }
});

app.put("/api/profile", auth, upload.single("profileImage"), async (req, res) => {
  try {
    const update = { ...req.body };
    if (req.file) update.profileImage = req.file.path;
    const user = await User.findByIdAndUpdate(req.user.id, update, { new: true });
    res.json(user);
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to update profile" });
  }
});

/* ================= CATEGORIES ================= */
app.post("/api/categories", auth, adminAuth, async (req, res) => {
  try {
    const category = await Category.create(req.body);
    res.json(category);
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to create category" });
  }
});
app.get("/api/categories", async (req, res) => {
  try {
    res.json(await Category.find());
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to fetch categories" });
  }
});

// New endpoint: Get subcategories for a specific category (helps with frontend dropdowns for better filtration UX)
app.get("/api/categories/:name/subcategories", async (req, res) => {
  try {
    const category = await Category.findOne({ name: req.params.name });
    if (!category) return res.status(404).json({ message: "Category not found" });
    res.json(category.subcategories);
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to fetch subcategories" });
  }
});

app.put("/api/categories/:id", auth, adminAuth, async (req, res) => {
  try {
    const category = await Category.findByIdAndUpdate(req.params.id, req.body, { new: true });
    if (!category) return res.status(404).json({ message: "Category not found" });
    res.json(category);
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to update category" });
  }
});

app.delete("/api/categories/:id", auth, adminAuth, async (req, res) => {
  try {
    await Category.findByIdAndDelete(req.params.id);
    res.json({ success: true });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to delete category" });
  }
});

/* ================= PRODUCTS ================= */
app.post(
  "/api/products",
  auth,
  adminAuth,
  upload.array("images", 5),
  async (req, res) => {
    try {
      // Validation for category and subcategory to ensure data integrity for better filtration
      if (req.body.category) {
        const categoryDoc = await Category.findOne({ name: req.body.category });
        if (!categoryDoc) {
          return res.status(400).json({ message: "Category not found" });
        }
        if (req.body.subcategory && !categoryDoc.subcategories.includes(req.body.subcategory)) {
          return res.status(400).json({ message: "Subcategory is not valid for the selected category" });
        }
      }

      const images = Array.isArray(req.body.images)
        ? req.body.images.filter(Boolean)
        : [];

      const product = await Product.create({
        ...req.body,
        images
      });

      res.json(product);
    } catch (error) {
      console.error(error);
      res.status(500).json({ message: "Failed to create product" });
    }
  });
app.get("/api/products", async (req, res) => {
  try {
    await dbConnect();
    const { category, subcategory, minPrice, maxPrice, search } = req.query;
    let filter = {};
    if (search) filter.title = { $regex: search, $options: 'i' };
    if (category) filter.category = category;
    if (subcategory) filter.subcategory = subcategory;
    if (minPrice || maxPrice)
      filter.price = { ...(minPrice && { $gte: Number(minPrice) }), ...(maxPrice && { $lte: Number(maxPrice) }) };
    res.json(await Product.find(filter));
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to fetch products", detail: error.message });
  }
});

app.put("/api/products/:id", auth, adminAuth, async (req, res) => {
  try {
    const update = { ...req.body };
    if (req.files && req.files.length > 0) {
      update.images = req.files.map((f) => f.path);
    }
    const product = await Product.findByIdAndUpdate(req.params.id, update, { new: true });
    if (!product) return res.status(404).json({ message: "Product not found" });
    res.json(product);
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to update product" });
  }
});

// ✅ GET SINGLE PRODUCT BY ID
app.get("/api/products/:id", async (req, res) => {
  try {
    const product = await Product.findById(req.params.id)
      .populate("reviews.userId", "name");

    if (!product) return res.status(404).json({ message: "Product not found" });

    // Map reviews so frontend always has `name` string
    const reviews = product.reviews.map(r => ({
      _id: r._id,
      userId: r.userId,
      name: r.name || r.userId?.name || "Anonymous",
      rating: r.rating,
      comment: r.comment,
      isAdminReview: r.isAdminReview,
      comments: r.comments,
      createdAt: r.createdAt
    }));

    res.json({ ...product.toObject(), reviews });
  } catch (error) {
    console.error(error);
    if (error.name === 'CastError') {
      res.status(400).json({ message: "Invalid product ID" });
    } else {
      res.status(500).json({ message: "Failed to fetch product" });
    }
  }
});



/* ================= PRODUCT REVIEWS ================= */

// ⭐ Add review (only if user ordered product)
app.post("/api/products/:id/review", auth, async (req, res) => {
  try {
    const { rating, comment } = req.body;
    if (!rating || rating < 1 || rating > 5)
      return res.status(400).json({ message: "Rating must be 1 to 5" });

    const product = await Product.findById(req.params.id);
    if (!product) return res.status(404).json({ message: "Product not found" });

    // Ensure user purchased this product
    const order = await Order.findOne({
      userId: req.user.id,
      "products._id": req.params.id
    });
    if (!order) return res.status(403).json({ message: "Only purchased products can be reviewed" });

    // Prevent duplicate review
    const alreadyReviewed = product.reviews.find(
      r => r.userId.toString() === req.user.id.toString()
    );
    if (alreadyReviewed) return res.status(400).json({ message: "Already reviewed" });

    const user = await User.findById(req.user.id);

    // Add review
    product.reviews.push({
      userId: req.user.id,
      name: user.name,
      rating,
      comment
    });

    // Recalculate avgRating
    product.avgRating =
      product.reviews.reduce((sum, r) => sum + r.rating, 0) / product.reviews.length;

    await product.save();

    // Populate reviews for safe frontend rendering
    const populatedProduct = await Product.findById(req.params.id)
      .populate("reviews.userId", "name");

    const reviews = populatedProduct.reviews.map(r => ({
      _id: r._id,
      userId: r.userId,
      name: r.name || r.userId?.name || "Anonymous",
      rating: r.rating,
      comment: r.comment,
      createdAt: r.createdAt
    }));

    res.json({ success: true, avgRating: populatedProduct.avgRating, reviews });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to add review" });
  }
});

// ⭐ Add Admin Review
app.post("/api/products/:id/admin-review", auth, adminAuth, async (req, res) => {
  try {
    const { comment } = req.body;
    if (!comment) return res.status(400).json({ message: "Comment is required" });

    const product = await Product.findById(req.params.id);
    if (!product) return res.status(404).json({ message: "Product not found" });

    const user = await User.findById(req.user.id);

    product.reviews.push({
      userId: req.user.id,
      name: user.name || "Admin",
      comment,
      isAdminReview: true
    });

    await product.save();

    const populatedProduct = await Product.findById(req.params.id).populate("reviews.userId", "name");
    res.json({ success: true, reviews: populatedProduct.reviews });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to add admin review" });
  }
});

// ⭐ Add Comment to Review
app.post("/api/products/:id/reviews/:reviewId/comment", auth, async (req, res) => {
  try {
    const { comment } = req.body;
    if (!comment) return res.status(400).json({ message: "Comment is required" });

    const product = await Product.findById(req.params.id);
    if (!product) return res.status(404).json({ message: "Product not found" });

    const review = product.reviews.id(req.params.reviewId);
    if (!review) return res.status(404).json({ message: "Review not found" });

    const user = await User.findById(req.user.id);

    review.comments.push({
      userId: req.user.id,
      name: user.name || "Anonymous",
      comment
    });

    await product.save();
    
    const populatedProduct = await Product.findById(req.params.id).populate("reviews.userId", "name");
    res.json({ success: true, reviews: populatedProduct.reviews });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to add comment" });
  }
});




app.delete("/api/products/:id", auth, adminAuth, async (req, res) => {
  try {
    await Product.findByIdAndDelete(req.params.id);
    res.json({ success: true });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to delete product" });
  }
});

/* ================= CART ================= */

app.get("/api/cart", auth, async (req, res) => {
  try {
    const user = await User.findById(req.user.id);
    res.json(user.cart || []);
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to fetch cart" });
  }
});


app.post("/api/cart/add", auth, async (req, res) => {
  try {
    const { product, quantity = 1, size = "", color = "" } = req.body;
    const qty = Math.max(1, Math.min(50, Number(quantity) || 1));
    // Price always comes from the DB, never from the client
    const dbProduct = await Product.findById(product?._id);
    if (!dbProduct) return res.status(404).json({ message: "Product not found" });
    const key = `${dbProduct._id}|${size}|${color}`;
    const user = await User.findById(req.user.id);
    const existing = user.cart.find((p) => (p.key || `${p.productId}||`) === key);
    if (existing) existing.quantity += qty;
    else
      user.cart.push({
        key,
        productId: String(dbProduct._id),
        title: dbProduct.title,
        price: dbProduct.price,
        image: dbProduct.images?.[0],
        quantity: qty,
        size,
        color,
      });
    await user.save();
    res.json(user.cart);
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to add to cart" });
  }
});

// Update cart quantity
app.put("/api/cart/update", auth, async (req, res) => {
  try {
    const { productId, key, quantity } = req.body;
    const user = await User.findById(req.user.id);
    const item = user.cart.find((p) => (key ? p.key === key : p.productId === productId));
    if (!item) return res.status(404).json({ message: "Item not found" });
    item.quantity = quantity;
    await user.save();
    res.json(user.cart);
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to update cart" });
  }
});

// Remove a single cart item
app.delete("/api/cart/remove", auth, async (req, res) => {
  try {
    const { productId, key } = req.body;
    const user = await User.findById(req.user.id);
    user.cart = user.cart.filter((p) => (key ? p.key !== key : p.productId !== productId));
    await user.save();
    res.json(user.cart);
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to remove from cart" });
  }
});

app.post("/api/cart/clear", auth, async (req, res) => {
  try {
    await User.findByIdAndUpdate(req.user.id, { cart: [] });
    res.json({ success: true });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to clear cart" });
  }
});

/* ================= ADDRESSES ================= */
// Add a new address
app.post("/api/addresses", auth, async (req, res) => {
  try {
    const user = await User.findById(req.user.id);
    user.addresses.push(req.body);
    await user.save();
    res.json(user.addresses);
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to add address" });
  }
});

// Delete an address
app.delete("/api/addresses/:idx", auth, async (req, res) => {
  try {
    const user = await User.findById(req.user.id);
    const idx = Number(req.params.idx);
    if (idx >= 0 && idx < user.addresses.length) {
      user.addresses.splice(idx, 1);
      await user.save();
    }
    res.json(user.addresses);
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to delete address" });
  }
});

/* ================= SLIDER ================= */
app.post("/api/slider", auth, adminAuth, upload.single("image"), async (req, res) => {
  try {
    const slide = await Slider.create({ title: req.body.title, link: req.body.link, image: req.file.path });
    res.json(slide);
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to create slider" });
  }
});
app.get("/api/slider", async (req, res) => {
  try {
    res.json(await Slider.find());
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to fetch sliders" });
  }
});

app.put("/api/slider/:id", auth, adminAuth, upload.single("image"), async (req, res) => {
  try {
    const update = { title: req.body.title, link: req.body.link };
    if (req.file) update.image = req.file.path;
    const slide = await Slider.findByIdAndUpdate(req.params.id, update, { new: true });
    if (!slide) return res.status(404).json({ message: "Slide not found" });
    res.json(slide);
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to update slider" });
  }
});

app.delete("/api/slider/:id", auth, adminAuth, async (req, res) => {
  try {
    await Slider.findByIdAndDelete(req.params.id);
    res.json({ success: true });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to delete slider" });
  }
});

/* ================= RAZORPAY ================= */
app.post("/api/payment/cod", auth, async (req, res) => {
  try {
    const { orderId } = req.body;
    const order = await Order.findByIdAndUpdate(
      orderId,
      { paymentId: "COD", status: "Confirmed" },
      { new: true }
    );
    if (!order) return res.status(404).json({ message: "Order not found" });
    await User.findByIdAndUpdate(order.userId, { cart: [] });
    res.json({ success: true, order });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "COD confirmation failed" });
  }
});

app.post("/api/payment/create-order", auth, async (req, res) => {
  try {
    const { orderId } = req.body;

    const order = await Order.findById(orderId);
    if (!order) return res.status(404).json({ message: "Order not found" });

    const rzp = getRazorpay();
    const razorpayOrder = await rzp.orders.create({
      amount: Math.round(order.totalAmount * 100),
      currency: "INR",
      receipt: `rcpt_${order._id.toString().slice(-8)}`
    });

    res.json({
      razorpayOrderId: razorpayOrder.id,
      amount: order.totalAmount,
      currency: "INR"
    });
  } catch (error) {
    console.error("Razorpay create-order error:", error?.error || error?.message || error);
    res.status(500).json({
      message: "Failed to create Razorpay order",
      detail: error?.error?.description || error?.message || "Unknown error"
    });
  }
});

app.post("/api/payment/verify", auth, async (req, res) => {
  try {
    const {
      razorpay_order_id,
      razorpay_payment_id,
      razorpay_signature,
      orderId
    } = req.body;

    const expected = crypto
      .createHmac("sha256", process.env.RAZORPAY_SECRET || "9oRhO0RA8UZeq8DW78bVupv3")
      .update(razorpay_order_id + "|" + razorpay_payment_id)
      .digest("hex");

    if (expected !== razorpay_signature) {
      return res.status(400).json({ message: "Payment verification failed" });
    }

    // ✅ UPDATE ORDER
    const order = await Order.findByIdAndUpdate(
      orderId,
      {
        paymentId: razorpay_payment_id,
        status: "Processing"
      },
      { new: true }
    );

    // clear cart
    await User.findByIdAndUpdate(order.userId, { cart: [] });

    res.json({ success: true, order });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Payment verification failed" });
  }
});


/* ================= CHECKOUT ================= */
app.post("/api/checkout", auth, async (req, res) => {
  try {
    const { address } = req.body;
    const user = await User.findById(req.user.id);

    if (!user.cart || user.cart.length === 0) {
      return res.status(400).json({ message: "Cart empty" });
    }

    // Re-read live prices + hidden cost so every order records its exact profit
    const ids = user.cart.map(i => i.productId);
    const dbProducts = await Product.find({ _id: { $in: ids } }).select("+costPrice +sourceUrl");
    const byId = Object.fromEntries(dbProducts.map(p => [String(p._id), p]));

    const products = user.cart
      .filter(item => byId[item.productId])
      .map(item => {
        const p = byId[item.productId];
        return {
          _id: item.productId,
          title: p.title,
          price: Number(p.price),
          quantity: Number(item.quantity),
          image: p.images?.[0],
          size: item.size || "",
          color: item.color || "",
          costPrice: p.costPrice ?? p.wholesalePrice ?? null,
          sourceUrl: p.sourceUrl || null
        };
      });
    if (!products.length) return res.status(400).json({ message: "Products in your cart are no longer available" });

    const totalAmount = products.reduce((sum, p) => sum + p.price * p.quantity, 0);
    const totalCost = products.reduce((sum, p) => sum + (p.costPrice ?? p.price) * p.quantity, 0);

    // ✅ CREATE ORDER FIRST (Pending)
    const order = await Order.create({
      userId: user._id,
      products,
      address,
      totalAmount,
      totalCost,
      profit: Math.round((totalAmount - totalCost) * 100) / 100,
      status: "Pending",
      paymentId: null
    });

    res.json({
      success: true,
      orderId: order._id,
      amount: totalAmount
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Checkout failed" });
  }
});


// supercoins---=============================================

app.patch("/api/admin/users/:id/supercoins", auth, adminAuth, async (req, res) => {
  try {
    const { amount, action } = req.body;
    // action = "add" | "deduct"

    if (!amount || amount <= 0)
      return res.status(400).json({ message: "Invalid amount" });

    const user = await User.findById(req.params.id);
    if (!user) return res.status(404).json({ message: "User not found" });

    if (action === "add") {
      user.supercoins += amount;
    } else if (action === "deduct") {
      user.supercoins = Math.max(0, user.supercoins - amount);
    } else {
      return res.status(400).json({ message: "Invalid action" });
    }

    await user.save();

    res.json({
      success: true,
      supercoins: user.supercoins
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to update supercoins" });
  }
});


/* ================= ORDERS ================= */
app.get("/api/orders", auth, async (req, res) => {
  try {
    res.json(await Order.find({ userId: req.user.id }));
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to fetch orders" });
  }
});
app.get("/api/admin/orders", auth, adminAuth, async (req, res) => {
  try {
    const { search } = req.query;
    let filter = {};
    if (search) {
      filter.userId = { $regex: search, $options: 'i' };
    }
    res.json(await Order.find(filter).sort({ createdAt: -1 }).populate('userId', 'name email'));
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to fetch admin orders" });
  }
});

app.patch("/api/admin/orders/:id/status", auth, adminAuth, async (req, res) => {
  try {
    const { status } = req.body;

    const allowed = ["Pending", "Processing", "Confirmed", "Shipped", "Delivered"];
    if (!allowed.includes(status))
      return res.status(400).json({ message: "Invalid status" });

    const order = await Order.findByIdAndUpdate(
      req.params.id,
      { status },
      { new: true }
    );

    if (!order) return res.status(404).json({ message: "Order not found" });

    // Send status update email if applicable (e.g., Shipped, Delivered)
    if (['Shipped', 'Delivered'].includes(status)) {
      const user = await User.findById(order.userId);
      if (user) {
        const key = status === 'Shipped' ? 'orderShipped' : 'orderDelivered';
        const template = await EmailTemplate.findOne({ key, isActive: true });
        if (template) {
          const html = renderTemplate(template.html, {
            name: user.name,
            orderId: order._id.toString(),
            status
          });
          await sendEmail({
            to: user.email,
            subject: template.subject,
            html
          });
        }
      }
    }

    res.json(order);
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to update order status" });
  }
});



app.delete("/api/admin/orders/:id", auth, adminAuth, async (req, res) => {
  try {
    await Order.findByIdAndDelete(req.params.id);
    res.json({ success: true });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to delete order" });
  }
});

/* ================= DASHBOARD STATS ================= */
app.get("/api/admin/stats", auth, adminAuth, async (req, res) => {
  try {
    const totalUsers = await User.countDocuments();
    const totalOrders = await Order.countDocuments();
    const totalRevenue = await Order.aggregate([
      {
        $group: {
          _id: null,
          sum: { $sum: "$totalAmount" }
        }
      }
    ]);

    const pendingOrders = await Order.countDocuments({ status: "Pending" });
    const profitAgg = await Order.aggregate([
      { $match: { status: { $ne: "Pending" } } },
      { $group: { _id: null, profit: { $sum: "$profit" }, revenue: { $sum: "$totalAmount" } } }
    ]);
    const importedProducts = await Product.countDocuments({ sourceUrl: { $ne: null } });
    res.json({
      totalUsers,
      totalOrders,
      totalRevenue: totalRevenue[0]?.sum || 0,
      pendingOrders,
      totalProfit: profitAgg[0]?.profit || 0,
      confirmedRevenue: profitAgg[0]?.revenue || 0,
      importedProducts
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to fetch stats" });
  }
});

/* ================= RESELLER: IMPORT FROM LINK ================= */
const MARGIN_MIN = Number(process.env.MARGIN_MIN || 20);
const MARGIN_MAX = Number(process.env.MARGIN_MAX || 30);
const sellingPrice = (cost, margin) => Math.ceil(cost * (1 + margin / 100));

// Admin product list including hidden reseller fields
app.get("/api/admin/products", auth, adminAuth, async (req, res) => {
  try {
    const { search } = req.query;
    const filter = search ? { title: { $regex: search, $options: "i" } } : {};
    res.json(await Product.find(filter).select("+costPrice +marginPercent +sourceUrl +sourcePlatform").sort({ createdAt: -1 }));
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to fetch products" });
  }
});

// Step 1 — paste a link, get the extracted product back (nothing is saved yet)
app.post("/api/admin/import/preview", auth, adminAuth, async (req, res) => {
  try {
    const { url, html, images, h1, price, mrp, sizes } = req.body;
    const data = await importFromUrl(url, { html, images, h1, price, mrp, sizes });
    const existing = await Product.findOne({ sourceUrl: data.sourceUrl }).select("_id title");
    res.json({ ...data, marginMin: MARGIN_MIN, marginMax: MARGIN_MAX, alreadyImported: existing || null });
  } catch (error) {
    console.error("IMPORT PREVIEW:", error.message);
    res.status(422).json({ message: error.message, blocked: !!error.blocked, partial: error.partial || null, marginMin: MARGIN_MIN, marginMax: MARGIN_MAX });
  }
});

// Step 2 — publish with a margin; the selling price is computed server-side
app.post("/api/admin/import/publish", auth, adminAuth, async (req, res) => {
  try {
    const b = req.body;
    const cost = Number(b.costPrice);
    if (!b.title || !cost || cost <= 0) return res.status(400).json({ message: "Title and supplier price are required" });
    const margin = Math.min(MARGIN_MAX, Math.max(MARGIN_MIN, Number(b.marginPercent) || MARGIN_MIN));
    const price = sellingPrice(cost, margin);

    let images = (Array.isArray(b.images) ? b.images : []).filter(Boolean).slice(0, 8);
    // Copy supplier images to our Cloudinary so they never break or reveal the source
    if (b.rehostImages !== false) {
      images = await Promise.all(images.map(async (src) => {
        if (String(src).includes("res.cloudinary.com")) return src;
        try {
          const up = await cloudinary.uploader.upload(src, { folder: "imported" });
          return up.secure_url;
        } catch (e) {
          console.error("Rehost failed, keeping original:", e.message);
          return src;
        }
      }));
    }

    if (b.category) {
      const exists = await Category.findOne({ name: b.category });
      if (!exists) await Category.create({ name: b.category, subcategories: b.subcategory ? [b.subcategory] : [] });
      else if (b.subcategory && !exists.subcategories.includes(b.subcategory)) {
        exists.subcategories.push(b.subcategory);
        await exists.save();
      }
    }

    const doc = {
      title: String(b.title).slice(0, 200),
      description: b.description || "",
      images,
      category: b.category || "",
      subcategory: b.subcategory || "",
      stock: Number(b.stock) || 100,
      sizes: Array.isArray(b.sizes) ? b.sizes.filter(Boolean) : [],
      colors: Array.isArray(b.colors) ? b.colors.filter(Boolean) : [],
      price,
      mrp: Number(b.mrp) > price ? Number(b.mrp) : null,
      wholesalePrice: cost,
      costPrice: cost,
      marginPercent: margin,
      sourceUrl: b.sourceUrl || null,
      sourcePlatform: b.sourcePlatform || null,
    };

    const product = b.productId
      ? await Product.findByIdAndUpdate(b.productId, doc, { new: true })
      : await Product.create(doc);
    res.json({ success: true, product, price, profitPerUnit: price - cost, margin });
  } catch (error) {
    console.error("IMPORT PUBLISH:", error);
    res.status(500).json({ message: "Failed to publish product", detail: error.message });
  }
});

// Change the margin on an existing product (clamped to 20–30%)
app.patch("/api/admin/products/:id/margin", auth, adminAuth, async (req, res) => {
  try {
    const p = await Product.findById(req.params.id).select("+costPrice +marginPercent");
    if (!p) return res.status(404).json({ message: "Product not found" });
    const cost = Number(req.body.costPrice) || p.costPrice || p.wholesalePrice;
    if (!cost) return res.status(400).json({ message: "This product has no supplier price set" });
    const margin = Math.min(MARGIN_MAX, Math.max(MARGIN_MIN, Number(req.body.marginPercent) || MARGIN_MIN));
    p.costPrice = cost;
    p.wholesalePrice = cost;
    p.marginPercent = margin;
    p.price = sellingPrice(cost, margin);
    await p.save();
    res.json({ success: true, price: p.price, margin });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Failed to update margin" });
  }
});

/* ================= SEED ================= */
app.get("/api/seed", async (req, res) => {
  try {
    const count = await Product.countDocuments();
    if (count > 0) return res.json({ message: `Already has ${count} products. Skipping seed.` });

    // Seed categories
    const existingCats = await Category.countDocuments();
    if (existingCats === 0) {
      await Category.insertMany([
        { name: "Electronics", subcategories: ["Phones", "Laptops", "Audio", "Accessories"] },
        { name: "Fashion", subcategories: ["Men", "Women", "Kids", "Footwear"] },
        { name: "Home & Office", subcategories: ["Furniture", "Lighting", "Decor", "Storage"] },
        { name: "Sports", subcategories: ["Fitness", "Outdoor", "Yoga", "Cycling"] },
      ]);
    }

    // Seed products
    const products = [
      {
        title: "Premium Wireless Earbuds Pro",
        price: 2999,
        wholesalePrice: 1199,
        description: "High-fidelity wireless earbuds with active noise cancellation, 30-hour battery life, and premium sound quality. Perfect for music lovers and professionals.",
        category: "Electronics",
        subcategory: "Audio",
        stock: 150,
        images: ["https://images.unsplash.com/photo-1590658268037-6bf12165a8df?w=600&h=600&fit=crop&auto=format"],
        avgRating: 4.8,
      },
      {
        title: "Smart Fitness Tracker Watch",
        price: 4499,
        wholesalePrice: 1799,
        description: "Advanced fitness tracker with heart rate monitor, sleep tracking, GPS, and 7-day battery. Water resistant up to 50m. Compatible with iOS and Android.",
        category: "Electronics",
        subcategory: "Accessories",
        stock: 89,
        images: ["https://images.unsplash.com/photo-1523275335684-37898b6baf30?w=600&h=600&fit=crop&auto=format"],
        avgRating: 4.7,
      },
      {
        title: "Minimalist Genuine Leather Wallet",
        price: 1299,
        wholesalePrice: 449,
        description: "Slim bifold wallet crafted from full-grain genuine leather. RFID blocking technology. Holds 8 cards and cash. Available in black and brown.",
        category: "Fashion",
        subcategory: "Accessories",
        stock: 220,
        images: ["https://images.unsplash.com/photo-1627123424574-724758594785?w=600&h=600&fit=crop&auto=format"],
        avgRating: 4.9,
      },
      {
        title: "LED Adjustable Desk Lamp",
        price: 1799,
        wholesalePrice: 699,
        description: "Modern LED desk lamp with 5 color temperatures, 10 brightness levels, USB charging port, and flexible arm. Perfect for study and work.",
        category: "Home & Office",
        subcategory: "Lighting",
        stock: 175,
        images: ["https://images.unsplash.com/photo-1593640408182-31c228745a9b?w=600&h=600&fit=crop&auto=format"],
        avgRating: 4.6,
      },
      {
        title: "Premium Non-Slip Yoga Mat",
        price: 2199,
        wholesalePrice: 849,
        description: "Eco-friendly TPE yoga mat with superior grip, alignment lines, and carrying strap. 6mm thickness for joint support. Suitable for all yoga styles.",
        category: "Sports",
        subcategory: "Yoga",
        stock: 130,
        images: ["https://images.unsplash.com/photo-1574680096145-d05b474e2155?w=600&h=600&fit=crop&auto=format"],
        avgRating: 4.8,
      },
      {
        title: "Stainless Steel Insulated Bottle",
        price: 999,
        wholesalePrice: 379,
        description: "Double-wall vacuum insulated water bottle. Keeps drinks cold 24hrs, hot 12hrs. BPA free, leak-proof lid. Fits most car cup holders.",
        category: "Sports",
        subcategory: "Fitness",
        stock: 310,
        images: ["https://images.unsplash.com/photo-1602143407151-7111542de6e8?w=600&h=600&fit=crop&auto=format"],
        avgRating: 4.9,
      },
    ];

    await Product.insertMany(products);
    res.json({ success: true, message: `Seeded ${products.length} products and categories successfully.` });
  } catch (error) {
    console.error("Seed error:", error);
    res.status(500).json({ message: "Seed failed", detail: error.message });
  }
});

/* ================= SERVER ================= */
// Local dev
if (require.main === module) {
  const PORT = process.env.PORT || 5000;
  app.listen(PORT, () => console.log(`Server running → http://localhost:${PORT}`));
}

module.exports = app;
module.exports.handler = serverless(app);
