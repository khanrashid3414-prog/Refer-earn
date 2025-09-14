// server.js (FINAL VERSION with PhonePe official signature verify + .env template guide)
require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const axios = require('axios');
const crypto = require('crypto');
const { v4: uuidv4 } = require('uuid');

const PORT = process.env.PORT || 5000;
const MONGODB_URI = process.env.MONGODB_URI;
const JWT_SECRET = process.env.JWT_SECRET;
const ADMIN_SECRET = process.env.ADMIN_SECRET || null;

const MERCHANT_ID = process.env.PHONEPE_MERCHANT_ID;
const SECRET = process.env.PHONEPE_SECRET;        // Salt Key
const SALT_INDEX = process.env.PHONEPE_SALT_INDEX || "1";
const BASE_URL = process.env.PHONEPE_BASE_URL;
const FRONTEND_URL = process.env.FRONTEND_URL;
const BACKEND_URL = process.env.BACKEND_URL;

if (!MONGODB_URI || !JWT_SECRET || !MERCHANT_ID || !SECRET || !BASE_URL || !FRONTEND_URL || !BACKEND_URL) {
  console.error("❌ Missing env vars. Please check .env file.");
  process.exit(1);
}

const app = express();
app.use(cors({ origin: FRONTEND_URL }));
app.use(express.json({
  verify: (req, res, buf, encoding) => {
    req.rawBody = buf ? buf.toString(encoding || 'utf8') : '';
  }
}));

// === MongoDB Connection ===
mongoose.connect(MONGODB_URI, { useNewUrlParser: true, useUnifiedTopology: true })
  .then(()=>console.log('✅ MongoDB connected'))
  .catch(err=>{ console.error('❌ Mongo error', err); process.exit(1); });

// === Schemas ===
const userSchema = new mongoose.Schema({
  name: String,
  email: { type: String, unique: true },
  passwordHash: String,
  balance: { type: Number, default: 0 },
  referralCode: { type: String, unique: true },
  referredBy: String,
  successfulReferrals: { type: Number, default: 0 },
  hasRecharged: { type: Boolean, default: false }
}, { timestamps: true });
const User = mongoose.model('User', userSchema);

const txSchema = new mongoose.Schema({
  merchantOrderId: { type: String, unique: true },
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  amount: Number,
  status: { type: String, enum: ['created','success','failed','cancelled'], default: 'created' },
  phonepeTxId: String,
  rawResponse: { type: Object, default: {} },
  credited: { type: Boolean, default: false }
}, { timestamps: true });
const Transaction = mongoose.model('Transaction', txSchema);

const withdrawalSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  amount: Number,
  bankDetails: {
    bankName: String,
    accountNumber: String,
    ifsc: String,
    accountHolder: String
  },
  status: { type: String, enum: ['requested','processing','completed','failed','refunded'], default: 'requested' },
  adminNote: String,
  processedAt: Date
}, { timestamps: true });
const Withdrawal = mongoose.model('Withdrawal', withdrawalSchema);

// === PhonePe Helpers ===
function createXVerify(payload, endpoint) {
  const stringToSign = payload + endpoint + SECRET;
  const sha256 = crypto.createHash('sha256').update(stringToSign).digest('hex');
  return sha256 + "###" + SALT_INDEX;
}

async function createPaymentOrder({ merchantOrderId, amount, redirectUrl, notifyUrl, customer }) {
  const payload = {
    merchantId: MERCHANT_ID,
    merchantOrderId,
    amount: Math.round(amount * 100),
    redirectUrl,
    notifyUrl,
    customer
  };
  const bodyString = JSON.stringify(payload);
  const endpoint = "/v3/merchant/transactions/create";
  const xVerify = createXVerify(bodyString, endpoint);

  const headers = {
    "Content-Type": "application/json",
    "X-VERIFY": xVerify
  };

  const url = `${BASE_URL}${endpoint}`;
  const resp = await axios.post(url, payload, { headers, timeout: 20000 });
  return resp.data;
}

function verifyWebhook(rawBody, signatureHeader) {
  try {
    const endpoint = "/api/phonepe/webhook"; // webhook ka path
    const stringToSign = rawBody + endpoint + SECRET;
    const sha256 = crypto.createHash('sha256').update(stringToSign).digest('hex');
    const expected = sha256 + "###" + SALT_INDEX;
    return signatureHeader === expected;
  } catch (err) {
    console.error("Webhook verify error:", err);
    return false;
  }
}

// === Middlewares ===
function authMiddleware(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Bearer ')) return res.status(401).json({ success:false, message:'Missing token' });
  try {
    const decoded = jwt.verify(auth.split(' ')[1], JWT_SECRET);
    req.userId = decoded.id;
    next();
  } catch {
    return res.status(401).json({ success:false, message:'Invalid token' });
  }
}

function adminMiddleware(req, res, next) {
  const key = req.headers['x-admin-key'] || req.query.adminKey;
  if (!ADMIN_SECRET || key !== ADMIN_SECRET) return res.status(403).json({ success:false, message:'Admin auth failed' });
  next();
}

// === Routes ===
app.get('/', (req,res)=>res.json({ok:true}));

// Auth
app.post('/api/auth/signup', async (req,res)=>{
  try {
    const { name, email, password, referralCode } = req.body;
    if (!name || !email || !password) return res.status(400).json({ success:false, message:'Missing fields' });

    if (await User.findOne({ email })) return res.status(400).json({ success:false, message:'Email exists' });

    const passwordHash = await bcrypt.hash(password, 10);
    const referral = 'REF' + uuidv4().slice(0,8).toUpperCase();

    const user = await User.create({ name, email, passwordHash, referralCode: referral, referredBy: referralCode || null });
    const token = jwt.sign({ id: user._id }, JWT_SECRET, { expiresIn:'30d' });
    res.json({ success:true, user:{ id:user._id, name:user.name, email:user.email, referralCode:user.referralCode }, token });
  } catch(err) {
    console.error(err); res.status(500).json({ success:false, message:'Server error' });
  }
});

app.post('/api/auth/login', async (req,res)=>{
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ email });
    if (!user || !(await bcrypt.compare(password, user.passwordHash))) return res.status(400).json({ success:false, message:'Invalid credentials' });

    const token = jwt.sign({ id: user._id }, JWT_SECRET, { expiresIn:'30d' });
    res.json({ success:true, user:{ id:user._id, name:user.name, email:user.email, balance:user.balance, referralCode:user.referralCode }, token });
  } catch(err) {
    console.error(err); res.status(500).json({ success:false, message:'Server error' });
  }
});

// Recharge
app.post('/api/create-recharge', authMiddleware, async (req,res)=>{
  try {
    const { amount } = req.body;
    if (!amount || amount <= 0) return res.status(400).json({ success:false, message:'Invalid amount' });

    const user = await User.findById(req.userId);
    if (!user) return res.status(404).json({ success:false, message:'User not found' });

    const merchantOrderId = `order_${Date.now()}_${Math.floor(Math.random()*10000)}`;
    const tx = await Transaction.create({ merchantOrderId, userId:user._id, amount });

    const redirectUrl = `${FRONTEND_URL}/payment-callback?orderId=${merchantOrderId}`;
    const notifyUrl = `${BACKEND_URL}/api/phonepe/webhook`;

    const phonepeResp = await createPaymentOrder({ merchantOrderId, amount, redirectUrl, notifyUrl, customer:{ id:String(user._id), name:user.name, email:user.email } });
    tx.rawResponse = phonepeResp; await tx.save();

    const paymentUrl = phonepeResp?.data?.paymentUrl || phonepeResp?.data?.deepLink || phonepeResp?.data?.checkoutUrl;
    if (paymentUrl) return res.json({ success:true, paymentUrl });
    res.status(500).json({ success:false, message:'No payment URL', details: phonepeResp });
  } catch(err) {
    console.error(err); res.status(500).json({ success:false, message:'Server error' });
  }
});

// Webhook
app.post('/api/phonepe/webhook', async (req,res)=>{
  try {
    const signature = req.headers['x-verify'];
    const raw = req.rawBody || JSON.stringify(req.body);
    if (!verifyWebhook(raw, signature)) return res.status(401).json({ success:false, message:'Invalid signature' });

    const body = req.body;
    const orderId = body.merchantOrderId || body?.data?.merchantOrderId;
    const status = body.status || body?.data?.status;
    const tx = await Transaction.findOne({ merchantOrderId: orderId });
    if (!tx) return res.status(404).json({ success:false });

    tx.status = /success/i.test(status) ? 'success' : /fail/i.test(status) ? 'failed' : status;
    tx.phonepeTxId = body.transactionId || body?.data?.transactionId;
    tx.rawResponse = body;
    await tx.save();

    if (tx.status==='success' && !tx.credited) {
      const user = await User.findById(tx.userId);
      if (user) {
        user.balance += tx.amount;
        if (!user.hasRecharged && user.referredBy) {
          const referrer = await User.findOne({ referralCode:user.referredBy });
          if (referrer) { referrer.balance += 50; referrer.successfulReferrals++; await referrer.save(); }
          user.hasRecharged = true;
        }
        await user.save();
        tx.credited = true; await tx.save();
      }
    }
    res.json({ success:true });
  } catch(err) {
    console.error('Webhook error', err);
    res.status(500).json({ success:false });
  }
});

// Withdraw request
app.post('/api/withdraw/request', authMiddleware, async (req,res)=>{
  try {
    const { amount, bankName, accountNumber, ifsc, accountHolder } = req.body;
    if (!amount || amount < 2500) return res.status(400).json({ success:false, message:'Minimum withdraw ₹2500' });

    const user = await User.findById(req.userId);
    if (!user || user.balance < amount) return res.status(400).json({ success:false, message:'Insufficient balance' });

    user.balance -= amount; await user.save();

    const wd = await Withdrawal.create({ userId:req.userId, amount, bankDetails:{ bankName, accountNumber, ifsc, accountHolder }, status:'requested' });
    res.json({ success:true, withdrawal: wd });
  } catch(err) {
    console.error(err); res.status(500).json({ success:false, message:'Server error' });
  }
});

// Admin: list withdrawals
app.get('/api/admin/withdrawals', adminMiddleware, async (req,res)=>{
  const list = await Withdrawal.find().sort({ createdAt:-1 }).populate('userId','name email');
  res.json({ success:true, list });
});

// Admin: process withdrawal
app.post('/api/admin/withdrawals/:id/process', adminMiddleware, async (req,res)=>{
  try {
    const wd = await Withdrawal.findById(req.params.id);
    if (!wd) return res.status(404).json({ success:false });
    const { action, adminNote } = req.body;

    if (action==='complete') { wd.status='completed'; wd.adminNote=adminNote; wd.processedAt=new Date(); }
    else if (action==='fail' || action==='refund') {
      wd.status = action==='fail' ? 'failed' : 'refunded'; wd.adminNote=adminNote; wd.processedAt=new Date();
      const user = await User.findById(wd.userId); if (user) { user.balance += wd.amount; await user.save(); }
    } else if (action==='processing') { wd.status='processing'; wd.adminNote=adminNote; }
    await wd.save();
    res.json({ success:true, wd });
  } catch(err) { console.error(err); res.status(500).json({ success:false }); }
});

app.listen(PORT, ()=>console.log(`🚀 Server running on ${PORT}`));

/*
=========================================================
📝 .env TEMPLATE (create a file named ".env" in root):
=========================================================
PORT=5000
MONGODB_URI=your_mongodb_connection_string
JWT_SECRET=your_super_secret_jwt_key
ADMIN_SECRET=your_admin_secret_key

PHONEPE_MERCHANT_ID=your_phonepe_merchant_id
PHONEPE_SECRET=your_phonepe_salt_key
PHONEPE_SALT_INDEX=1
PHONEPE_BASE_URL=https://mercury-uat.phonepe.com   # Sandbox URL (use production URL later)

FRONTEND_URL=https://your-frontend.vercel.app
BACKEND_URL=https://your-backend.up.railway.app
=========================================================
*/