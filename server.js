const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const multer = require('multer');

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '123456';
const PARTNER_PIN = process.env.PARTNER_PIN || '1402';

const DATA_FILE = path.join(__dirname, 'data.json');
const UPLOAD_DIR = path.join(__dirname, 'uploads');

if (!fs.existsSync(UPLOAD_DIR)) {
  fs.mkdirSync(UPLOAD_DIR, { recursive: true });
}

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// নিরাপদ কুকি টোকেন
const hashToken = (val, salt) =>
  crypto.createHash('sha256').update(`${salt}:${val}`).digest('hex');

const PARTNER_TOKEN = hashToken(PARTNER_PIN, 'partner-lock-v1');
const ADMIN_TOKEN = hashToken(ADMIN_PASSWORD, 'admin-lock-v1');
const IS_PROD = process.env.NODE_ENV === 'production' || Boolean(process.env.RENDER);

function parseCookies(req) {
  const list = {};
  const rc = req.headers.cookie;
  if (!rc) return list;
  rc.split(';').forEach(cookie => {
    const parts = cookie.split('=');
    const key = parts.shift().trim();
    if (key) list[key] = decodeURIComponent(parts.join('='));
  });
  return list;
}

function cookieOpts(maxAgeMs) {
  return {
    httpOnly: true,
    sameSite: 'lax',
    secure: IS_PROD,
    path: '/',
    maxAge: maxAgeMs
  };
}

function isPartnerAuthed(req) {
  const cookies = parseCookies(req);
  return cookies.partner_auth === PARTNER_TOKEN || req.headers['x-partner-pin'] === PARTNER_PIN;
}

function isAdminAuthed(req) {
  const cookies = parseCookies(req);
  return cookies.admin_auth === ADMIN_TOKEN || req.headers['x-admin-password'] === ADMIN_PASSWORD;
}

function requirePartner(req, res, next) {
  if (isPartnerAuthed(req) || isAdminAuthed(req)) return next();
  return res.status(401).json({ error: 'লক খুলতে সঠিক পিন দাও।' });
}

function requireAdmin(req, res, next) {
  if (!isAdminAuthed(req)) {
    return res.status(401).json({ error: 'পাসওয়ার্ড সঠিক নয়!' });
  }
  if (parseCookies(req).admin_auth !== ADMIN_TOKEN) {
    res.cookie('admin_auth', ADMIN_TOKEN, cookieOpts(24 * 60 * 60 * 1000));
  }
  next();
}

// ছবি, ভিডিও ও ভয়েস সেভ করার কনফিগারেশন (প্রতি ফাইল সর্বোচ্চ 100 MB)
function getSafeExt(file) {
  const origExt = path.extname(file.originalname || '').toLowerCase();
  if (origExt && origExt.length <= 6 && /^\.[a-z0-9]+$/.test(origExt)) return origExt;
  if (file.mimetype.includes('jpeg')) return '.jpg';
  if (file.mimetype.includes('png')) return '.png';
  if (file.mimetype.includes('webp')) return '.webp';
  if (file.mimetype.includes('gif')) return '.gif';
  if (file.mimetype.includes('mp4')) return file.mimetype.startsWith('audio/') ? '.m4a' : '.mp4';
  if (file.mimetype.includes('quicktime')) return '.mov';
  if (file.mimetype.includes('webm')) return '.webm';
  if (file.mimetype.includes('ogg')) return '.ogg';
  return '.bin';
}

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UPLOAD_DIR),
  filename: (req, file, cb) => {
    const prefix = file.mimetype.startsWith('image/')
      ? 'photo'
      : file.mimetype.startsWith('video/')
      ? 'video'
      : 'voice';
    cb(null, `${prefix}-${Date.now()}-${Math.round(Math.random() * 1e6)}${getSafeExt(file)}`);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 100 * 1024 * 1024 }, // 100 MB প্রতি ফাইল
  fileFilter: (req, file, cb) => {
    if (
      file.mimetype.startsWith('audio/') ||
      file.mimetype.startsWith('image/') ||
      file.mimetype.startsWith('video/')
    ) {
      cb(null, true);
    } else {
      cb(new Error('শুধু ছবি, ভিডিও এবং অডিও ফাইল সাপোর্ট করে।'));
    }
  }
});

function loadData() {
  if (!fs.existsSync(DATA_FILE)) {
    const initial = { messages: [], visits: [] };
    fs.writeFileSync(DATA_FILE, JSON.stringify(initial, null, 2));
    return initial;
  }
  const parsed = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  parsed.messages = (parsed.messages || []).map(m => ({
    ...m,
    mediaFiles: Array.isArray(m.mediaFiles) ? m.mediaFiles : [],
    replies: Array.isArray(m.replies) ? m.replies : []
  }));
  return parsed;
}

function saveData(data) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(data, null, 2));
}

function deleteFileIfExists(filename) {
  if (!filename) return;
  const filePath = path.join(UPLOAD_DIR, path.basename(filename));
  if (fs.existsSync(filePath)) {
    try { fs.unlinkSync(filePath); } catch {}
  }
}

app.get('/admin', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});

// পার্টনার পিন লক API
app.get('/api/partner/status', (req, res) => {
  res.json({ unlocked: isPartnerAuthed(req) });
});

app.post('/api/partner/login', (req, res) => {
  const pin = String(req.body.pin || '').trim();
  if (pin === PARTNER_PIN) {
    res.cookie('partner_auth', PARTNER_TOKEN, cookieOpts(7 * 24 * 60 * 60 * 1000));
    return res.json({ ok: true });
  }
  res.status(401).json({ error: 'পিনটি মিলছে না! আরেকবার চেষ্টা করো।' });
});

app.post('/api/partner/logout', (req, res) => {
  res.clearCookie('partner_auth', { path: '/' });
  res.json({ ok: true });
});

// নিরাপদ মিডিয়া ও অডিও সার্ভ (ছবি, ভিডিও স্ট্রিমিং ও ডাউনলোডের জন্য)
function serveMedia(req, res) {
  const safeName = path.basename(req.params.filename);
  const filePath = path.join(UPLOAD_DIR, safeName);
  if (!fs.existsSync(filePath)) {
    return res.status(404).json({ error: 'ফাইলটি পাওয়া যায়নি।' });
  }
  if (req.query.download === '1') {
    return res.download(filePath, safeName);
  }
  res.sendFile(filePath);
}

app.get('/api/media/:filename', requirePartner, serveMedia);
app.get('/api/audio/:filename', requirePartner, serveMedia);

// ভিজিট ট্র্যাকিং
app.post('/api/visit', requirePartner, (req, res) => {
  const data = loadData();
  const ua = req.headers['user-agent'] || '';
  const device = /mobile|android|iphone|ipad/i.test(ua) ? 'Mobile 📱' : 'Desktop 💻';

  data.visits.unshift({ id: Date.now(), time: new Date().toISOString(), device });
  if (data.visits.length > 200) data.visits = data.visits.slice(0, 200);
  saveData(data);
  res.json({ ok: true });
});

// মেসেজ তালিকা
app.get('/api/messages', requirePartner, (req, res) => {
  res.json({ messages: loadData().messages });
});

app.post('/api/replies/seen', requirePartner, (req, res) => {
  const data = loadData();
  let changed = false;
  data.messages.forEach(m => {
    (m.replies || []).forEach(r => {
      if (!r.seenByPartner) {
        r.seenByPartner = true;
        changed = true;
      }
    });
  });
  if (changed) saveData(data);
  res.json({ ok: true });
});

// মনের কথা + ভয়েস + ছবি/ভিডিও সাবমিট
const messageUpload = upload.fields([
  { name: 'voice', maxCount: 1 },
  { name: 'media', maxCount: 5 }
]);

app.post('/api/messages', requirePartner, messageUpload, (req, res) => {
  const mood = req.body.mood || 'এমনিই কিছু বলার ছিল 💌';
  const need = req.body.need || 'শুধু শোনো 🫂';
  const text = (req.body.text || '').trim();

  const voiceFile = req.files && req.files.voice ? req.files.voice[0] : null;
  const uploadedMedia = req.files && req.files.media ? req.files.media : [];

  const audioFile = voiceFile ? voiceFile.filename : null;
  const audioDuration = req.body.duration || null;
  const mediaFiles = uploadedMedia.map(f => ({
    filename: f.filename,
    type: f.mimetype.startsWith('video/') ? 'video' : 'image',
    mimeType: f.mimetype
  }));

  if (!text && !audioFile && mediaFiles.length === 0) {
    return res.status(400).json({ error: 'কিছু লেখো অথবা ভয়েস/ছবি/ভিডিও যোগ করো।' });
  }

  const data = loadData();
  const newMessage = {
    id: Date.now().toString(),
    mood,
    need,
    text,
    audioFile,
    audioDuration,
    mediaFiles,
    createdAt: new Date().toISOString(),
    read: false,
    replies: []
  };

  data.messages.unshift(newMessage);
  saveData(data);
  res.json({ ok: true, message: newMessage });
});

// অ্যাডমিন API
app.post('/api/admin/login', (req, res) => {
  if (req.body.password === ADMIN_PASSWORD) {
    res.cookie('admin_auth', ADMIN_TOKEN, cookieOpts(24 * 60 * 60 * 1000));
    return res.json({ ok: true });
  }
  res.status(401).json({ error: 'ভুল পাসওয়ার্ড' });
});

app.get('/api/admin/data', requireAdmin, (req, res) => {
  res.json(loadData());
});

app.post('/api/admin/messages/:id/reply', requireAdmin, upload.single('voice'), (req, res) => {
  const text = (req.body.text || '').trim();
  const audioFile = req.file ? req.file.filename : null;

  if (!text && !audioFile) {
    return res.status(400).json({ error: 'রিপ্লাইয়ে কিছু লেখো অথবা ভয়েস রেকর্ড করো।' });
  }

  const data = loadData();
  const msg = data.messages.find(m => m.id === req.params.id);
  if (!msg) {
    deleteFileIfExists(audioFile);
    return res.status(404).json({ error: 'মেসেজটি পাওয়া যায়নি।' });
  }

  const reply = {
    id: Date.now().toString(),
    text,
    audioFile,
    createdAt: new Date().toISOString(),
    seenByPartner: false
  };

  msg.replies.push(reply);
  msg.read = true;
  saveData(data);
  res.json({ ok: true, reply });
});

app.patch('/api/admin/messages/:id/read', requireAdmin, (req, res) => {
  const data = loadData();
  const msg = data.messages.find(m => m.id === req.params.id);
  if (msg) {
    msg.read = !msg.read;
    saveData(data);
  }
  res.json({ ok: true });
});

app.delete('/api/admin/messages/:id', requireAdmin, (req, res) => {
  const data = loadData();
  const msg = data.messages.find(m => m.id === req.params.id);

  if (msg) {
    deleteFileIfExists(msg.audioFile);
    (msg.mediaFiles || []).forEach(m => deleteFileIfExists(m.filename));
    (msg.replies || []).forEach(r => deleteFileIfExists(r.audioFile));
  }

  data.messages = data.messages.filter(m => m.id !== req.params.id);
  saveData(data);
  res.json({ ok: true });
});

// ফাইল সাইজ বা ফরম্যাট এরর হ্যান্ডলার
app.use((err, req, res, next) => {
  if (err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE') {
    return res.status(400).json({ error: 'একটি ফাইল 100 MB-এর বেশি হওয়া যাবে না।' });
  }
  if (err) {
    return res.status(400).json({ error: err.message || 'ফাইল আপলোডে সমস্যা হয়েছে।' });
  }
  next();
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
