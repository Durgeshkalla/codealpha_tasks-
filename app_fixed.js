// app_fixed.js
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bodyParser = require('body-parser');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const path = require('path');
const { spawn } = require('child_process');
const xss = require('xss');
const dotenv = require('dotenv');
dotenv.config();

const app = express();
app.use(helmet());
app.use(bodyParser.urlencoded({ extended: false }));
app.use(bodyParser.json());

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  message: 'Too many login attempts. Try again later.'
});

const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) throw new Error('JWT_SECRET not set in environment');

const bcrypt = require('bcrypt');
const users = [
  { id: 1, username: 'alice', passwordHash: bcrypt.hashSync('alicepass', 10), role: 'user' },
  { id: 2, username: 'bob', passwordHash: bcrypt.hashSync('bobpass', 10), role: 'user' }
];

function authMiddleware(req, res, next) {
  const auth = req.headers['authorization'];
  if (!auth) return res.status(401).send('Auth required');
  const token = auth.split(' ')[1];
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload;
    next();
  } catch (err) {
    return res.status(401).send('Invalid token');
  }
}

app.post('/login', authLimiter, async (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string')
    return res.status(400).send('Invalid input');

  const user = users.find(u => u.username === username);
  if (!user) return res.status(401).send('Invalid credentials');

  const match = await bcrypt.compare(password, user.passwordHash);
  if (!match) return res.status(401).send('Invalid credentials');

  const token = jwt.sign({ sub: user.id, role: user.role }, JWT_SECRET, { expiresIn: '15m' });
  res.json({ token });
});

app.get('/search', (req, res) => {
  const qRaw = req.query.q || '';
  if (typeof qRaw !== 'string' || qRaw.length > 100) return res.status(400).send('Invalid query');
  const q = qRaw.replace(/[^\w\s-]/g, '');
  const results = users.filter(u => u.username.includes(q));
  const safeQ = xss(qRaw);
  res.send(`<h1>Results for "${safeQ}"</h1><pre>${JSON.stringify(results)}</pre>`);
});

app.post('/admin/delete', authMiddleware, (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).send('Admin only');
  const id = Number(req.body.id);
  if (!Number.isInteger(id) || id <= 0) return res.status(400).send('Invalid id');
  const idx = users.findIndex(u => u.id === id);
  if (idx !== -1) users.splice(idx, 1);
  res.send('deleted');
});

const upload = multer({
  dest: './uploads',
  limits: { fileSize: 2 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const allowed = ['.png', '.jpg', '.jpeg', '.pdf'];
    const ext = path.extname(file.originalname).toLowerCase();
    if (!allowed.includes(ext)) return cb(new Error('Invalid file type'));
    cb(null, true);
  }
});

app.post('/upload', authMiddleware, upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).send('No file uploaded');
  res.send(`uploaded: ${path.basename(req.file.filename)}`);
});

app.get('/ping', (req, res) => {
  const host = req.query.host || 'localhost';
  if (!/^[a-zA-Z0-9.\-:]+$/.test(host) || host.length > 100) return res.status(400).send('Invalid host');
  const p = spawn('ping', ['-c', '1', host], { shell: false });
  let out = '';
  p.stdout.on('data', chunk => out += chunk.toString());
  p.on('close', code => {
    if (code !== 0) return res.status(500).send('ping failed');
    res.send(`<pre>${out}</pre>`);
  });
});

app.listen(3000, () => console.log('SECURE app listening on 3000'));
