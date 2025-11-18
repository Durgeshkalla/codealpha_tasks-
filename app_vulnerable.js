// app_vulnerable.js
const express = require('express');
const bodyParser = require('body-parser');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const fs = require('fs');

const app = express();
app.use(bodyParser.urlencoded({ extended: false }));
app.use(bodyParser.json());

const JWT_SECRET = 'secret123';
const ADMIN_PASSWORD = 'adminpass';

const users = [
  { id: 1, username: 'alice', password: 'alicepass', role: 'user' },
  { id: 2, username: 'bob', password: 'bobpass', role: 'user' }
];

app.post('/login', (req, res) => {
  const { username, password } = req.body;
  const user = users.find(u => u.username === username && u.password === password);
  if (!user) return res.status(401).send('Invalid credentials');
  const token = jwt.sign({ sub: user.id, role: user.role }, JWT_SECRET);
  res.json({ token });
});

app.get('/search', (req, res) => {
  const q = req.query.q || '';
  const results = users.filter(u => u.username.indexOf(q) !== -1);
  res.send(`<h1>Results for "${q}"</h1><pre>${JSON.stringify(results)}</pre>`);
});

app.post('/admin/delete', (req, res) => {
  const token = req.headers['authorization']?.split(' ')[1];
  if (!token) return res.status(401).send('Auth required');
  const payload = jwt.verify(token, JWT_SECRET);
  if (payload.role !== 'admin') return res.status(403).send('Admin only');
  const id = parseInt(req.body.id, 10);
  const idx = users.findIndex(u => u.id === id);
  if (idx !== -1) users.splice(idx, 1);
  res.send('deleted');
});

const upload = multer({ dest: './uploads' });
app.post('/upload', upload.single('file'), (req, res) => {
  res.send(`uploaded: ${req.file.originalname}`);
});

app.get('/ping', (req, res) => {
  const host = req.query.host || 'localhost';
  const { exec } = require('child_process');
  exec(`ping -c 1 ${host}`, (err, stdout) => {
    if (err) return res.status(500).send('error');
    res.send(`<pre>${stdout}</pre>`);
  });
});

app.listen(3000, () => console.log('VULN app listening on 3000'));
