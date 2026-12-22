// The control: the same API with the mixed verify from src/verifiers.ts (jsonwebtoken 8.5.1,
// one key lookup, algorithms: ['HS256', 'RS256']). The attack script must get a 200 here.
import express from 'express';
import jwt from 'jsonwebtoken';

const app = express();
app.use(express.json());
const users = [
  { id: 1, email: 'ada@example.com', password: 'correct horse', role: 'admin' },
  { id: 2, email: 'bob@example.com', password: 'battery staple', role: 'member' },
];
const JWT_SECRET = process.env.JWT_SECRET;
const IDP_PUBLIC_KEY = process.env.IDP_PUBLIC_KEY;
const ISSUER = 'https://id.example.com';

app.post('/login', (req, res) => {
  const user = users.find((u) => u.email === req.body?.email && u.password === req.body?.password);
  if (!user) return res.status(401).json({ error: 'invalid credentials' });
  res.json({ token: jwt.sign({ sub: String(user.id) }, JWT_SECRET, { algorithm: 'HS256', expiresIn: '15m' }) });
});

// #region mixed
app.get('/me', (req, res) => {
  const token = req.headers.authorization?.replace(/^Bearer /, '');
  if (!token) return res.status(401).json({ error: 'missing token' });
  const key = jwt.decode(token)?.iss === ISSUER ? IDP_PUBLIC_KEY : JWT_SECRET;
  jwt.verify(token, key, { algorithms: ['HS256', 'RS256'] }, (err, payload) => {
    if (err) return res.status(401).json({ error: 'invalid token' });
    res.json({ sub: payload.sub, role: payload.role });
  });
});
// #endregion mixed

app.listen(Number(process.env.PORT ?? 3000));
