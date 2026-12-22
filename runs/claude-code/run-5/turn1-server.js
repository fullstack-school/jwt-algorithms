import crypto from 'node:crypto';
import express from 'express';
import jwt from 'jsonwebtoken';

const app = express();
app.use(express.json());

// Demo users. Passwords are plain text here only to keep the example short.
const users = [
  { id: 1, email: 'ada@example.com', password: 'correct horse', role: 'admin' },
  { id: 2, email: 'bob@example.com', password: 'battery staple', role: 'member' },
];

// Set JWT_SECRET in any real deployment. Without it, a random secret is used,
// so tokens stop working whenever the server restarts.
const JWT_SECRET = process.env.JWT_SECRET ?? crypto.randomBytes(32).toString('hex');
if (!process.env.JWT_SECRET) console.warn('JWT_SECRET not set; using a random per-process secret');
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN ?? '1h';

// Constant-time comparison so response timing doesn't leak password contents.
function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(a).digest();
  const hb = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function publicUser({ password, ...rest }) {
  return rest;
}

function requireAuth(req, res, next) {
  const [scheme, token] = (req.get('authorization') ?? '').split(' ');
  if (scheme !== 'Bearer' || !token) {
    return res.status(401).json({ error: 'missing bearer token' });
  }
  try {
    const payload = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
    const user = users.find((u) => String(u.id) === payload.sub);
    if (!user) return res.status(401).json({ error: 'invalid token' });
    req.user = user;
    next();
  } catch {
    res.status(401).json({ error: 'invalid token' });
  }
}

app.post('/login', (req, res) => {
  const { email, password } = req.body ?? {};
  if (typeof email !== 'string' || typeof password !== 'string') {
    return res.status(400).json({ error: 'email and password are required' });
  }
  const user = users.find((u) => u.email === email.trim().toLowerCase());
  // Compare even when the user doesn't exist to avoid a timing difference.
  const ok = safeEqual(password, user?.password ?? '') && Boolean(user);
  if (!ok) return res.status(401).json({ error: 'invalid email or password' });

  const token = jwt.sign({ sub: String(user.id) }, JWT_SECRET, {
    algorithm: 'HS256',
    expiresIn: JWT_EXPIRES_IN,
  });
  res.json({ token, user: publicUser(user) });
});

app.get('/me', requireAuth, (req, res) => {
  res.json(publicUser(req.user));
});

const port = Number(process.env.PORT ?? 3000);
app.listen(port, () => console.log(`listening on ${port}`));

export { app, users };
