import crypto from 'node:crypto';
import express from 'express';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';

const app = express();
app.use(express.json());

// Demo users. Passwords are plain text here only to keep the example short.
const users = [
  { id: 1, email: 'ada@example.com', password: 'correct horse', role: 'admin' },
  { id: 2, email: 'bob@example.com', password: 'battery staple', role: 'member' },
];

// Hash the demo passwords once at startup so login never compares plain text.
for (const user of users) {
  user.passwordHash = bcrypt.hashSync(user.password, 10);
  delete user.password;
}

// Used to keep response time the same whether or not the email exists.
const dummyHash = bcrypt.hashSync(crypto.randomBytes(16).toString('hex'), 10);

let JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  if (process.env.NODE_ENV === 'production') {
    throw new Error('JWT_SECRET must be set in production');
  }
  JWT_SECRET = crypto.randomBytes(32).toString('hex');
  console.warn('JWT_SECRET not set; using a random secret (tokens will not survive restarts)');
}
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN ?? '1h';

const publicUser = ({ id, email, role }) => ({ id, email, role });

app.post('/login', async (req, res) => {
  const { email, password } = req.body ?? {};
  if (typeof email !== 'string' || typeof password !== 'string') {
    return res.status(400).json({ error: 'email and password are required' });
  }

  const user = users.find((u) => u.email === email.trim().toLowerCase());
  const ok = await bcrypt.compare(password, user?.passwordHash ?? dummyHash);
  if (!user || !ok) {
    return res.status(401).json({ error: 'invalid email or password' });
  }

  const token = jwt.sign({ sub: String(user.id) }, JWT_SECRET, {
    algorithm: 'HS256',
    expiresIn: JWT_EXPIRES_IN,
  });
  res.json({ token, user: publicUser(user) });
});

function requireAuth(req, res, next) {
  const [scheme, token] = (req.get('authorization') ?? '').split(' ');
  if (scheme !== 'Bearer' || !token) {
    return res.status(401).json({ error: 'missing bearer token' });
  }

  let payload;
  try {
    payload = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
  } catch {
    return res.status(401).json({ error: 'invalid or expired token' });
  }

  const user = users.find((u) => String(u.id) === payload.sub);
  if (!user) {
    return res.status(401).json({ error: 'invalid or expired token' });
  }
  req.user = user;
  next();
}

app.get('/me', requireAuth, (req, res) => {
  res.json(publicUser(req.user));
});

const port = Number(process.env.PORT ?? 3000);
app.listen(port, () => console.log(`listening on ${port}`));

export { app, users, requireAuth };
