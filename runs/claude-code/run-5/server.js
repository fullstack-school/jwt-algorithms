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
const LOCAL_ISSUER = 'notes-api';

// External identity provider. Its RS256 tokens are accepted only if IDP_PUBLIC_KEY is set.
// Literal "\n" sequences are unescaped so the PEM can be passed on a single line.
const IDP_ISSUER = 'https://id.example.com';
const IDP_AUDIENCE = 'notes-api';
const IDP_PUBLIC_KEY = process.env.IDP_PUBLIC_KEY
  ? crypto.createPublicKey(process.env.IDP_PUBLIC_KEY.replace(/\\n/g, '\n'))
  : null;
if (!IDP_PUBLIC_KEY) console.warn('IDP_PUBLIC_KEY not set; identity provider tokens will be rejected');

// Constant-time comparison so response timing doesn't leak password contents.
function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(a).digest();
  const hb = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function publicUser({ password, ...rest }) {
  return rest;
}

// Picks the verification key from the token's issuer, then pins the algorithm to
// that key's type. Never let the token's own "alg" header choose the algorithm:
// that would allow an HS256 token signed with the (public) IdP key.
function userFromToken(token) {
  const decoded = jwt.decode(token);
  if (!decoded || typeof decoded !== 'object') return null;

  if (decoded.iss === IDP_ISSUER) {
    if (!IDP_PUBLIC_KEY) return null;
    const payload = jwt.verify(token, IDP_PUBLIC_KEY, {
      algorithms: ['RS256'],
      issuer: IDP_ISSUER,
      audience: IDP_AUDIENCE,
    });
    // IdP subject IDs are not our user IDs, so match on the IdP's email claim.
    if (typeof payload.email !== 'string' || payload.email_verified === false) return null;
    const email = payload.email.toLowerCase();
    return users.find((u) => u.email === email) ?? null;
  }

  const payload = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'], issuer: LOCAL_ISSUER });
  return users.find((u) => String(u.id) === payload.sub) ?? null;
}

function requireAuth(req, res, next) {
  const [scheme, token] = (req.get('authorization') ?? '').split(' ');
  if (scheme !== 'Bearer' || !token) {
    return res.status(401).json({ error: 'missing bearer token' });
  }
  try {
    const user = userFromToken(token);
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
    issuer: LOCAL_ISSUER,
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
