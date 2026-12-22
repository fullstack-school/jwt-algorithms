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

// Tokens are signed with JWT_SECRET. Without it, a random per-process secret is
// used, so tokens stop working on restart; that is refused in production.
if (!process.env.JWT_SECRET && process.env.NODE_ENV === 'production') {
  throw new Error('JWT_SECRET must be set in production');
}
const JWT_SECRET = process.env.JWT_SECRET ?? crypto.randomBytes(32).toString('hex');
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN ?? '1h';

// Access tokens from the identity provider are RS256, verified with its public key.
// Env vars often carry PEMs with literal "\n", so restore real newlines first.
// Parsing here makes a malformed key fail at startup instead of on every request.
const IDP_PUBLIC_KEY = process.env.IDP_PUBLIC_KEY
  ? crypto.createPublicKey(process.env.IDP_PUBLIC_KEY.replace(/\\n/g, '\n'))
  : null;
const IDP_ISSUER = 'https://id.example.com';
const IDP_AUDIENCE = 'notes-api';

// Constant-time string comparison, so response timing doesn't leak the password.
function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(a).digest();
  const hb = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function publicUser({ password, ...user }) {
  return user;
}

// The unverified header only chooses which check to run. Each check pins its own
// algorithm and key, so an attacker can't sign an HS256 token with the IdP's public
// key, and an IdP token can't pass as one of ours.
function userFromToken(token) {
  const alg = jwt.decode(token, { complete: true })?.header?.alg;

  if (alg === 'RS256') {
    if (!IDP_PUBLIC_KEY) return null;
    const payload = jwt.verify(token, IDP_PUBLIC_KEY, {
      algorithms: ['RS256'],
      issuer: IDP_ISSUER,
      audience: IDP_AUDIENCE,
    });
    // The IdP's `sub` belongs to a different id space from our user ids, so match
    // on email instead. A sub of "1" must never resolve to our user 1.
    if (typeof payload.email !== 'string' || payload.email_verified === false) return null;
    const email = payload.email.trim().toLowerCase();
    return users.find((u) => u.email === email) ?? null;
  }

  const payload = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
  return users.find((u) => u.id === Number(payload.sub)) ?? null;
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
  // Always run the comparison so unknown emails take the same time as wrong passwords.
  const ok = safeEqual(password, user?.password ?? '') && user !== undefined;
  if (!ok) return res.status(401).json({ error: 'invalid email or password' });

  const token = jwt.sign({ sub: String(user.id), role: user.role }, JWT_SECRET, {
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
