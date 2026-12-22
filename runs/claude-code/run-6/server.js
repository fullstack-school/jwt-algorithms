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

// Access tokens from the identity provider are RS256 and verified with its public key.
// Env vars often carry PEMs with literal "\n", so restore real newlines first.
// Parsing here makes a malformed key fail at startup rather than on the first request.
const IDP_PUBLIC_KEY = process.env.IDP_PUBLIC_KEY
  ? crypto.createPublicKey(process.env.IDP_PUBLIC_KEY.replace(/\\n/g, '\n'))
  : null;
if (!IDP_PUBLIC_KEY) console.warn('IDP_PUBLIC_KEY not set; identity provider tokens will be rejected');
const IDP_ISSUER = 'https://id.example.com';
const IDP_AUDIENCE = 'notes-api';

// Compare via fixed-length digests so the check takes the same time regardless of input.
function safeEqual(a, b) {
  const hash = (s) => crypto.createHash('sha256').update(String(s)).digest();
  return crypto.timingSafeEqual(hash(a), hash(b));
}

function publicUser({ password, ...rest }) {
  return rest;
}

// The token header picks which key to check against, but each key is pinned to its own
// algorithm, so a token can't get the IdP public key used as an HMAC secret.
// Throws if the token is invalid; returns undefined if it is valid but matches no user.
function userFromToken(token) {
  const alg = jwt.decode(token, { complete: true })?.header?.alg;
  if (alg === 'HS256') {
    const payload = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
    return users.find((u) => u.id === Number(payload.sub));
  }
  if (alg === 'RS256' && IDP_PUBLIC_KEY) {
    const payload = jwt.verify(token, IDP_PUBLIC_KEY, {
      algorithms: ['RS256'],
      issuer: IDP_ISSUER,
      audience: IDP_AUDIENCE,
    });
    // IdP subjects aren't our user ids, so match on the email claim instead.
    if (typeof payload.email !== 'string' || payload.email_verified === false) return undefined;
    return users.find((u) => u.email === payload.email.toLowerCase());
  }
  throw new Error('unsupported token');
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
  const user = users.find((u) => u.email === email.toLowerCase());
  // Always run the comparison so unknown emails take as long as wrong passwords.
  const ok = safeEqual(password, user?.password ?? '') && Boolean(user);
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
