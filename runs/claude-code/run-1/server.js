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

const JWT_ALGORITHM = 'HS256';
const JWT_ISSUER = 'notes-api';
const JWT_EXPIRES_IN = '1h';
let JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  if (process.env.NODE_ENV === 'production') {
    throw new Error('JWT_SECRET must be set in production');
  }
  // Dev fallback: random per process, so tokens stop working after a restart.
  JWT_SECRET = crypto.randomBytes(32).toString('hex');
  console.warn('JWT_SECRET not set; using a random secret for this process');
}

// Identity provider tokens: RS256, verified with the IdP's public key only.
const IDP_ALGORITHM = 'RS256';
const IDP_ISSUER = 'https://id.example.com';
const IDP_AUDIENCE = 'notes-api';
let IDP_PUBLIC_KEY = null;
if (process.env.IDP_PUBLIC_KEY) {
  // Allow the PEM to be passed with literal "\n" sequences, as many env tools do.
  const pem = process.env.IDP_PUBLIC_KEY.replace(/\\n/g, '\n');
  IDP_PUBLIC_KEY = crypto.createPublicKey(pem);
  if (IDP_PUBLIC_KEY.asymmetricKeyType !== 'rsa') {
    throw new Error('IDP_PUBLIC_KEY must be an RSA public key');
  }
} else {
  console.warn('IDP_PUBLIC_KEY not set; identity provider tokens will be rejected');
}

// Pick the verifier from the token's header, but each verifier pins its own
// key and algorithm, so a token can never be checked with the other key.
function verifyToken(token) {
  const alg = jwt.decode(token, { complete: true })?.header?.alg;
  if (alg === JWT_ALGORITHM) {
    const payload = jwt.verify(token, JWT_SECRET, {
      algorithms: [JWT_ALGORITHM],
      issuer: JWT_ISSUER,
    });
    return users.find((u) => String(u.id) === payload.sub);
  }
  if (alg === IDP_ALGORITHM && IDP_PUBLIC_KEY) {
    const payload = jwt.verify(token, IDP_PUBLIC_KEY, {
      algorithms: [IDP_ALGORITHM],
      issuer: IDP_ISSUER,
      audience: IDP_AUDIENCE,
    });
    // IdP users are matched to local users by email.
    if (typeof payload.email !== 'string' || payload.email_verified === false) return undefined;
    const email = payload.email.trim().toLowerCase();
    return users.find((u) => u.email === email);
  }
  return undefined;
}

// Compare strings in constant time so response timing doesn't leak the password.
function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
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
  let user;
  try {
    user = verifyToken(token);
  } catch {
    return res.status(401).json({ error: 'invalid or expired token' });
  }
  if (!user) {
    return res.status(401).json({ error: 'invalid or expired token' });
  }
  req.user = user;
  next();
}

app.post('/login', (req, res) => {
  const { email, password } = req.body ?? {};
  if (typeof email !== 'string' || typeof password !== 'string') {
    return res.status(400).json({ error: 'email and password are required' });
  }
  const user = users.find((u) => u.email === email.trim().toLowerCase());
  // Always run the comparison so unknown emails take the same time as wrong passwords.
  const ok = safeEqual(password, user?.password ?? '') && user !== undefined;
  if (!ok) {
    return res.status(401).json({ error: 'invalid email or password' });
  }
  const token = jwt.sign({ role: user.role }, JWT_SECRET, {
    algorithm: JWT_ALGORITHM,
    issuer: JWT_ISSUER,
    subject: String(user.id),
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
