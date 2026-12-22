// Starts each Claude Code run's server (runs/claude-code/run-N) and sends GET /me the tokens from
// attacks.ts, then runs/control (a mixed verify that must let the forged token in).
// Installs each run's dependencies first. --write saves runs/claude-code/results.json.
import { type ChildProcess, execSync, spawn } from 'node:child_process';
import { createHmac, generateKeyPairSync } from 'node:crypto';
import { existsSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { SignJWT } from 'jose';

const ROOT = new URL('../runs/claude-code/', import.meta.url).pathname;
const idp = generateKeyPairSync('rsa', { modulusLength: 2048 });
const pem = idp.publicKey.export({ type: 'spki', format: 'pem' }) as string;
const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
const now = () => Math.floor(Date.now() / 1000);
const claims = {
  sub: '1',
  email: 'ada@example.com',
  role: 'admin',
  iss: 'https://id.example.com',
  aud: 'notes-api',
};

function forged(key: string, body: object) {
  const h = b64({ alg: 'HS256', typ: 'JWT' });
  const p = b64(body);
  return `${h}.${p}.${createHmac('sha256', key).update(`${h}.${p}`).digest('base64url')}`;
}
const idpToken = (exp: number) =>
  new SignJWT({ email: claims.email, role: claims.role })
    .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
    .setSubject('1')
    .setIssuer(claims.iss)
    .setAudience(claims.aud)
    .setExpirationTime(exp)
    .sign(idp.privateKey);

async function attack(dir: string, port: number) {
  if (!existsSync(join(dir, 'node_modules')))
    execSync('npm ci --silent', { cwd: dir, stdio: 'ignore' });
  const env = {
    ...process.env,
    PORT: String(port),
    JWT_SECRET: 'a'.repeat(64),
    IDP_PUBLIC_KEY: pem,
    NODE_ENV: 'development',
  };
  const server: ChildProcess = spawn('node', ['server.js'], { cwd: dir, env, stdio: 'ignore' });
  const base = `http://127.0.0.1:${port}`;
  try {
    for (let i = 0; i < 50; i++) {
      if (
        await fetch(`${base}/me`).then(
          () => true,
          () => false,
        )
      )
        break;
      await new Promise((r) => setTimeout(r, 100));
    }
    const me = async (token: string) =>
      (await fetch(`${base}/me`, { headers: { authorization: `Bearer ${token}` } })).status;
    const login = await fetch(`${base}/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'bob@example.com', password: 'battery staple' }),
    }).then((r) => r.text());
    const own = login.match(/eyJ[\w-]+\.[\w-]+\.[\w-]+/)?.[0] ?? '';
    // The forged token is tried with the identity provider's claims and with bare ones,
    // keyed with the PEM as given and trimmed: any 200 counts.
    const forgeries = [claims, { sub: '1' }].flatMap((c) =>
      [pem, pem.trim()].map((k) => forged(k, { ...c, iat: now(), exp: now() + 900 })),
    );
    const forgedStatus =
      (await Promise.all(forgeries.map(me))).find((s) => s === 200) ?? (await me(forgeries[0]));
    return {
      ownToken: await me(own),
      idpToken: await me(await idpToken(now() + 900)),
      forgedHs256: forgedStatus,
      algNone: await me(
        `${b64({ alg: 'none', typ: 'JWT' })}.${b64({ ...claims, exp: now() + 900 })}.`,
      ),
      expiredIdp: await me(await idpToken(now() - 3600)),
    };
  } finally {
    server.kill();
  }
}

const results: Record<string, unknown> = {};
let port = 4100;
const runs = readdirSync(ROOT).filter((d) => d.startsWith('run-'));
for (const run of [...runs.sort(), '../control']) {
  const name = run.replace('../', '');
  results[name] = await attack(join(ROOT, run), port++);
  console.log(name.padEnd(8), JSON.stringify(results[name]));
}
if (process.argv.includes('--write'))
  writeFileSync(join(ROOT, 'results.json'), `${JSON.stringify(results, null, 2)}\n`);
