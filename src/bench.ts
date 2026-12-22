// Times sign and verify for each algorithm through jose, jsonwebtoken 9 and raw node:crypto,
// and a Postgres round trip when DATABASE_URL is set. Prints a table; --json writes results/bench.json.
import { createHmac, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import { jwtVerify, SignJWT } from 'jose';
import jwt from 'jsonwebtoken';
import pg from 'pg';
import { ALGS, type Alg, CLAIMS, makeKeys } from './keys.ts';

const N = Number(process.env.BENCH_N ?? 5000);
const WARMUP = 1000;
type Row = {
  lib: string;
  alg: Alg | 'db';
  op: string;
  p50: number;
  p99: number;
  opsPerSec: number;
};

// #region time
async function time(fn: () => unknown, n = N) {
  for (let i = 0; i < WARMUP; i++) await fn();
  const each = new Float64Array(n);
  const start = process.hrtime.bigint();
  for (let i = 0; i < n; i++) {
    const t = process.hrtime.bigint();
    await fn(); // one call at a time, the way one request verifies one token
    each[i] = Number(process.hrtime.bigint() - t) / 1000;
  }
  const total = Number(process.hrtime.bigint() - start) / 1e9;
  each.sort();
  const at = (q: number) => each[Math.min(n - 1, Math.floor(q * n))];
  return { p50: at(0.5), p99: at(0.99), opsPerSec: n / total };
}
// #endregion time

const keys = makeKeys();
const rows: Row[] = [];
const add = async (lib: string, alg: Alg | 'db', op: string, fn: () => unknown, n?: number) => {
  const r = await time(fn, n);
  rows.push({ lib, alg, op, ...r });
};

for (const alg of ALGS) {
  const k = keys[alg];
  // #region jose
  const token = await new SignJWT(CLAIMS)
    .setProtectedHeader({ alg, typ: 'JWT', kid: '2026-12' })
    .setIssuedAt()
    .setExpirationTime('15m')
    .sign(k.signKey);
  const verify = () =>
    jwtVerify(token, k.verifyKey, {
      algorithms: [alg],
      issuer: CLAIMS.iss,
      audience: CLAIMS.aud,
    });
  // #endregion jose
  const sign = () =>
    new SignJWT(CLAIMS)
      .setProtectedHeader({ alg, typ: 'JWT', kid: '2026-12' })
      .setIssuedAt()
      .setExpirationTime('15m')
      .sign(k.signKey);
  await add('jose', alg, 'sign', sign, alg === 'RS256' ? Math.ceil(N / 4) : N);
  await add('jose', alg, 'verify', verify);

  if (alg !== 'EdDSA') {
    // jsonwebtoken 9 has no EdDSA. KeyObjects, so no PEM is parsed per call.
    const t2 = jwt.sign(CLAIMS, k.signPem, { algorithm: alg, expiresIn: '15m', keyid: '2026-12' });
    await add(
      'jsonwebtoken',
      alg,
      'sign',
      () => jwt.sign(CLAIMS, k.signKey, { algorithm: alg, expiresIn: '15m' }),
      alg === 'RS256' ? Math.ceil(N / 4) : N,
    );
    await add('jsonwebtoken', alg, 'verify', () =>
      jwt.verify(t2, k.verifyKey, { algorithms: [alg], issuer: CLAIMS.iss, audience: CLAIMS.aud }),
    );
  }

  // Raw node:crypto: the signature over the same header.payload bytes, no JWT parsing or claim checks.
  const [h, p, s] = token.split('.');
  const data = Buffer.from(`${h}.${p}`);
  const sig = Buffer.from(s, 'base64url');
  const opts = alg === 'ES256' ? { dsaEncoding: 'ieee-p1363' as const } : {};
  const hash = alg === 'EdDSA' ? null : 'sha256';
  if (alg === 'HS256') {
    await add('node:crypto', alg, 'sign', () =>
      createHmac('sha256', k.signKey).update(data).digest(),
    );
    await add('node:crypto', alg, 'verify', () =>
      createHmac('sha256', k.verifyKey).update(data).digest().equals(sig),
    );
  } else {
    await add(
      'node:crypto',
      alg,
      'sign',
      () => cryptoSign(hash, data, { key: k.signKey, ...opts }),
      alg === 'RS256' ? Math.ceil(N / 4) : N,
    );
    await add('node:crypto', alg, 'verify', () =>
      cryptoVerify(hash, data, { key: k.verifyKey, ...opts }, sig),
    );
  }
}

// #region db
if (process.env.DATABASE_URL) {
  const db = new pg.Client({ connectionString: process.env.DATABASE_URL });
  await db.connect();
  await db.query('CREATE TABLE IF NOT EXISTS users (id text PRIMARY KEY, email text, role text)');
  await db.query(
    "INSERT INTO users VALUES ('user_8f3a2c91', 'ada@example.com', 'member') ON CONFLICT DO NOTHING",
  );
  await add('pg', 'db', 'SELECT user by id', () =>
    db.query('SELECT id, email, role FROM users WHERE id = $1', ['user_8f3a2c91']),
  );
  await db.end();
}
// #endregion db

const on = {
  date: new Date().toISOString().slice(0, 10),
  node: process.version,
  cpu: os.cpus()[0]?.model.trim(),
  cores: os.availableParallelism(),
  os: `${os.type()} ${os.release()}`,
  runner: process.env.RUNNER_NAME ? `GitHub ${process.env.ImageOS ?? ''}`.trim() : 'local',
  n: N,
};
console.log(`${on.date} · ${on.runner} · ${on.cpu} · ${on.node} · ${N} calls each`);
console.log('lib           alg    op                  p50 µs   p99 µs     ops/s');
for (const r of rows) {
  console.log(
    `${r.lib.padEnd(13)} ${r.alg.padEnd(6)} ${r.op.padEnd(18)} ${r.p50.toFixed(1).padStart(7)}  ${r.p99.toFixed(1).padStart(7)}  ${Math.round(r.opsPerSec).toString().padStart(8)}`,
  );
}
if (process.argv.includes('--json')) {
  mkdirSync('results', { recursive: true });
  writeFileSync('results/bench.json', `${JSON.stringify({ on, rows }, null, 2)}\n`);
}
