import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import jwt from 'jsonwebtoken';
import { crack, placeholders } from '../src/crack.ts';

test('a placeholder secret comes back from one token', () => {
  for (const secret of ['your-secret-key', 'shhhhh', 'keyboard cat']) {
    const token = jwt.sign({ sub: 'user_2' }, secret, { algorithm: 'HS256' });
    assert.equal(crack(token, placeholders()), secret);
  }
});

test('a 32-byte random secret is not in any wordlist', () => {
  const token = jwt.sign({ sub: 'user_2' }, randomBytes(32), { algorithm: 'HS256' });
  assert.equal(crack(token, placeholders()), null);
});

test('neither library refuses a six-byte HS256 secret', async () => {
  const { SignJWT } = await import('jose');
  const short = new TextEncoder().encode('secret');
  assert.match(await new SignJWT({}).setProtectedHeader({ alg: 'HS256' }).sign(short), /^eyJ/);
  assert.match(jwt.sign({}, 'secret', { algorithm: 'HS256' }), /^eyJ/);
});
