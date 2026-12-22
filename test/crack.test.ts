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
