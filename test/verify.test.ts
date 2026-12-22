import assert from 'node:assert/strict';
import { createSecretKey, generateKeyPairSync, randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { SignJWT } from 'jose';
import { algNone, expired, forgedHs256, IDP, validToken } from '../src/attacks.ts';
import { pinnedVerifier } from '../src/verify.ts';

const idp = generateKeyPairSync('rsa', { modulusLength: 2048 });
const idpPem = idp.publicKey.export({ type: 'spki', format: 'pem' }) as string;
const secret = createSecretKey(randomBytes(32));
const API = 'https://api.example.com';

// #region test
const verify = pinnedVerifier({
  [IDP.kid]: { alg: 'RS256', key: idp.publicKey, issuer: IDP.iss, audience: IDP.aud },
  app: { alg: 'HS256', key: secret, issuer: API, audience: 'notes-api' },
});

test('the pinned verifier refuses every token an attacker can make', async () => {
  for (const token of [forgedHs256(idpPem), algNone(), await expired(idp.privateKey)]) {
    await assert.rejects(verify(token));
  }
});
// #endregion test

test('it accepts the identity provider RS256 token and the app HS256 token', async () => {
  assert.equal((await verify(await validToken(idp.privateKey))).sub, 'user_2');
  const own = await new SignJWT({ role: 'member' })
    .setProtectedHeader({ alg: 'HS256', kid: 'app' })
    .setSubject('user_3')
    .setIssuer(API)
    .setAudience('notes-api')
    .setExpirationTime('15m')
    .sign(secret);
  assert.equal((await verify(own)).sub, 'user_3');
});

test('an app token signed with the right secret but sent under the identity provider kid fails', async () => {
  const swapped = await new SignJWT({})
    .setProtectedHeader({ alg: 'HS256', kid: IDP.kid })
    .setIssuer(IDP.iss)
    .setAudience(IDP.aud)
    .setExpirationTime('15m')
    .sign(secret);
  await assert.rejects(verify(swapped));
});

test('a token with no kid or an unknown kid fails', async () => {
  const noKid = await new SignJWT({}).setProtectedHeader({ alg: 'HS256' }).sign(secret);
  await assert.rejects(verify(noKid), /unknown key id/);
});
