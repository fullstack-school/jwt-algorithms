// Keys and claims shared by the bench, the size table and the attack suite.
import { createSecretKey, generateKeyPairSync, type KeyObject, randomBytes } from 'node:crypto';

export const ALGS = ['HS256', 'RS256', 'ES256', 'EdDSA'] as const;
export type Alg = (typeof ALGS)[number];

// One claim set for every token: what a typical access token carries.
export const CLAIMS = {
  sub: 'user_8f3a2c91',
  role: 'member',
  iss: 'https://api.example.com',
  aud: 'notes-api',
};

export type KeySet = {
  alg: Alg;
  signKey: KeyObject; // private key, or the secret
  verifyKey: KeyObject; // public key, or the same secret
  signPem: string | Buffer; // what jsonwebtoken takes
  verifyPem: string | Buffer;
};

// #region keys
export function makeKeys(): Record<Alg, KeySet> {
  const secret = randomBytes(32); // 256 bits: RFC 7518's minimum for HS256
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const ed = generateKeyPairSync('ed25519');
  // #endregion keys
  const pem = (k: KeyObject, type: 'pkcs8' | 'spki') => k.export({ type, format: 'pem' }) as string;
  const pair = (alg: Alg, p: { privateKey: KeyObject; publicKey: KeyObject }): KeySet => ({
    alg,
    signKey: p.privateKey,
    verifyKey: p.publicKey,
    signPem: pem(p.privateKey, 'pkcs8'),
    verifyPem: pem(p.publicKey, 'spki'),
  });
  return {
    HS256: {
      alg: 'HS256',
      signKey: createSecretKey(secret),
      verifyKey: createSecretKey(secret),
      signPem: secret,
      verifyPem: secret,
    },
    RS256: pair('RS256', rsa),
    ES256: pair('ES256', ec),
    EdDSA: pair('EdDSA', ed),
  };
}
