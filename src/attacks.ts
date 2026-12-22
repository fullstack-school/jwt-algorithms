// The tokens an attacker can make without any private key or secret, and a valid one as the control.
import { createHmac, type KeyObject } from 'node:crypto';
import { SignJWT } from 'jose';

export const IDP = { iss: 'https://id.example.com', aud: 'notes-api', kid: 'idp-2026' };
const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
const now = () => Math.floor(Date.now() / 1000);
const adminClaims = () => ({
  sub: 'user_1',
  role: 'admin',
  iss: IDP.iss,
  aud: IDP.aud,
  exp: now() + 900,
});

export async function validToken(idpPrivateKey: KeyObject) {
  return new SignJWT({ role: 'member' })
    .setProtectedHeader({ alg: 'RS256', typ: 'JWT', kid: IDP.kid })
    .setSubject('user_2')
    .setIssuer(IDP.iss)
    .setAudience(IDP.aud)
    .setExpirationTime('15m')
    .sign(idpPrivateKey);
}

// #region forge
// The identity provider's public key is public: anyone can fetch the PEM.
// Use it as an HMAC secret and claim the token is HS256.
export function forgedHs256(idpPublicPem: string) {
  const head = b64({ alg: 'HS256', typ: 'JWT', kid: IDP.kid });
  const body = b64(adminClaims());
  const sig = createHmac('sha256', idpPublicPem).update(`${head}.${body}`).digest('base64url');
  return `${head}.${body}.${sig}`;
}
// #endregion forge

export function algNone() {
  return `${b64({ alg: 'none', typ: 'JWT', kid: IDP.kid })}.${b64(adminClaims())}.`;
}

export async function expired(idpPrivateKey: KeyObject) {
  return new SignJWT({ role: 'admin' })
    .setProtectedHeader({ alg: 'RS256', typ: 'JWT', kid: IDP.kid })
    .setSubject('user_1')
    .setIssuer(IDP.iss)
    .setAudience(IDP.aud)
    .setExpirationTime(now() - 3600)
    .sign(idpPrivateKey);
}
