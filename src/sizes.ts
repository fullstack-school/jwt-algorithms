// Token size for the same claims and header under each algorithm.
import { SignJWT } from 'jose';
import { ALGS, CLAIMS, makeKeys } from './keys.ts';

export async function sizes() {
  const keys = makeKeys();
  const out = [];
  for (const alg of ALGS) {
    const token = await new SignJWT(CLAIMS)
      .setProtectedHeader({ alg, typ: 'JWT', kid: '2026-12' })
      .setIssuedAt(1766361600)
      .setExpirationTime(1766362500)
      .sign(keys[alg].signKey);
    const sig = token.split('.')[2];
    out.push({ alg, token: token.length, signature: Buffer.from(sig, 'base64url').length });
  }
  return out;
}

if (import.meta.main) {
  console.log('alg    token bytes  signature bytes');
  for (const r of await sizes()) {
    console.log(
      `${r.alg.padEnd(6)} ${String(r.token).padStart(11)}  ${String(r.signature).padStart(15)}`,
    );
  }
}
