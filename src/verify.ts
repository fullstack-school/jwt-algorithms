// The verifier the article recommends: every key id maps to one key and one algorithm.
import type { KeyObject } from 'node:crypto';
import { decodeProtectedHeader, type JWTPayload, jwtVerify } from 'jose';
import type { Alg } from './keys.ts';

export type KeyEntry = { alg: Alg; key: KeyObject; issuer: string; audience: string };

// #region pinned
export function pinnedVerifier(keys: Record<string, KeyEntry>) {
  return async (token: string): Promise<JWTPayload> => {
    const { kid } = decodeProtectedHeader(token);
    const entry = kid ? keys[kid] : undefined;
    if (!entry) throw new Error('unknown key id');
    // The key decides the algorithm. The token's own alg header only has to agree with it.
    const { payload } = await jwtVerify(token, entry.key, {
      algorithms: [entry.alg],
      issuer: entry.issuer,
      audience: entry.audience,
    });
    return payload;
  };
}
// #endregion pinned
