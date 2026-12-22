// Runs every verify call in verifiers.ts against a valid token and the three attacks.
import { algNone, expired, forgedHs256, validToken } from './attacks.ts';
import { setup, VERIFIERS } from './verifiers.ts';

export const ATTACKS = ['valid RS256', 'forged HS256', 'alg: none', 'expired'] as const;

export async function matrix() {
  const s = setup();
  const tokens = {
    'valid RS256': await validToken(s.idp.privateKey),
    'forged HS256': forgedHs256(s.idpPublicPem),
    'alg: none': algNone(),
    expired: await expired(s.idp.privateKey),
  };
  const rows = [];
  for (const v of VERIFIERS) {
    const verify = v.make(s);
    const cells: Record<string, boolean> = {};
    for (const a of ATTACKS) {
      cells[a] = await verify(tokens[a]).then(
        () => true,
        () => false,
      );
    }
    rows.push({ name: v.name, accepted: cells });
  }
  return rows;
}

if (import.meta.main) {
  console.log('accepted?'.padEnd(60), ATTACKS.join(' | '));
  for (const r of await matrix()) {
    console.log(
      r.name.padEnd(60),
      ATTACKS.map((a) => (r.accepted[a] ? 'ACCEPTED' : 'rejected').padEnd(a.length)).join(' | '),
    );
  }
}
