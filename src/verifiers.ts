// Verify calls an app might have once it accepts its own HS256 tokens and an identity provider's
// RS256 tokens. Each one resolves the key by the token's kid, the way a JWKS lookup does.
import {
  createHmac,
  createPublicKey,
  createSecretKey,
  generateKeyPairSync,
  type KeyObject,
  randomBytes,
  verify,
} from 'node:crypto';
import { jwtVerify } from 'jose';
import jwt9 from 'jsonwebtoken';
import jwt8 from 'jsonwebtoken8';
import { IDP } from './attacks.ts';
import { pinnedVerifier } from './verify.ts';

export function setup() {
  const idp = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const idpPublicPem = idp.publicKey.export({ type: 'spki', format: 'pem' }) as string;
  const appSecret = randomBytes(32);
  return { idp, idpPublicPem, appSecret };
}
type Setup = ReturnType<typeof setup>;
type Verify = (token: string) => Promise<unknown>;

const jsonwebtokenKeyById =
  (s: Setup) =>
  (header: { kid?: string }, cb: (err: Error | null, key?: string | Buffer) => void) =>
    cb(null, header.kid === IDP.kid ? s.idpPublicPem : s.appSecret);

const callback =
  (lib: typeof jwt9, s: Setup, algorithms?: jwt9.Algorithm[]): Verify =>
  (token) =>
    new Promise((resolve, reject) =>
      lib.verify(
        token,
        jsonwebtokenKeyById(s),
        { algorithms, audience: IDP.aud },
        (err, payload) => (err ? reject(err) : resolve(payload)),
      ),
    );

export const VERIFIERS: { name: string; make: (s: Setup) => Verify }[] = [
  {
    name: 'jsonwebtoken 8.5.1, algorithms: [RS256]',
    make: (s) => async (t) =>
      jwt8.verify(t, s.idpPublicPem, { algorithms: ['RS256'], audience: IDP.aud }),
  },
  {
    // #region mixed
    name: 'jsonwebtoken 8.5.1, key by kid, algorithms: [HS256, RS256]',
    make: (s) => callback(jwt8, s, ['HS256', 'RS256']),
    // #endregion mixed
  },
  {
    name: 'jsonwebtoken 9.0.3, key by kid, algorithms: [HS256, RS256]',
    make: (s) => callback(jwt9, s, ['HS256', 'RS256']),
  },
  {
    name: 'jose 6.3.1, key by kid, algorithms: [HS256, RS256]',
    make: (s) => async (t) => {
      const keys: Record<string, KeyObject> = {
        [IDP.kid]: s.idp.publicKey,
        app: createSecretKey(s.appSecret),
      };
      return (
        await jwtVerify(t, (h) => keys[h.kid ?? ''], {
          algorithms: ['HS256', 'RS256'],
          audience: IDP.aud,
        })
      ).payload;
    },
  },
  {
    name: 'hand-rolled: alg from the header, key by kid',
    make: (s) => async (t) => handRolled(t, s),
  },
  {
    name: "this repo's pinnedVerifier",
    make: (s) =>
      pinnedVerifier({
        [IDP.kid]: {
          alg: 'RS256',
          key: createPublicKey(s.idpPublicPem),
          issuer: IDP.iss,
          audience: IDP.aud,
        },
        app: {
          alg: 'HS256',
          key: createSecretKey(s.appSecret),
          issuer: 'https://api.example.com',
          audience: IDP.aud,
        },
      }),
  },
];

// What a short "we only need to check the signature" helper tends to look like.
function handRolled(token: string, s: Setup) {
  const [h, p, sig] = token.split('.');
  const header = JSON.parse(Buffer.from(h, 'base64url').toString());
  const payload = JSON.parse(Buffer.from(p, 'base64url').toString());
  const key = header.kid === IDP.kid ? s.idpPublicPem : s.appSecret;
  const data = `${h}.${p}`;
  let ok = false;
  if (header.alg === 'HS256')
    ok = createHmac('sha256', key).update(data).digest('base64url') === sig;
  else if (header.alg === 'RS256')
    ok = verify('sha256', Buffer.from(data), key, Buffer.from(sig, 'base64url'));
  if (!ok) throw new Error('bad signature');
  if (payload.exp * 1000 < Date.now()) throw new Error('expired');
  return payload;
}
