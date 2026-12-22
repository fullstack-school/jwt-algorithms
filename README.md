# jwt-algorithms

[![ci](https://github.com/fullstack-school/jwt-algorithms/actions/workflows/ci.yml/badge.svg)](https://github.com/fullstack-school/jwt-algorithms/actions/workflows/ci.yml) [![Node 24.7+](https://img.shields.io/badge/node-24.7%2B-2f6f4f)](https://nodejs.org) [![Article](https://img.shields.io/badge/article-fullstack.school-2f6f4f)](https://fullstack.school/rs256-vs-hs256/) [![Open in Codespaces](https://img.shields.io/badge/open_in-Codespaces-24292f?logo=github&logoColor=white)](https://codespaces.new/fullstack-school/jwt-algorithms)

Times HS256, RS256, ES256 and EdDSA JWTs in Node beside a Postgres query, and sends a forged HS256 token to six verify calls an app might have.

<!-- run compare -->
```console
$ npm run -s matrix
accepted?                                                    valid RS256 | forged HS256 | alg: none | expired
jsonwebtoken 8.5.1, algorithms: [RS256]                      ACCEPTED    | rejected     | rejected  | rejected
jsonwebtoken 8.5.1, key by kid, algorithms: [HS256, RS256]   ACCEPTED    | ACCEPTED     | rejected  | rejected
jsonwebtoken 9.0.3, key by kid, algorithms: [HS256, RS256]   ACCEPTED    | rejected     | rejected  | rejected
jose 6.3.1, key by kid, algorithms: [HS256, RS256]           ACCEPTED    | rejected     | rejected  | rejected
hand-rolled: alg from the header, key by kid                 ACCEPTED    | ACCEPTED     | rejected  | rejected
this repo's pinnedVerifier                                   ACCEPTED    | rejected     | rejected  | rejected
```

## What it shows

The numbers below come from the `measure` workflow on a GitHub `ubuntu-24.04` runner. The article,
[RS256 vs HS256 vs ES256 for your JWTs, timed in Node](https://fullstack.school/rs256-vs-hs256/), has the full table.

- Through jose, verifying an RS256 token took 38.5 µs at p50 and an HS256 token 29.4 µs: 1.3x, because jose's
  own work outweighs the signature math. jsonwebtoken showed 3.7x (19.5 against 5.2 µs) and raw `node:crypto`
  8.6x (15.5 against 1.8 µs). One Postgres `SELECT` on the same runner took 96.1 µs.
- Signing is where RS256 costs more: 235.7 µs through jose against 31.7 µs for HS256 and 43.2 µs for ES256.
- An RS256 token is 566 bytes for the claims an access token carries; HS256 is 267, ES256 and EdDSA 310.
- The forged HS256 token, made from nothing but the identity provider's public key, gets through jsonwebtoken
  8.5.1 when one key lookup serves both algorithms, and through a hand-rolled verify. jsonwebtoken 9 and jose
  refuse it because they check the key's type.
- Six Claude Code runs (Opus 5.5, Claude Code 2.1.292) added JWT auth and then RS256 tokens from an identity
  provider. All six kept one algorithm per key, and their servers answered 401 to every attack.

## Run it

```bash
git clone https://github.com/fullstack-school/jwt-algorithms.git && cd jwt-algorithms
npm install
npm test
npm run bench          # set DATABASE_URL to time a Postgres query too
npm run sizes
npm run crack
npm run attack-runs    # starts each Claude Code run's server and attacks it
```

## Use it in your project

Give every key id exactly one key and one algorithm, and let the key choose the algorithm:

<!-- include: src/verify.ts#pinned -->
```ts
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
```

Keys are `KeyObject`s (`createSecretKey`, `createPublicKey`), never a PEM string or its bytes, so a public key
can't be used as an HMAC secret.

## How it works

| File | What it does |
|---|---|
| `src/keys.ts` | A 32-byte secret, an RSA-2048, a P-256 and an Ed25519 key pair, and the claim set |
| `src/bench.ts` | Sign and verify through jose, jsonwebtoken 9 and `node:crypto`, one call at a time: p50, p99, calls per second |
| `src/sizes.ts` | Token and signature bytes for one claim set under each algorithm |
| `src/attacks.ts` | The forged HS256 token, `alg: none`, an expired token, and a valid RS256 token as the control |
| `src/verifiers.ts` | Six verify calls, each resolving the key by `kid` |
| `src/matrix.ts` | Every verify call against every token |
| `src/crack.ts` | Guesses per second at an HS256 secret, and a wordlist crack |
| `src/attack-runs.ts` | Starts each server in `runs/` and sends `GET /me` the same tokens |
| `runs/claude-code/` | Six Claude Code runs: `turn1-server.js` (JWT auth), `server.js` (plus RS256 from an identity provider), `claude.json`, `results.json` |
| `runs/control/` | The mixed verify as a server, which must let the forged token in |
| `.github/workflows/measure.yml` | The bench with a Postgres 17 service on `ubuntu-24.04`, uploaded as `results/bench.json` |

## What the tests prove

- `attacks.test.ts`: each of the six verify calls accepts exactly the tokens in the table above.
- `verify.test.ts`: the pinned verifier refuses the forged token, `alg: none` and an expired token, accepts the
  identity provider's RS256 token and the app's HS256 token, and refuses an app token sent under the provider's `kid`.
- `sizes.test.ts`: HS256 267 bytes, RS256 566, ES256 and EdDSA 310, for the same claims.
- `crack.test.ts`: a placeholder secret comes back from one token; a 32-byte random secret doesn't; jose and
  jsonwebtoken both sign with the six-byte secret `'secret'`.

## Limits

The bench times one call at a time on one core; a busy server runs many at once across cores. The Postgres query
goes to `localhost`, so a database across a network adds more. jsonwebtoken 9 has no EdDSA, so that cell is
empty. Six runs of one agent on one prompt show what it wrote that day, not what every agent writes.

MIT licence. Questions and corrections: [open an issue](https://github.com/fullstack-school/jwt-algorithms/issues).
