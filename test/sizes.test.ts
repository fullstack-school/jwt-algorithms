import assert from 'node:assert/strict';
import { test } from 'node:test';
import { sizes } from '../src/sizes.ts';

test('token sizes for one claim set', async () => {
  const bytes = Object.fromEntries((await sizes()).map((r) => [r.alg, [r.token, r.signature]]));
  assert.deepEqual(bytes, {
    HS256: [267, 32],
    RS256: [566, 256],
    ES256: [310, 64],
    EdDSA: [310, 64],
  });
});
