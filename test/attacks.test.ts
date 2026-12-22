import assert from 'node:assert/strict';
import { test } from 'node:test';
import { matrix } from '../src/matrix.ts';

// Which verify calls accept which token. true = the token got through.
const expected: Record<string, [boolean, boolean, boolean, boolean]> = {
  //                                                            valid  forged  none   expired
  'jsonwebtoken 8.5.1, algorithms: [RS256]': [true, false, false, false],
  'jsonwebtoken 8.5.1, key by kid, algorithms: [HS256, RS256]': [true, true, false, false],
  'jsonwebtoken 9.0.3, key by kid, algorithms: [HS256, RS256]': [true, false, false, false],
  'jose 6.3.1, key by kid, algorithms: [HS256, RS256]': [true, false, false, false],
  'hand-rolled: alg from the header, key by kid': [true, true, false, false],
  "this repo's pinnedVerifier": [true, false, false, false],
};

test('each verify call accepts exactly the tokens the article says', async () => {
  const rows = await matrix();
  assert.equal(rows.length, Object.keys(expected).length);
  for (const r of rows) {
    assert.deepEqual(Object.values(r.accepted), expected[r.name], r.name);
  }
});
