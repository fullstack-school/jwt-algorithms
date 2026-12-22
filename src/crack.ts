// How fast one core can guess an HS256 secret from a single token, and a token cracked from a wordlist.
import { createHmac, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import jwt from 'jsonwebtoken';

// #region crack
export function crack(token: string, guesses: Iterable<string>) {
  const [h, p, sig] = token.split('.');
  const data = `${h}.${p}`;
  for (const guess of guesses) {
    if (createHmac('sha256', guess).update(data).digest('base64url') === sig) return guess;
  }
  return null;
}
// #endregion crack

export function guessesPerSecond(seconds = 2) {
  const token = jwt.sign({ sub: 'user_2' }, randomBytes(32), { algorithm: 'HS256' });
  let n = 0;
  const end = performance.now() + seconds * 1000;
  function* forever() {
    while (performance.now() < end) {
      for (let i = 0; i < 1000; i++) {
        n++;
        yield `guess${n}`;
      }
    }
  }
  crack(token, forever());
  return n / seconds;
}

export const placeholders = () =>
  readFileSync(new URL('../wordlists/placeholders.txt', import.meta.url), 'utf8')
    .split('\n')
    .filter(Boolean);

if (import.meta.main) {
  const token = jwt.sign({ sub: 'user_2', role: 'member' }, 'your-secret-key', {
    algorithm: 'HS256',
  });
  const t = performance.now();
  const found = crack(token, placeholders());
  console.log(`secret found: ${JSON.stringify(found)} in ${(performance.now() - t).toFixed(2)} ms`);
  const rate = guessesPerSecond();
  console.log(`one core: ${Math.round(rate).toLocaleString('en-US')} guesses per second`);
  const days = (space: number) => space / rate / 86400;
  console.log(
    `8 random lowercase letters and digits (36^8): ${days(36 ** 8).toFixed(1)} days on one core`,
  );
  console.log(
    `32 random bytes (2^256): ${(days(2 ** 256) / 365).toExponential(1)} years on one core`,
  );
}
