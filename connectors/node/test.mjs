// End-to-end check of fayda-connect.mjs against a running ReadyLink portal.
// Usage: node test.mjs [portal URL, default http://localhost:5080]
import { generateKeyPairSync, sign, constants } from 'node:crypto';
import { FaydaConnect, FaydaConnectError, verifySignature } from './fayda-connect.mjs';

const BASE = (process.argv[2] ?? 'http://localhost:5080').replace(/\/+$/, '');
const REDIRECT = 'http://localhost:3000/callback';
let failures = 0;

/** A signed-in portal session: keeps cookies and sends the anti-forgery token on every change. */
class Session {
  #jar = new Map();
  #csrf = null;

  #store(res) {
    for (const c of res.headers.getSetCookie?.() ?? []) {
      const pair = c.split(';')[0];
      const i = pair.indexOf('=');
      const name = pair.slice(0, i).trim();
      const value = pair.slice(i + 1);
      if (value) this.#jar.set(name, value); else this.#jar.delete(name);
    }
  }

  #cookie() { return [...this.#jar].map(([k, v]) => `${k}=${v}`).join('; '); }

  async api(path, method = 'GET', body) {
    const headers = { 'Content-Type': 'application/json', Cookie: this.#cookie() };
    if (method !== 'GET') {
      if (!this.#csrf) {
        const r = await fetch(`${BASE}/api/auth/csrf`, { headers: { Cookie: this.#cookie() } });
        this.#store(r);
        this.#csrf = (await r.json()).token;
        headers.Cookie = this.#cookie();
      }
      headers['X-CSRF-Token'] = this.#csrf;
    }
    const res = await fetch(BASE + path, { method, headers, body: body && JSON.stringify(body) });
    this.#store(res);
    if (path.startsWith('/api/auth/') && method !== 'GET') this.#csrf = null;
    const text = await res.text();
    if (!res.ok) throw new Error(`${method} ${path} -> ${res.status} ${text}`);
    return text ? JSON.parse(text) : null;
  }
}

function rsaJwk(purpose) {
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = privateKey.export({ format: 'jwk' });
  return { private: jwk, public: JSON.stringify({ kty: 'RSA', n: jwk.n, e: jwk.e, use: purpose }) };
}

async function register({ encrypt = false } = {}) {
  const session = new Session();
  const tag = Math.random().toString(36).slice(2, 8);
  const { requestId: id } = await session.api('/api/auth/signup', 'POST', {
    name: 'Node Tester', email: `node.${tag}@connector-test.example`, password: `node connector test ${tag}`,
    organisationType: 'Other', organisationName: `Node connector test ${tag}`, useCase: 'Testing the Node connector end to end.',
    techContactName: 'Dev', techContactEmail: 'dev@node.example', stack: 'node',
  });
  await session.api(`/api/requests/${id}/data-access`, 'PUT', { claims: ['name', 'birthdate', 'address'], authMethods: ['otp'], purpose: 'Verify customers in our Node app.' });
  const signing = rsaJwk('sig');
  const enc = encrypt ? rsaJwk('enc') : null;
  await session.api(`/api/requests/${id}/keys`, 'PUT', { publicKey: signing.public });
  const { clientId } = await session.api(`/api/requests/${id}/app`, 'PUT', { appName: 'Node test', redirectUris: [REDIRECT], encryptionPublicKey: enc?.public ?? null });
  return { id, clientId, signing, enc, session };
}

/** Plays the person on the test sign-in pages and returns the callback query. */
async function signIn(url, person = 't3') {
  const page = await (await fetch(url)).text();
  const txn = page.match(/name="txn" value="([^"]+)"/)?.[1];
  if (!txn) throw new Error(`No sign-in form: ${page.slice(0, 300)}`);
  const form = (o) => ({ method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(o), redirect: 'manual' });
  const consent = await fetch(`${BASE}/sim/authorize/signin`, form({ txn, person, method: 'otp', otp: '111111' }));
  if (!(await consent.text()).includes('Share your details')) throw new Error('No consent page');
  const done = await fetch(`${BASE}/sim/authorize/consent`, form({ txn, action: 'allow' }));
  return new URL(done.headers.get('location')).searchParams;
}

async function check(name, fn) {
  try { await fn(); console.log(`  ok   ${name}`); } catch (err) { failures++; console.log(`  FAIL ${name}\n       ${err.message}`); }
}
const expect = (cond, msg) => { if (!cond) throw new Error(msg); };

console.log(`Node connector against ${BASE}`);

await check('signs in and returns verified details', async () => {
  const r = await register();
  const fayda = new FaydaConnect({ authority: `${BASE}/sim`, clientId: r.clientId, redirectUri: REDIRECT, signingKey: r.signing.private, claims: ['name', 'birthdate', 'address'] });
  const pending = await fayda.beginSignIn();
  const result = await fayda.completeSignIn(await signIn(pending.url), pending);
  expect(result.claims.name === 'Meron Bekele', `name was ${result.claims.name}`);
  expect(result.claims.address?.locality === 'Bahir Dar', 'address missing');
  const view = await r.session.api(`/api/requests/${r.id}`);
  expect(view.stages.find((s) => s.key === 'Testing').status === 'Done', 'connection test not marked passed');
});

await check('decrypts encrypted details', async () => {
  const r = await register({ encrypt: true });
  const fayda = new FaydaConnect({ authority: `${BASE}/sim`, clientId: r.clientId, redirectUri: REDIRECT, signingKey: JSON.stringify(r.signing.private), encryptionKey: r.enc.private, claims: ['name'] });
  const pending = await fayda.beginSignIn();
  const result = await fayda.completeSignIn(await signIn(pending.url, 't4'), pending);
  expect(result.claims.name === 'Yonas Girma', `name was ${result.claims.name}`);
});

await check('a wrong signing key fails with invalid_client and a hint', async () => {
  const r = await register();
  const fayda = new FaydaConnect({ authority: `${BASE}/sim`, clientId: r.clientId, redirectUri: REDIRECT, signingKey: rsaJwk('sig').private });
  const pending = await fayda.beginSignIn();
  const q = await signIn(pending.url);
  try { await fayda.completeSignIn(q, pending); throw new Error('expected a failure'); } catch (err) {
    expect(err instanceof FaydaConnectError && err.error === 'invalid_client', `got ${err.message}`);
    expect(err.hint?.includes('private key'), 'missing hint');
  }
});

await check('the connection check passes', async () => {
  const r = await register();
  const fayda = new FaydaConnect({ authority: `${BASE}/sim`, clientId: r.clientId, redirectUri: REDIRECT, signingKey: r.signing.private, claims: ['name', 'birthdate'] });
  const results = await fayda.check();
  const failed = results.filter((c) => !c.ok);
  expect(results.length >= 7 && failed.length === 0, `failed: ${failed.map((c) => `${c.name}: ${c.detail}`).join('; ')}`);
});

await check('a forged state is refused before any network call', async () => {
  const r = await register();
  const fayda = new FaydaConnect({ authority: `${BASE}/sim`, clientId: r.clientId, redirectUri: REDIRECT, signingKey: r.signing.private });
  const pending = await fayda.beginSignIn();
  try { await fayda.completeSignIn({ code: 'x', state: 'forged' }, pending); throw new Error('expected a failure'); } catch (err) {
    expect(err.error === 'state_mismatch', `got ${err.message}`);
  }
});

await check('verifies RS256 and PS256 signatures and refuses tampering, other keys and other algorithms', async () => {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const other = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey;
  const input = 'eyJhbGciOiJQUzI1NiJ9.eyJzdWIiOiJ4In0';
  const pss = { key: privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 };
  for (const [alg, signer] of [['RS256', privateKey], ['PS256', pss]]) {
    const sig = sign('sha256', Buffer.from(input), signer);
    expect(verifySignature(alg, input, publicKey, sig), `${alg}: a valid signature was refused`);
    const bad = Buffer.from(sig); bad[10] ^= 1;
    expect(!verifySignature(alg, input, publicKey, bad), `${alg}: a tampered signature was accepted`);
    expect(!verifySignature(alg, input, other, sig), `${alg}: another key was accepted`);
  }
  expect(!verifySignature('none', input, publicKey, Buffer.alloc(0)), 'alg none was accepted');
  expect(!verifySignature('HS256', input, publicKey, Buffer.alloc(32)), 'HS256 was accepted');
});

console.log(failures ? `\n${failures} failed` : '\nAll passed');
process.exit(failures ? 1 : 0);
