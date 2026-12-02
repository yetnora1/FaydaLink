// Key helper. Everything here runs in the browser with Web Crypto; private keys are never sent anywhere.

const SIGN = { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' };
const ENC = { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' };

export function b64uEncode(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function b64uDecode(str) {
  const s = str.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(s + '==='.slice((s.length + 3) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function toPem(der, label) {
  const b64 = btoa(String.fromCharCode(...der)).match(/.{1,64}/g).join('\n');
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
}

function pemToDer(text) {
  const body = text.replace(/-----(BEGIN|END)[^-]+-----/g, '').replace(/\s+/g, '');
  return Uint8Array.from(atob(body), (c) => c.charCodeAt(0));
}

function requireCrypto() {
  if (!window.crypto?.subtle) {
    throw new Error('This browser can’t make keys on this page (it needs https). Use “I already have a key” instead.');
  }
}

/** RFC 7638 thumbprint, used as the key ID. */
export async function thumbprint({ n, e }) {
  const json = `{"e":"${e}","kty":"RSA","n":"${n}"}`;
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(json));
  return b64uEncode(new Uint8Array(hash));
}

/** Makes a 2048-bit RSA key pair for signing ('sig') or for receiving encrypted details ('enc'). */
export async function createKeyPair(purpose = 'sig') {
  requireCrypto();
  const enc = purpose === 'enc';
  const pair = await crypto.subtle.generateKey(enc ? ENC : SIGN, true, enc ? ['encrypt', 'decrypt'] : ['sign', 'verify']);
  const jwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  const kid = await thumbprint(jwk);
  const alg = enc ? 'RSA-OAEP-256' : 'RS256';
  const privateJwk = { kty: 'RSA', kid, use: purpose, alg, n: jwk.n, e: jwk.e, d: jwk.d, p: jwk.p, q: jwk.q, dp: jwk.dp, dq: jwk.dq, qi: jwk.qi };
  const publicJwk = { kty: 'RSA', kid, use: purpose, alg, n: jwk.n, e: jwk.e };
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  return { privateJwk, publicJwk, privatePem: toPem(pkcs8, 'PRIVATE KEY') };
}

// ---------- reading keys and certificates (DER walked just far enough to find the public key) ----------

function tlv(b, pos) {
  if (pos + 2 > b.length) throw new Error('truncated');
  const tag = b[pos];
  let len = b[pos + 1];
  let off = pos + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n < 1 || n > 4) throw new Error('bad length');
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + b[off++];
  }
  if (off + len > b.length) throw new Error('truncated');
  return { tag, start: pos, valueStart: off, end: off + len };
}

function children(b, parent) {
  const out = [];
  let p = parent.valueStart;
  while (p < parent.end) { const c = tlv(b, p); out.push(c); p = c.end; }
  return out;
}

function spkiFromCertificate(der) {
  try {
    const cert = tlv(der, 0);
    const tbs = tlv(der, cert.valueStart);
    const parts = children(der, tbs);
    const offset = parts[0].tag === 0xa0 ? 1 : 0; // optional explicit version
    const spki = parts[offset + 5];               // serial, signature, issuer, validity, subject, subjectPublicKeyInfo
    if (!spki || spki.tag !== 0x30) throw new Error();
    return der.slice(spki.start, spki.end);
  } catch {
    throw new Error('We couldn’t read this certificate. Use the PEM file that starts with -----BEGIN CERTIFICATE-----.');
  }
}

/**
 * Reads the public half (n, e) of a JWK, JWK set, base64 JWK, PEM public key, PEM certificate
 * or PEM (PKCS#8) private key. Returns { n, e, isPrivate }.
 */
export async function publicKeyOf(text) {
  requireCrypto();
  const t = (text || '').trim();
  if (!t) throw new Error('Paste a key or certificate first.');
  if (t.startsWith('-----BEGIN')) {
    if (t.includes('ENCRYPTED PRIVATE KEY')) throw new Error('This private key is protected by a password. Use an unprotected copy for this check, or skip the check.');
    if (t.includes('BEGIN RSA PRIVATE KEY')) throw new Error('This is an older “RSA PRIVATE KEY” file. Convert it first with: openssl pkcs8 -topk8 -nocrypt -in key.pem -out key-pkcs8.pem');
    const der = pemToDer(t);
    if (t.includes('BEGIN PRIVATE KEY')) {
      const key = await crypto.subtle.importKey('pkcs8', der, SIGN, true, ['sign']);
      const jwk = await crypto.subtle.exportKey('jwk', key);
      return { n: jwk.n, e: jwk.e, isPrivate: true };
    }
    let spki;
    if (t.includes('BEGIN CERTIFICATE')) spki = spkiFromCertificate(der);
    else if (t.includes('BEGIN PUBLIC KEY')) spki = der;
    else throw new Error('This PEM file isn’t a key or certificate we recognise.');
    const key = await crypto.subtle.importKey('spki', spki, SIGN, true, ['verify']);
    const jwk = await crypto.subtle.exportKey('jwk', key);
    return { n: jwk.n, e: jwk.e, isPrivate: false };
  }

  let json = t;
  if (!t.startsWith('{')) {
    try { json = atob(t); } catch { throw new Error('This doesn’t look like a JWK or a PEM file.'); }
  }
  let obj;
  try { obj = JSON.parse(json); } catch { throw new Error('This doesn’t look like a JWK or a PEM file.'); }
  if (Array.isArray(obj?.keys)) obj = obj.keys.find((k) => k.d) || obj.keys[0];
  if (!obj || obj.kty !== 'RSA' || !obj.n || !obj.e) throw new Error('This isn’t an RSA key. It needs "kty": "RSA", "n" and "e".');
  return { n: obj.n, e: obj.e, isPrivate: Boolean(obj.d) };
}

const norm = (v) => {
  const bytes = b64uDecode(v);
  let i = 0;
  while (i < bytes.length - 1 && bytes[i] === 0) i++;
  return b64uEncode(bytes.slice(i));
};

export const samePublicKey = (a, b) => norm(a.n) === norm(b.n) && norm(a.e) === norm(b.e);

export const keyBits = (k) => {
  const bytes = b64uDecode(k.n);
  let i = 0;
  while (i < bytes.length - 1 && bytes[i] === 0) i++;
  return (bytes.length - i) * 8;
};

/** Reads a chosen file as text. */
export const readFile = (file) => new Promise((resolve, reject) => {
  const r = new FileReader();
  r.onload = () => resolve(String(r.result));
  r.onerror = () => reject(new Error('We couldn’t read that file.'));
  r.readAsText(file);
});
