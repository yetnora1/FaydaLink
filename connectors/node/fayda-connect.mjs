// fayda-connect.mjs: sign people in with Fayda (eSignet) from Node.js 18+. No npm dependencies.
// Part of ReadyLink. Independent prototype for KAMA FaydaVerse 02. Not affiliated with Fayda or the National ID Program. Not an official Fayda SDK.
//
// Authorization code flow with PKCE (S256), private_key_jwt client authentication,
// RS256- or PS256-signed ID tokens and signed (optionally encrypted: RSA-OAEP(-256) with A128/192/256GCM) user info.
//
//   const fayda = new FaydaConnect({ authority, clientId, redirectUri, signingKey });
//   const signIn = await fayda.beginSignIn();               // redirect to signIn.url, keep signIn server-side
//   const result = await fayda.completeSignIn(query, signIn); // on your redirect URI
//   const checks = await fayda.check();                       // before going live: discovery, keys, clock

import {
  constants, createDecipheriv, createHash, createPrivateKey, createPublicKey,
  privateDecrypt, randomBytes, randomUUID, sign, timingSafeEqual, verify,
} from 'node:crypto';

export const ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

/** A failure with the provider's error code, a description and a plain-language hint. */
export class FaydaConnectError extends Error {
  constructor(error, description, hint) {
    super(`${error}: ${description}${hint ? ` ${hint}` : ''}`);
    this.name = 'FaydaConnectError';
    this.error = error;
    this.description = description;
    this.hint = hint;
  }
}

const b64u = (buf) => Buffer.from(buf).toString('base64url');
const WRAP = { 'RSA-OAEP-256': 'sha256', 'RSA-OAEP': 'sha1' };
const CONTENT = { A128GCM: ['aes-128-gcm', 16], A192GCM: ['aes-192-gcm', 24], A256GCM: ['aes-256-gcm', 32] };
const sha256 = (data) => createHash('sha256').update(data).digest();

/** Checks an RS256 or PS256 signature (Fayda's sandbox has signed ID tokens with PS256). Anything else is refused. */
export function verifySignature(alg, input, key, signature) {
  if (alg === 'RS256') return verify('sha256', Buffer.from(input), key, signature);
  if (alg === 'PS256') return verify('sha256', Buffer.from(input), { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, signature);
  return false;
}

function readKey(key, label) {
  if (!key) return null;
  try {
    if (typeof key === 'object' && !Buffer.isBuffer(key)) {
      const jwk = Array.isArray(key.keys) ? key.keys.find((k) => k.d) ?? key.keys[0] : key;
      return { object: createPrivateKey({ key: jwk, format: 'jwk' }), kid: jwk.kid };
    }
    const text = String(key).trim();
    if (text.startsWith('{')) return readKey(JSON.parse(text), label);
    return { object: createPrivateKey(text), kid: undefined };
  } catch (err) {
    throw new FaydaConnectError('invalid_key', `The ${label} couldn't be read (${err.message}).`,
      'Pass the private JWK object, its JSON text, or a PEM private key.');
  }
}

function thumbprint(keyObject) {
  const { e, n } = createPublicKey(keyObject).export({ format: 'jwk' });
  return b64u(sha256(`{"e":"${e}","kty":"RSA","n":"${n}"}`));
}

function decodeJws(compact) {
  const parts = String(compact).trim().split('.');
  if (parts.length !== 3) throw new FaydaConnectError('invalid_token', `A signed token has 3 parts; this one has ${parts.length}.`);
  try {
    return {
      header: JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')),
      payload: JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')),
      signingInput: `${parts[0]}.${parts[1]}`,
      signature: Buffer.from(parts[2], 'base64url'),
    };
  } catch {
    throw new FaydaConnectError('invalid_token', 'The token is not valid base64url JSON.');
  }
}

const HINTS = {
  invalid_client: 'Your signed client assertion was not accepted. Check clientId, and that signingKey is the private key matching the public key you registered.',
  invalid_grant: 'The code was already used, expired, or was issued for a different redirect address or code verifier. Start a fresh sign-in.',
  invalid_request: 'A required parameter is missing or malformed. Compare your request with the quickstart.',
};

export class FaydaConnect {
  #o;
  #signing;
  #encryption;
  #metadata;
  #jwks;
  #fetch;

  constructor(options = {}) {
    const missing = ['authority', 'clientId', 'redirectUri', 'signingKey'].filter((k) => !options[k]);
    if (missing.length) {
      throw new FaydaConnectError('missing_settings', `Missing settings: ${missing.join(', ')}.`,
        "Copy the values from the 'Test your connection' step of your onboarding page.");
    }
    this.#o = {
      scope: 'openid profile',
      acrValues: 'mosip:idp:acr:generated-code',
      claims: ['name', 'birthdate', 'gender', 'phone_number'],
      clockSkewSeconds: 30,
      assertionLifetimeSeconds: 120,
      ...options,
      authority: options.authority.replace(/\/+$/, ''),
    };
    this.#signing = readKey(options.signingKey, 'signing key');
    this.#signing.kid ??= thumbprint(this.#signing.object);
    this.#encryption = readKey(options.encryptionKey, 'encryption key');
    this.#fetch = options.fetch ?? globalThis.fetch;
  }

  /** Reads (and caches) the provider's discovery document. */
  async metadata() {
    if (this.#metadata) return this.#metadata;
    const url = `${this.#o.authority}/.well-known/openid-configuration`;
    let res;
    try { res = await this.#fetch(url); } catch (err) {
      throw new FaydaConnectError('discovery_unreachable', `Could not reach ${url} (${err.message}).`, 'Check the authority setting and your network.');
    }
    if (!res.ok) throw new FaydaConnectError('discovery_failed', `${url} answered ${res.status}.`, 'The authority should be the issuer URL, without /.well-known.');
    const md = await res.json();
    if (md.issuer?.replace(/\/+$/, '') !== this.#o.authority) {
      throw new FaydaConnectError('issuer_mismatch', `Discovery names issuer ${md.issuer}, not ${this.#o.authority}.`, 'Set authority to exactly the issuer value.');
    }
    this.#metadata = md;
    return md;
  }

  /** Starts a sign-in. Redirect the person to `url`; keep the whole object server-side until they return. */
  async beginSignIn() {
    const md = await this.metadata();
    const state = b64u(randomBytes(16));
    const nonce = b64u(randomBytes(16));
    const codeVerifier = b64u(randomBytes(32));
    const claims = { userinfo: Object.fromEntries([...new Set(this.#o.claims)].map((c) => [c, { essential: true }])), id_token: {} };
    const params = new URLSearchParams({
      response_type: 'code',
      client_id: this.#o.clientId,
      redirect_uri: this.#o.redirectUri,
      scope: this.#o.scope,
      state,
      nonce,
      code_challenge: b64u(sha256(codeVerifier)),
      code_challenge_method: 'S256',
      acr_values: this.#o.acrValues,
      claims: JSON.stringify(claims),
      display: 'page',
      prompt: 'consent',
    });
    if (this.#o.uiLocales) params.set('ui_locales', this.#o.uiLocales);
    if (this.#o.claimsLocales) params.set('claims_locales', this.#o.claimsLocales);
    const sep = md.authorization_endpoint.includes('?') ? '&' : '?';
    return { url: `${md.authorization_endpoint}${sep}${params}`, state, nonce, codeVerifier, createdAt: new Date().toISOString() };
  }

  /**
   * Finishes a sign-in from the redirect's query (an object or URLSearchParams): checks state, exchanges the code,
   * verifies the ID token and fetches verified user details.
   */
  async completeSignIn(query, pending) {
    const get = (k) => (query instanceof URLSearchParams ? query.get(k) : query?.[k]) ?? undefined;
    if (get('error')) {
      throw new FaydaConnectError(get('error'), get('error_description') ?? 'The sign-in did not complete.',
        get('error') === 'access_denied' ? 'The person cancelled or declined consent. Offer them another try.' : undefined);
    }
    const state = String(get('state') ?? '');
    const a = Buffer.from(state);
    const b = Buffer.from(String(pending?.state ?? ''));
    if (!state || a.length !== b.length || !timingSafeEqual(a, b)) {
      throw new FaydaConnectError('state_mismatch', 'The state returned does not match the one sent.', 'Look up the pending sign-in by the returned state.');
    }
    const code = get('code');
    if (!code) throw new FaydaConnectError('missing_code', 'The redirect carried no authorization code.');

    const md = await this.metadata();
    const tokens = await this.#exchange(md, code, pending.codeVerifier);
    if (!tokens.access_token || !tokens.id_token) throw new FaydaConnectError('invalid_response', 'The token response is missing access_token or id_token.');

    const idToken = await this.#verifyJws(tokens.id_token, md);
    this.#checkIdToken(idToken.payload, md, pending.nonce);
    const claims = await this.#userinfo(md, tokens.access_token);
    if (claims.sub && claims.sub !== idToken.payload.sub) {
      throw new FaydaConnectError('subject_mismatch', 'User info belongs to a different person than the ID token.');
    }
    return { subject: idToken.payload.sub, claims, idTokenClaims: idToken.payload, accessToken: tokens.access_token, acr: idToken.payload.acr };
  }

  /**
   * Checks the connection before going live: the discovery document, the provider's keys, what it supports,
   * your signing key and your server's clock. Returns [{ name, ok, detail }]. Nothing is sent on anyone's behalf.
   */
  async check() {
    const checks = [];
    const add = (name, ok, detail) => checks.push({ name, ok: Boolean(ok), detail });
    const pub = createPublicKey(this.#signing.object).export({ format: 'jwk' });
    const bits = Buffer.from(pub.n, 'base64url').length * 8;
    add('Signing key', bits >= 2048, `${bits}-bit RSA private key, key ID ${this.#signing.kid}.`);

    let md;
    let date;
    const url = `${this.#o.authority}/.well-known/openid-configuration`;
    try {
      const res = await this.#fetch(url);
      date = res.headers.get('date');
      if (!res.ok) throw new Error(`${url} answered ${res.status}.`);
      md = await res.json();
      if (md.issuer?.replace(/\/+$/, '') !== this.#o.authority) throw new Error(`The discovery document names issuer ${md.issuer}, not ${this.#o.authority}.`);
      this.#metadata = md;
      add('Discovery document', true, `Read from ${url}; issuer ${md.issuer}.`);
    } catch (err) {
      add('Discovery document', false, err.message);
      return checks;
    }

    const secure = (e) => { try { const u = new URL(e); return u.protocol === 'https:' || ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname); } catch { return false; } };
    add('Secure endpoints', [md.authorization_endpoint, md.token_endpoint, md.userinfo_endpoint, md.jwks_uri].every(secure),
      'Authorize, token, user-info and key addresses must use https.');
    add('Client authentication', (md.token_endpoint_auth_methods_supported ?? []).includes('private_key_jwt')
      && (md.token_endpoint_auth_signing_alg_values_supported ?? ['RS256']).includes('RS256'), 'The provider must accept private_key_jwt signed with RS256.');
    add('PKCE', (md.code_challenge_methods_supported ?? []).includes('S256'), 'The provider must support code_challenge_method=S256.');
    const missing = md.claims_supported ? this.#o.claims.filter((c) => !md.claims_supported.includes(c)) : [];
    add('Requested details', missing.length === 0, missing.length ? `Not offered: ${missing.join(', ')}.` : `All of ${this.#o.claims.join(', ')} are offered.`);
    const acrs = this.#o.acrValues.split(' ').filter(Boolean);
    add('Sign-in methods', !md.acr_values_supported || acrs.every((a) => md.acr_values_supported.includes(a)), `Asking for ${acrs.join(', ')}.`);
    if (this.#encryption) {
      const encs = md.userinfo_encryption_enc_values_supported ?? [];
      add('Encrypted details', encs.length === 0 || encs.some((e) => CONTENT[e]),
        `Provider offers ${encs.join(', ') || 'nothing listed'}; this connector reads ${Object.keys(CONTENT).join(', ')}.`);
    }
    try {
      const jwks = await (await this.#fetch(md.jwks_uri)).json();
      const n = (jwks.keys ?? []).filter((k) => k.kty === 'RSA').length;
      add('Provider keys', n > 0, `${n} RSA signing key(s) published at ${md.jwks_uri}.`);
    } catch (err) {
      add('Provider keys', false, err.message);
    }
    if (date) {
      const skew = Math.abs(Date.now() - Date.parse(date)) / 1000;
      add('Server clock', skew <= 30, `Your clock differs from the provider's by about ${Math.round(skew)} seconds. Keep it within 30 (use NTP).`);
    }
    return checks;
  }

  /** The signed JWT that proves your identity to the token endpoint (private_key_jwt). */
  clientAssertion(audience) {
    const now = Math.floor(Date.now() / 1000);
    const header = { alg: 'RS256', typ: 'JWT', kid: this.#signing.kid };
    const payload = {
      iss: this.#o.clientId, sub: this.#o.clientId, aud: audience, jti: randomUUID(),
      iat: now, exp: now + this.#o.assertionLifetimeSeconds,
    };
    const input = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(payload))}`;
    return `${input}.${b64u(sign('sha256', Buffer.from(input), this.#signing.object))}`;
  }

  async #exchange(md, code, codeVerifier) {
    const res = await this.#fetch(md.token_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: this.#o.redirectUri,
        client_id: this.#o.clientId,
        client_assertion_type: ASSERTION_TYPE,
        client_assertion: this.clientAssertion(md.token_endpoint),
        code_verifier: codeVerifier,
      }),
    });
    let json = null;
    try { json = await res.json(); } catch { /* not JSON */ }
    if (!res.ok || !json) {
      const error = json?.error ?? 'token_request_failed';
      throw new FaydaConnectError(error, json?.error_description ?? `The token endpoint answered ${res.status}.`, HINTS[error]);
    }
    return json;
  }

  async #userinfo(md, accessToken) {
    const res = await this.#fetch(md.userinfo_endpoint, { headers: { Authorization: `Bearer ${accessToken}` } });
    let body = (await res.text()).trim();
    if (!res.ok) throw new FaydaConnectError('userinfo_failed', `The user-info endpoint answered ${res.status}.`, 'Call it right after the token exchange.');
    if (body.split('.').length === 5) {
      if (!this.#encryption) {
        throw new FaydaConnectError('encryption_key_missing', 'User info arrived encrypted.',
          'Set encryptionKey to the private key whose public half you registered for encryption.');
      }
      body = this.#decryptJwe(body);
    }
    return (await this.#verifyJws(body, md)).payload;
  }

  #decryptJwe(compact) {
    const [h, ek, iv, ct, tag] = compact.split('.');
    const header = JSON.parse(Buffer.from(h, 'base64url').toString('utf8'));
    const hash = WRAP[header.alg];
    const content = CONTENT[header.enc];
    if (!hash || !content) {
      throw new FaydaConnectError('unsupported_encryption', `Encryption ${header.alg} with ${header.enc} isn't supported (use RSA-OAEP or RSA-OAEP-256 with A128GCM, A192GCM or A256GCM).`);
    }
    const cek = privateDecrypt({ key: this.#encryption.object, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: hash }, Buffer.from(ek, 'base64url'));
    if (cek.length !== content[1]) throw new FaydaConnectError('decryption_failed', `The content key is ${cek.length * 8} bits; ${header.enc} needs ${content[1] * 8}.`);
    const decipher = createDecipheriv(content[0], cek, Buffer.from(iv, 'base64url'));
    decipher.setAAD(Buffer.from(h, 'ascii'));
    decipher.setAuthTag(Buffer.from(tag, 'base64url'));
    return Buffer.concat([decipher.update(Buffer.from(ct, 'base64url')), decipher.final()]).toString('utf8');
  }

  async #verifyJws(compact, md) {
    const token = decodeJws(compact);
    if (!['RS256', 'PS256'].includes(token.header.alg)) throw new FaydaConnectError('invalid_signature', `Tokens must be signed with RS256 or PS256 (got ${token.header.alg}).`);
    for (let attempt = 0; attempt < 2; attempt++) {
      if (!this.#jwks || attempt === 1) this.#jwks = (await (await this.#fetch(md.jwks_uri)).json()).keys ?? [];
      const jwk = this.#jwks.find((k) => !token.header.kid || k.kid === token.header.kid);
      if (!jwk) continue;
      const key = createPublicKey({ key: jwk, format: 'jwk' });
      if (!verifySignature(token.header.alg, token.signingInput, key, token.signature)) {
        throw new FaydaConnectError('invalid_signature', 'A token from the provider failed its signature check.', 'Do not trust its contents.');
      }
      return token;
    }
    throw new FaydaConnectError('unknown_key', `The provider has no published key with id '${token.header.kid}'.`);
  }

  #checkIdToken(p, md, nonce) {
    const now = Math.floor(Date.now() / 1000);
    const aud = Array.isArray(p.aud) ? p.aud : [p.aud];
    if (p.iss !== md.issuer) throw new FaydaConnectError('invalid_id_token', "The ID token's issuer is not the expected provider.");
    if (!aud.includes(this.#o.clientId)) throw new FaydaConnectError('invalid_id_token', 'The ID token was issued for another app.');
    if (typeof p.exp !== 'number' || p.exp + this.#o.clockSkewSeconds < now) {
      throw new FaydaConnectError('invalid_id_token', 'The ID token has expired.', 'Check that your server clock is correct.');
    }
    if (p.nonce !== nonce) throw new FaydaConnectError('invalid_id_token', "The ID token's nonce does not match this sign-in.");
    if (!p.sub) throw new FaydaConnectError('invalid_id_token', 'The ID token has no subject.');
  }
}
