// Talks to the portal's API. Every call that changes something carries the anti-forgery token (X-CSRF-Token).
// Errors come back as ApiError with a friendly message, a code and the field to highlight.

export class ApiError extends Error {
  constructor(status, message, field, code) {
    super(message);
    this.status = status;
    this.field = field;
    this.code = code;
  }
}

let csrf = null;
let onSessionEnded = null;

/** Forget the anti-forgery token; the next change fetches a fresh one (needed whenever the signed-in person changes). */
export function resetCsrf() { csrf = null; }

/** Called when the server says the session is over (signed out elsewhere, turned off, expired). */
export function whenSessionEnds(handler) { onSessionEnded = handler; }

async function csrfToken() {
  if (!csrf) {
    const res = await fetch('/api/auth/csrf', { headers: { Accept: 'application/json' }, credentials: 'same-origin' });
    csrf = (await res.json()).token;
  }
  return csrf;
}

export async function api(path, { method = 'GET', body, form, retry = true } = {}) {
  const options = { method, headers: { Accept: 'application/json' }, credentials: 'same-origin' };
  if (method !== 'GET') {
    try { options.headers['X-CSRF-Token'] = await csrfToken(); } catch { /* the request will say what's wrong */ }
  }
  if (form) options.body = form;
  else if (body !== undefined) {
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(body);
  }

  let res;
  try {
    res = await fetch(path, options);
  } catch {
    throw new ApiError(0, 'We couldn’t reach the server. Check your connection and try again.');
  }
  if (path.startsWith('/api/auth/') && method !== 'GET') resetCsrf();
  if (res.status === 204) return null;

  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { /* not JSON */ }
  if (res.ok) return data;

  if (res.status === 400 && data?.code === 'csrf' && retry) {
    resetCsrf();
    return api(path, { method, body, form, retry: false });
  }
  if (res.status === 401 && path !== '/api/auth/me' && path !== '/api/auth/signin') onSessionEnded?.();
  throw new ApiError(res.status, data?.message || `Something went wrong (error ${res.status}). Please try again.`, data?.field, data?.code);
}

let metaPromise;
/** Fixed lists (stages, claims, document types…) loaded once. */
export const meta = () => (metaPromise ??= api('/api/meta'));

export const authority = () => `${location.origin}/sim`;
