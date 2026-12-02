// Who is signed in, and where they belong.
import { api, resetCsrf } from './api.js';

let me;

export async function loadMe(force = false) {
  if (me !== undefined && !force) return me;
  try {
    me = await api('/api/auth/me');
  } catch (err) {
    if (err.status === 401) me = null;
    else throw err;
  }
  return me;
}

export const currentUser = () => me;
export function setMe(value) { me = value; resetCsrf(); }

export const isTeam = (u) => u?.role === 'reviewer' || u?.role === 'admin';
export const isAdmin = (u) => u?.role === 'admin';
export const isInstitution = (u) => u?.role === 'institution';

export const roleLabel = (role) => ({ admin: 'Administrator', reviewer: 'Onboarding reviewer', institution: 'Institution' })[role] ?? role;

export function homeFor(u) {
  if (!u) return '#/signin';
  if (isTeam(u)) return '#/team';
  return u.requestId ? `#/r/${u.requestId}` : '#/account';
}

export const initials = (name) => (name || '?').split(/\s+/).filter(Boolean).slice(0, 2).map((p) => p[0].toUpperCase()).join('');

export async function signOut() {
  try { await api('/api/auth/signout', { method: 'POST' }); } catch { /* signed out either way */ }
  setMe(null);
  location.hash = '#/signin';
}

/** Remember where someone was going, so sign-in can take them there. Only same-site hash routes are kept. */
export function rememberNext(hash) {
  if (/^#\/[\w\-/]*$/.test(hash) && !hash.startsWith('#/signin')) sessionStorage.setItem('readylink.next', hash);
}

export function takeNext() {
  const next = sessionStorage.getItem('readylink.next');
  sessionStorage.removeItem('readylink.next');
  return next && /^#\/[\w\-/]*$/.test(next) ? next : null;
}
