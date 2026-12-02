// Single-use links: joining an organisation or the onboarding team (invite), and setting a new password (reset).
import { api } from '../api.js';
import { $, html, mount, showError, clearErrors, values, withBusy, fmtDateTime, toast } from '../ui.js';
import { authSide, passwordField, bindPasswordToggles, continueSignIn } from './signin.js';

function invalid(el) {
  mount(el, html`
    <div class="auth">${authSide()}
      <div class="auth-main"><div class="auth-card">
        <h2 tabindex="-1">This link isn’t valid any more</h2>
        <p class="muted">It was used or has expired. Ask for a new one.</p>
        <a class="button primary" href="#/signin">Go to sign in</a>
      </div></div>
    </div>`);
}

async function describe(token) {
  try { return await api(`/api/auth/link/${encodeURIComponent(token)}`); } catch (err) {
    if (err.status === 404) return null;
    throw err; // e.g. too many attempts: say so instead of calling the link invalid
  }
}

export async function invite(el, token) {
  document.title = 'Join ReadyLink';
  const info = await describe(token);
  if (!info || info.purpose !== 'invite') { invalid(el); return; }
  const setup = info.role === 'admin' && !info.email;
  const title = setup ? 'Set up the first administrator'
    : info.organisation ? `Join ${info.organisation} on ReadyLink` : `Join the onboarding team as ${info.roleLabel}`;

  mount(el, html`
    <div class="auth">${authSide()}
      <div class="auth-main"><div class="auth-card" id="auth-card">
        <p class="eyebrow">You’re invited</p>
        <h2 tabindex="-1">${title}</h2>
        <p class="muted">This link works once, until ${fmtDateTime(info.expiresAt)}.</p>
        <form id="accept" class="card" novalidate>
          ${info.email
            ? html`<div class="field"><span class="label">Email</span><div>${info.email}</div></div>`
            : html`<div class="field"><label for="ai-email">Work email</label><input id="ai-email" name="email" type="email" autocomplete="email"></div>`}
          <div class="field"><label for="ai-name">Your full name</label><input id="ai-name" name="name" type="text" autocomplete="name" value="${info.name ?? ''}"></div>
          ${passwordField('ai-pw', 'password', 'Choose a password', 'new-password', 'At least 12 characters. A short sentence is easy to remember and hard to guess.')}
          <button type="submit" class="primary full">Create my account</button>
        </form>
      </div></div>
    </div>`);

  const form = $('#accept', el);
  bindPasswordToggles(el);
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    withBusy(form.querySelector('[type=submit]'), async () => {
      clearErrors(form);
      try {
        const result = await api('/api/auth/invite/accept', { method: 'POST', body: { token, ...values(form) } });
        await continueSignIn($('#auth-card', el), result, () => { location.hash = '#/signin'; });
      } catch (err) { showError(form, err); }
    });
  });
}

export async function reset(el, token) {
  document.title = 'Set a new password | ReadyLink';
  const info = await describe(token);
  if (!info || info.purpose !== 'reset') { invalid(el); return; }

  mount(el, html`
    <div class="auth">${authSide()}
      <div class="auth-main"><div class="auth-card">
        <p class="eyebrow">Reset your password</p>
        <h2 tabindex="-1">Set a new password</h2>
        <p class="muted">For ${info.email}. This link works once, until ${fmtDateTime(info.expiresAt)}.</p>
        <form id="reset" class="card" novalidate>
          ${passwordField('rp-pw', 'password', 'New password', 'new-password', 'At least 12 characters. A short sentence is easy to remember and hard to guess.')}
          <button type="submit" class="primary full">Save new password</button>
        </form>
      </div></div>
    </div>`);

  const form = $('#reset', el);
  bindPasswordToggles(el);
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    withBusy(form.querySelector('[type=submit]'), async () => {
      clearErrors(form);
      try {
        await api('/api/auth/reset', { method: 'POST', body: { token, password: form.password.value } });
        toast('Password saved. Sign in with your new password.');
        location.hash = '#/signin';
      } catch (err) { showError(form, err); }
    });
  });
}
