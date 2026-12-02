// Account and security: details, password, sessions, and (for an organisation's owner) inviting colleagues.
import { api } from '../api.js';
import { $, html, mount, on, toast, copy, showError, clearErrors, values, withBusy, fmtDateTime, ago } from '../ui.js';
import { loadMe, setMe, roleLabel, isInstitution } from '../session.js';
import { passwordField, bindPasswordToggles } from './signin.js';
import { renderSetup, renderRecoveryCodes } from './twofactor.js';

export function inviteLink(token, expiresAt, who) {
  const url = `${location.origin}/#/invite/${token}`;
  return html`
    <div class="callout ok linkbox" role="status">
      <div class="grow">
        <p><b>Invite link for ${who}.</b> Send it yourself. It works once, until ${fmtDateTime(expiresAt)}.</p>
        <span class="copyline"><code>${url}</code><button type="button" class="secondary copy" data-copy="${url}">Copy</button></span>
      </div>
    </div>`;
}

export function personStatus(p) {
  if (p.pending) return html`<span class="status pending">Invited</span>`;
  if (p.disabled) return html`<span class="status off">Turned off</span>`;
  if (p.lockedUntil) return html`<span class="status locked">Locked until ${fmtDateTime(p.lockedUntil)}</span>`;
  return html`<span class="status">Active</span>`;
}

export async function account(el) {
  document.title = 'Account | ReadyLink';
  let me = await loadMe(true);
  const canInvite = isInstitution(me) && me.isOwner;
  let lastInvite = null;

  const twoStep = (u) => (u.twoFactorEnabled
    ? html`
      <p><span class="status">On</span> Password plus a code from your app.
        ${u.recoveryCodesLeft} recovery code${u.recoveryCodesLeft === 1 ? '' : 's'} left.</p>
      ${u.recoveryCodesLeft <= 3 ? html`<div class="callout warn"><div class="grow"><p>You’re running low on recovery codes. Make new ones below.</p></div></div>` : ''}
      <details class="more">
        <summary>Make new recovery codes</summary>
        <form id="tfa-codes" novalidate>
          <p class="hint">Your old recovery codes stop working.</p>
          <div class="field"><label for="rc-code">Code from your app</label>
            <input id="rc-code" name="code" class="code-input" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="7"></div>
          <button type="submit" class="secondary">Make new codes</button>
        </form>
      </details>
      ${u.twoFactorRequired
        ? html`<p class="hint">Required for the onboarding team. Lost your phone? Use a recovery code.</p>`
        : html`
          <details class="more">
            <summary>Turn off two-step sign-in</summary>
            <form id="tfa-off" novalidate>
              ${passwordField('off-pw', 'password', 'Your password', 'current-password')}
              <div class="field"><label for="off-code">Code from your app, or a recovery code</label>
                <input id="off-code" name="code" class="code-input" type="text" autocomplete="one-time-code" maxlength="11"></div>
              <button type="submit" class="danger">Turn off</button>
            </form>
          </details>`}`
    : html`
      <p><span class="status off">Off</span> Add a code from your phone, so a password alone isn’t enough.</p>
      <button type="button" class="primary" data-act="tfa-on">Turn on two-step sign-in</button>`);

  const draw = async () => {
    me = await loadMe(true);
    const people = isInstitution(me) ? await api('/api/auth/people') : [];
    mount(el, html`
      <div class="narrow">
        <div class="page-head"><div><p class="eyebrow">Account and security</p><h1 tabindex="-1">${me.name}</h1><p>${me.email}</p></div></div>

        <div class="card">
          <h2>Your account</h2>
          <dl class="kv">
            <dt>Role</dt><dd>${roleLabel(me.role)}${me.isOwner ? ' (registered the organisation)' : ''}</dd>
            ${me.organisation ? html`<dt>Organisation</dt><dd>${me.organisation.name}</dd>` : ''}
            <dt>Last sign-in</dt><dd>${me.lastSignInAt ? fmtDateTime(me.lastSignInAt) : 'This is your first session'}</dd>
          </dl>
        </div>

        <form id="pw" class="card" novalidate>
          <h2>Change your password</h2>
          ${passwordField('pw-current', 'currentPassword', 'Current password', 'current-password')}
          ${passwordField('pw-new', 'newPassword', 'New password', 'new-password', 'At least 12 characters. Changing it signs you out everywhere else.')}
          <div class="actions"><button type="submit" class="primary">Change password</button></div>
        </form>

        <div class="card">
          <h2>Two-step sign-in</h2>
          <div id="tfa">${twoStep(me)}</div>
        </div>

        <div class="card">
          <h2>Sessions</h2>
          <p class="muted">Ends every session, including this one.</p>
          <button type="button" class="danger" data-act="signout-all">Sign out everywhere</button>
        </div>

        ${isInstitution(me) ? html`
          <div class="card">
            <h2>People at ${me.organisation.name}</h2>
            ${lastInvite ? inviteLink(lastInvite.token, lastInvite.expiresAt, lastInvite.email) : ''}
            <div class="table-wrap"><table>
              <thead><tr><th>Person</th><th>Last sign-in</th><th>Status</th><th><span class="sr-only">Actions</span></th></tr></thead>
              <tbody>${people.map((p) => html`
                <tr>
                  <td><b>${p.name || p.email}</b>${p.name ? html`<br><span class="muted small">${p.email}</span>` : ''}${p.isOwner ? html` <span class="badge">Owner</span>` : ''}</td>
                  <td class="small">${p.lastSignInAt ? ago(p.lastSignInAt) : p.pending ? '' : 'Never'}</td>
                  <td>${personStatus(p)}</td>
                  <td>${p.pending && canInvite ? html`<button type="button" class="secondary copy" data-cancel="${p.id}">Cancel invite</button>` : ''}</td>
                </tr>`)}</tbody>
            </table></div>
            ${canInvite ? html`
              <form id="invite" class="form-section" novalidate>
                <h2>Invite a colleague</h2>
                <div class="row2">
                  <div class="field"><label for="inv-email">Their work email</label><input id="inv-email" name="email" type="email"></div>
                  <div class="field"><label for="inv-name">Their name (optional)</label><input id="inv-name" name="name" type="text"></div>
                </div>
                <button type="submit" class="secondary">Create invite link</button>
              </form>`
            : html`<p class="hint">Only the person who registered ${me.organisation.name} can invite colleagues.</p>`}
          </div>` : ''}
      </div>`);
  };

  bindPasswordToggles(el);
  on(el, '[data-copy]', 'click', (e, b) => copy(b.dataset.copy, b));
  on(el, '#pw', 'submit', (e, form) => {
    e.preventDefault();
    withBusy(form.querySelector('[type=submit]'), async () => {
      clearErrors(form);
      try {
        await api('/api/auth/password', { method: 'POST', body: values(form) });
        form.reset();
        toast('Password changed. Your other sessions were signed out.');
      } catch (err) { showError(form, err); }
    });
  });
  on(el, '[data-act=tfa-on]', 'click', (e, b) => withBusy(b, async () => {
    try {
      const setup = await api('/api/auth/2fa/enable', { method: 'POST' });
      await renderSetup($('#tfa', el), setup, {
        confirmPath: '/api/auth/2fa/enable/confirm',
        intro: 'You’ll sign in with your password and a code from your phone.',
        onDone: () => { toast('Two-step sign-in is on.'); draw(); },
        onCancel: () => draw(),
      });
    } catch (err) { toast(err.message); }
  }));
  on(el, '#tfa-codes', 'submit', (e, form) => {
    e.preventDefault();
    withBusy(form.querySelector('[type=submit]'), async () => {
      clearErrors(form);
      try {
        const r = await api('/api/auth/2fa/recovery-codes', { method: 'POST', body: { code: form.code.value } });
        renderRecoveryCodes($('#tfa', el), r.recoveryCodes, () => draw(), { title: 'Your new recovery codes' });
      } catch (err) { showError(form, err); }
    });
  });
  on(el, '#tfa-off', 'submit', (e, form) => {
    e.preventDefault();
    withBusy(form.querySelector('[type=submit]'), async () => {
      clearErrors(form);
      try {
        await api('/api/auth/2fa/disable', { method: 'POST', body: values(form) });
        toast('Two-step sign-in is off.');
        await draw();
      } catch (err) { showError(form, err); }
    });
  });
  on(el, '[data-act=signout-all]', 'click', (e, b) => withBusy(b, async () => {
    await api('/api/auth/signout-everywhere', { method: 'POST' });
    setMe(null);
    toast('Signed out everywhere.');
    location.hash = '#/signin';
  }));
  on(el, '#invite', 'submit', (e, form) => {
    e.preventDefault();
    withBusy(form.querySelector('[type=submit]'), async () => {
      clearErrors(form);
      try {
        const body = values(form);
        lastInvite = { ...(await api('/api/auth/invites', { method: 'POST', body })), email: body.email };
        await draw();
      } catch (err) { showError(form, err); }
    });
  });
  on(el, '[data-cancel]', 'click', (e, b) => withBusy(b, async () => {
    await api(`/api/auth/invites/${b.dataset.cancel}`, { method: 'DELETE' });
    toast('Invite cancelled');
    lastInvite = null;
    await draw();
  }));

  await draw();
}
