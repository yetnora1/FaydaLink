// Administration: everyone's accounts, team invites, and the audit log.
import { api } from '../api.js';
import { $, html, mount, on, toast, copy, showError, clearErrors, values, withBusy, fmtDateTime, ago, debounce } from '../ui.js';
import { currentUser, roleLabel } from '../session.js';
import { inviteLink, personStatus } from './account.js';

export async function people(el) {
  document.title = 'People | ReadyLink';
  const me = currentUser();
  let filter = 'all';
  let query = '';
  let notice = '';

  const draw = async () => {
    const list = await api('/api/auth/people');
    const q = query.trim().toLowerCase();
    const shown = list.filter((p) => (filter === 'all' || (filter === 'team' ? p.role !== 'institution' : p.role === 'institution'))
      && (!q || [p.name, p.email, p.organisation].some((v) => v?.toLowerCase().includes(q))));
    mount(el, html`
      <div class="page-head">
        <div><p class="eyebrow">Administration</p><h1 tabindex="-1">People</h1><p>Turning an account off ends its sessions at once.</p></div>
      </div>
      ${notice}
      <form id="team-invite" class="card" novalidate>
        <h2>Invite to the onboarding team</h2>
        <div class="toolbar invite-row">
          <div class="field"><label for="ti-email">Work email</label><input id="ti-email" name="email" type="email"></div>
          <div class="field"><label for="ti-name">Name (optional)</label><input id="ti-name" name="name" type="text"></div>
          <div class="field"><label for="ti-role">Role</label><select id="ti-role" name="role"><option value="reviewer">Reviewer</option><option value="admin">Administrator</option></select></div>
          <button type="submit" class="primary">Create invite link</button>
        </div>
      </form>
      <div class="card section">
        <div class="toolbar">
          <div class="field"><label for="pp-q">Search</label><input id="pp-q" type="search" value="${query}" placeholder="Name, email or organisation"></div>
          <div class="chips" role="group" aria-label="Show">
            ${[['all', 'Everyone'], ['team', 'Onboarding team'], ['institution', 'Institutions']].map(([k, l]) => html`<button type="button" data-filter="${k}" aria-pressed="${filter === k}">${l}</button>`)}
          </div>
        </div>
        <div class="table-wrap"><table>
          <thead><tr><th>Person</th><th>Role</th><th>Organisation</th><th>Last sign-in</th><th>Two-step</th><th>Status</th><th><span class="sr-only">Actions</span></th></tr></thead>
          <tbody>${shown.map((p) => html`
            <tr>
              <td><b>${p.name || p.email}</b>${p.name ? html`<br><span class="muted small">${p.email}</span>` : ''}</td>
              <td>${roleLabel(p.role)}</td>
              <td>${p.organisation ?? ''}</td>
              <td class="small nowrap">${p.lastSignInAt ? ago(p.lastSignInAt) : p.pending ? '' : 'Never'}</td>
              <td>${p.pending ? '' : p.twoFactor ? html`<span class="badge ok">On</span>` : html`<span class="badge">Off</span>`}</td>
              <td>${personStatus(p)}</td>
              <td><div class="row-actions">${p.pending
                ? (p.role !== 'institution' ? html`<button type="button" class="secondary" data-cancel="${p.id}">Cancel invite</button>` : '')
                : p.id === me.id ? html`<span class="muted small">You</span>` : html`
                  <button type="button" class="secondary" data-reset="${p.id}" data-email="${p.email}">Reset link</button>
                  <button type="button" class="secondary" data-signout="${p.id}">End sessions</button>
                  ${p.twoFactor ? html`<button type="button" class="secondary" data-reset2fa="${p.id}" data-email="${p.email}">Reset two-step</button>` : ''}
                  ${p.disabled
                    ? html`<button type="button" class="secondary" data-enable="${p.id}">Turn on</button>`
                    : html`<button type="button" class="danger" data-disable="${p.id}">Turn off</button>`}`}</div></td>
            </tr>`)}</tbody>
        </table></div>
        ${shown.length ? '' : html`<p class="empty">Nobody matches.</p>`}
      </div>`);
  };

  const act = (b, work, message) => withBusy(b, async () => {
    try { await work(); toast(message); await draw(); } catch (err) { toast(err.message); }
  });

  on(el, '[data-copy]', 'click', (e, b) => copy(b.dataset.copy, b));
  on(el, '#pp-q', 'input', debounce((e) => { query = e.target.value; draw().then(() => { const i = $('#pp-q', el); i.focus(); i.setSelectionRange(i.value.length, i.value.length); }); }, 250));
  on(el, '[data-filter]', 'click', (e, b) => { filter = b.dataset.filter; draw(); });
  on(el, '[data-disable]', 'click', (e, b) => act(b, () => api(`/api/admin/users/${b.dataset.disable}/disable`, { method: 'POST' }), 'Account turned off'));
  on(el, '[data-enable]', 'click', (e, b) => act(b, () => api(`/api/admin/users/${b.dataset.enable}/enable`, { method: 'POST' }), 'Account turned on'));
  on(el, '[data-signout]', 'click', (e, b) => act(b, () => api(`/api/admin/users/${b.dataset.signout}/signout`, { method: 'POST' }), 'Sessions ended'));
  on(el, '[data-reset2fa]', 'click', (e, b) => act(b,
    () => api(`/api/admin/users/${b.dataset.reset2fa}/reset-2fa`, { method: 'POST' }),
    `Two-step sign-in reset for ${b.dataset.email}. They set it up again at their next sign-in.`));
  on(el, '[data-cancel]', 'click', (e, b) => act(b, () => api(`/api/auth/invites/${b.dataset.cancel}`, { method: 'DELETE' }), 'Invite cancelled'));
  on(el, '[data-reset]', 'click', (e, b) => withBusy(b, async () => {
    try {
      const r = await api(`/api/admin/users/${b.dataset.reset}/reset-link`, { method: 'POST' });
      const url = `${location.origin}/#/reset/${r.token}`;
      notice = html`<div class="callout ok" role="status"><div class="grow">
        <p><b>Reset link for ${b.dataset.email}.</b> Send it yourself. It works once, until ${fmtDateTime(r.expiresAt)}.</p>
        <span class="copyline"><code>${url}</code><button type="button" class="secondary copy" data-copy="${url}">Copy</button></span></div></div>`;
      await draw();
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } catch (err) { toast(err.message); }
  }));
  on(el, '#team-invite', 'submit', (e, form) => {
    e.preventDefault();
    withBusy(form.querySelector('[type=submit]'), async () => {
      clearErrors(form);
      try {
        const body = values(form);
        const r = await api('/api/auth/invites', { method: 'POST', body });
        notice = inviteLink(r.token, r.expiresAt, body.email);
        await draw();
      } catch (err) { showError(form, err); }
    });
  });

  await draw();
}

const ACTIONS = {
  'account.signin': 'Signed in', 'account.signin_failed': 'Sign-in failed', 'account.signin_blocked': 'Sign-in refused',
  'account.locked': 'Account locked', 'account.signout': 'Signed out', 'account.signup': 'Created an account',
  'account.invite_created': 'Invite created', 'account.invite_accepted': 'Invite accepted', 'account.invite_revoked': 'Invite cancelled',
  'account.reset_link_created': 'Reset link created', 'account.password_reset': 'Password reset', 'account.password_changed': 'Password changed',
  'account.disabled': 'Account turned off', 'account.enabled': 'Account turned on', 'account.sessions_revoked': 'Sessions ended',
  'account.setup_link_created': 'Setup link created', 'account.admin_from_settings': 'Administrator created from settings', 'document.uploaded': 'Document uploaded', 'document.opened': 'Document opened',
  'data_access.submitted': 'Data request sent', 'keys.added': 'Key added', 'keys.replaced': 'Key replaced', 'app.registered': 'Test app registered',
  'app.updated': 'Test app updated', 'golive.requested': 'Go-live requested', 'review.documents': 'Documents reviewed',
  'review.data_access': 'Data request reviewed', 'review.golive': 'Go-live reviewed', 'question.asked': 'Question asked',
  'question.answered': 'Question answered', 'request.updated': 'Details updated',
  'account.signin_password': 'Password accepted', 'account.code_failed': 'Wrong sign-in code',
  'account.2fa_enabled': 'Two-step sign-in turned on', 'account.2fa_disabled': 'Two-step sign-in turned off',
  'account.2fa_reset': 'Two-step sign-in reset', 'account.recovery_code_used': 'Recovery code used',
  'account.recovery_codes_renewed': 'Recovery codes renewed',
  'integration.environment_updated': 'Fayda environment changed', 'integration.checked': 'Fayda environment checked',
  'integration.credential_set': 'Fayda client ID recorded', 'integration.credential_removed': 'Fayda client ID removed',
  'integration.test_client_key': 'Sign-in test key created', 'integration.test_client_id': 'Sign-in test client ID saved',
  'integration.signin_test_started': 'Real sign-in test started', 'integration.signin_test': 'Real sign-in test finished',
  'export.token_created': 'Export token created', 'export.token_revoked': 'Export token revoked',
};

const FILTERS = [
  ['', 'Everything'], ['account.sign', 'Sign-in activity'], ['account.', 'Accounts'], ['document.', 'Documents'],
  ['review.', 'Reviews'], ['keys.', 'Keys'], ['app.', 'Test apps'], ['data_access.', 'Data requests'], ['golive.', 'Go-live'],
  ['integration.', 'Fayda connection'], ['export.', 'Exports'],
];

export async function audit(el) {
  document.title = 'Audit log | ReadyLink';
  let q = '';
  let action = '';

  mount(el, html`
    <div class="page-head">
      <div><p class="eyebrow">Administration</p><h1 tabindex="-1">Audit log</h1><p>Every sign-in and change. Entries can’t be edited.</p></div>
      <button type="button" class="secondary" data-act="refresh">Refresh</button>
    </div>
    <div class="card">
      <div class="toolbar">
        <div class="field"><label for="au-q">Search</label><input id="au-q" type="search" placeholder="Email, address or words in the entry"></div>
        <div class="field"><label for="au-a">Show</label><select id="au-a">${FILTERS.map(([k, l]) => html`<option value="${k}">${l}</option>`)}</select></div>
      </div>
      <div id="au-rows"></div>
    </div>`);

  const load = async () => {
    const rows = await api(`/api/admin/audit?q=${encodeURIComponent(q)}&action=${encodeURIComponent(action)}`);
    mount($('#au-rows', el), rows.length ? html`
      <div class="table-wrap"><table>
        <thead><tr><th>When</th><th>Who</th><th>What</th><th>Result</th><th>Address</th></tr></thead>
        <tbody>${rows.map((r) => html`
          <tr>
            <td class="nowrap small">${fmtDateTime(r.at)}</td>
            <td class="small">${r.user ?? 'ReadyLink'}${r.organisation ? html`<br><span class="muted">${r.organisation}</span>` : r.role ? html`<br><span class="muted">${roleLabel(r.role)}</span>` : ''}</td>
            <td><b>${ACTIONS[r.action] ?? r.action}</b>${r.detail.replace(/\.$/, '') !== (ACTIONS[r.action] ?? r.action) ? html`<br><span class="small">${r.detail}</span>` : ''}</td>
            <td>${r.success ? html`<span class="badge ok">OK</span>` : html`<span class="badge bad">Refused</span>`}</td>
            <td class="small nowrap">${r.ip ?? ''}</td>
          </tr>`)}</tbody>
      </table></div>
      <p class="hint">Showing the newest ${rows.length} entries.</p>` : html`<p class="empty">No entries match.</p>`);
  };

  on(el, '#au-q', 'input', debounce((e) => { q = e.target.value; load(); }, 300));
  on(el, '#au-a', 'change', (e) => { action = e.target.value; load(); });
  on(el, '[data-act=refresh]', 'click', (e, b) => withBusy(b, load));
  await load();
}
