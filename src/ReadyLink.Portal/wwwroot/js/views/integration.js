// Administration: the connection to the real Fayda sign-in service (eSignet).
// Check each environment, offer it to institutions, and record the client IDs Fayda issues.
import { api } from '../api.js';
import { $, html, mount, on, toast, copy, download, withBusy, fmtDate, fmtDateTime, ago, plural, showError, clearErrors } from '../ui.js';

const CLAIMS = {
  name: 'Name', address: 'Address', gender: 'Gender', birthdate: 'Date of birth', picture: 'Photo', email: 'Email',
  phone_number: 'Phone number', nationality: 'Nationality', individual_id: 'ID number',
};
const ACRS = {
  'mosip:idp:acr:generated-code': 'One-time code', 'mosip:idp:acr:static-code': 'Static code',
  'mosip:idp:acr:linked-wallet': 'Wallet app', 'mosip:idp:acr:biometrics': 'Fingerprint or face',
  'mosip:idp:acr:password': 'Password', 'mosip:idp:acr:knowledge': 'Knowledge questions',
};

const light = (kind) => html`<span class="light ${kind}" aria-hidden="true"></span>`;
const currentCheck = (e) => (e.lastCheck && e.lastCheck.issuer === e.issuer ? e.lastCheck : null);

/** Where an environment stands: a word for the route strip and a line for its card. */
function standing(e) {
  const c = currentCheck(e);
  if (!e.issuer) return { kind: 'off', short: 'Not set up', long: 'Add the issuer address.' };
  if (!c) return { kind: 'off', short: 'Not checked', long: 'Not checked yet.' };
  if (!c.ok) return { kind: 'fail', short: 'Check failed', long: `Check failed ${ago(c.at)}.` };
  if (!e.enabled) return { kind: 'ready', short: 'Ready to offer', long: `Passed ${ago(c.at)}. Not offered yet.` };
  return { kind: 'pass', short: 'Live for institutions', long: `Live for institutions. Checked ${ago(c.at)}.` };
}

const tokens = (list, labels) => (list?.length
  ? html`<span class="tokens">${list.map((x) => html`<span class="token" title="${x}">${labels[x] ?? x}</span>`)}</span>`
  : html`<span class="muted">None</span>`);

export async function integration(el) {
  document.title = 'Fayda connection | ReadyLink';
  let data = null;
  let exportTokens = [];
  let newToken = null; // shown once, right after it's created
  let editing = null; // { req, env } while a client ID is being typed
  let lit = new Set(); // wires already lit, so only a newly offered environment animates

  const route = () => {
    const nodes = [
      { id: 'test', name: 'Test service', kind: 'pass', short: 'Always on' },
      ...data.environments.map((e) => ({ id: e.id, name: e.name, ...standing(e) })),
    ];
    const nowLit = new Set(nodes.filter((n, i) => i > 0 && n.kind === 'pass').map((n) => n.id));
    const strip = html`
      <ol class="route" aria-label="From the test service to production">
        ${nodes.map((n, i) => {
          const next = nodes[i + 1];
          const glow = next && nowLit.has(next.id);
          const wire = next ? html`<span class="wire ${glow ? 'lit' : ''} ${glow && !lit.has(next.id) ? 'fresh' : ''}" aria-hidden="true"></span>` : '';
          return html`<li class="node"><span class="rail">${light(n.kind)}${wire}</span><b>${n.name}</b><span class="state">${n.short}</span></li>`;
        })}
      </ol>`;
    lit = nowLit;
    return strip;
  };

  // Passed checks collapse into one row; only what needs attention gets a line of explanation.
  const results = (c) => {
    const notes = c.items.filter((i) => i.result !== 'pass');
    const passed = c.items.filter((i) => i.result === 'pass');
    const fails = notes.filter((i) => i.result === 'fail').length;
    const headline = fails ? `${plural(fails, 'problem')} to fix`
      : notes.length ? `Passed, ${plural(notes.length, 'note')}` : `All ${c.items.length} checks passed`;
    return html`
      <div class="results" aria-live="polite">
        <p class="results-head">${headline} <span class="muted small">${fmtDateTime(c.at)}</span></p>
        ${notes.length ? html`<ul class="result-list">${notes.map((i) => html`
          <li class="${i.result}">${light(i.result)}<div><b>${i.name}</b><span class="sr-only">: ${i.result === 'fail' ? 'problem' : 'note'}.</span><span class="detail">${i.detail}</span></div></li>`)}
        </ul>` : ''}
        ${passed.length ? html`<ul class="passed" aria-label="Passed">${passed.map((i) => html`<li title="${i.detail}">${light('pass')}${i.name}</li>`)}</ul>` : ''}
      </div>`;
  };

  const published = (d) => html`
    <details class="offers">
      <summary>Published settings</summary>
      <dl class="kv">
        <dt>Sign-in</dt><dd><code>${d.authorizationEndpoint}</code></dd>
        <dt>Token</dt><dd><code>${d.tokenEndpoint}</code></dd>
        <dt>User info</dt><dd><code>${d.userinfoEndpoint}</code></dd>
        <dt>Keys</dt><dd><code>${d.jwksUri}</code></dd>
        <dt>Details</dt><dd>${tokens(d.claims, CLAIMS)}</dd>
        <dt>Methods</dt><dd>${tokens(d.acrValues, ACRS)}</dd>
        <dt>Encryption</dt><dd>${d.userinfoEncryptionEncs?.length || d.userinfoEncryptionAlgs?.length
          ? html`<code>${[...d.userinfoEncryptionAlgs, ...d.userinfoEncryptionEncs].join(' ')}</code>` : 'None'}</dd>
      </dl>
    </details>`;

  // ReadyLink's own client: register it with Fayda once, then an administrator signs in with their own Fayda ID.
  const signInTest = (e) => {
    const t = e.testClient;
    const last = t.lastTest;
    const result = last ? html`
      <p class="test-result">${light(last.ok ? 'pass' : 'fail')}<span><b>${last.ok ? 'Real sign-in passed' : 'Real sign-in failed'}</b>
        <span class="muted small">${ago(last.at)}, ${last.by}</span><br>
        <span class="small">${last.ok ? html`Fayda returned ${last.claims.join(', ') || 'no details'}.` : last.detail}</span></span></p>` : '';
    return html`
      <details class="offers signin-test" ${t.registration && !t.clientId ? 'open' : ''}>
        <summary>Real sign-in test</summary>
        ${t.registration ? html`
          <ol class="mini-steps">
            <li><span>Register ReadyLink with Fayda.</span>
              <span class="row-actions"><button type="button" class="secondary" data-test-copy="${e.id}">Copy details</button>
              <button type="button" class="secondary" data-test-download="${e.id}">Download</button></span></li>
            <li><form class="test-client" data-env="${e.id}" novalidate>
              <div class="field"><label for="tc-${e.id}">ReadyLink’s client ID</label>
                <input id="tc-${e.id}" name="clientId" type="text" class="mono" value="${t.clientId ?? ''}" placeholder="From Fayda" autocomplete="off" spellcheck="false"></div>
              <button type="submit" class="secondary">Save</button></form></li>
            <li><button type="button" class="primary" data-test-signin="${e.id}" ${t.clientId ? '' : 'disabled'}>Sign in with Fayda</button></li>
          </ol>
          ${result}
          <p class="hint">Only the names of the details returned are kept, never their values.
            <button type="button" class="quiet" data-test-key="${e.id}" data-replace="true">New key</button></p>`
        : html`
          <p class="hint">Prove the whole connection with your own Fayda ID.</p>
          <button type="button" class="secondary" data-test-key="${e.id}">Create ReadyLink’s key</button>`}
      </details>`;
  };

  const envCard = (e) => {
    const s = standing(e);
    const c = currentCheck(e);
    return html`
      <section class="card env" aria-labelledby="env-${e.id}-h">
        <header class="env-head">${light(s.kind)}<h2 id="env-${e.id}-h">${e.name}</h2><span class="env-state">${s.long}</span></header>
        <form class="env-form" data-env="${e.id}" data-saved="${e.issuer}" novalidate>
          <div class="field">
            <label for="iss-${e.id}">Issuer address</label>
            <input id="iss-${e.id}" name="issuer" type="url" class="mono" value="${e.issuer}" placeholder="https://esignet.example.et" autocomplete="off" spellcheck="false">
            ${e.issuer ? '' : html`
              <div class="suggest-line">
                <button type="button" class="chip" data-suggest="${e.id}">Use ${data.knownIssuer.replace('https://', '')}</button>
                <span class="hint">Confirm with FaydaVerse which environment this is.</span>
              </div>`}
          </div>
          <div class="actions">
            <button type="submit" class="primary" data-label>${e.issuer ? 'Check again' : 'Save and check'}</button>
            <button type="button" class="switch" role="switch" aria-checked="${e.enabled}" data-offer="${e.id}" ${c?.ok || e.enabled ? '' : 'disabled'}>Offer to institutions</button>
          </div>
        </form>
        ${c ? results(c) : ''}
        ${c?.discovery ? published(c.discovery) : ''}
        ${c?.ok ? signInTest(e) : ''}
      </section>`;
  };

  const credCell = (i, e) => {
    const c = i.credentials[e.id];
    if (editing && editing.req === i.requestId && editing.env === e.id) {
      return html`<td><form class="cred-form" data-req="${i.requestId}" data-env="${e.id}" novalidate>
        <div class="field"><label class="sr-only" for="cid-${i.requestId}-${e.id}">${e.name} client ID for ${i.name}</label>
          <input id="cid-${i.requestId}-${e.id}" name="clientId" type="text" class="mono" value="${c?.clientId ?? ''}" placeholder="Client ID from Fayda" autocomplete="off" spellcheck="false"></div>
        <div class="row-actions"><button type="submit" class="primary">Save</button><button type="button" class="secondary" data-cancel-edit>Cancel</button></div>
      </form></td>`;
    }
    if (c) {
      return html`<td><code class="cid">${c.clientId}</code><div class="muted small">${fmtDate(c.issuedAt)}</div>
        <div class="row-actions"><button type="button" class="quiet" data-edit="${i.requestId}" data-env="${e.id}">Change</button>
        <button type="button" class="quiet danger-text" data-remove="${i.requestId}" data-env="${e.id}" data-name="${i.name}" data-envname="${e.name}">Remove</button></div></td>`;
    }
    if (!i.keyId) return html`<td><span class="muted small">No key yet</span></td>`;
    return html`<td><button type="button" class="secondary" data-edit="${i.requestId}" data-env="${e.id}">Add client ID</button></td>`;
  };

  const institutions = () => html`
    <section class="card section" aria-labelledby="ci-h">
      <h2 id="ci-h">Client IDs</h2>
      <p class="muted">Register each institution in Fayda’s partner portal, then add the client ID it issues.</p>
      ${data.institutions.length ? html`
        <div class="table-wrap"><table class="creds">
          <thead><tr><th>Institution</th><th>For Fayda</th>${data.environments.map((e) => html`<th>${e.name}</th>`)}</tr></thead>
          <tbody>${data.institutions.map((i) => html`<tr>
            <td><b>${i.name}</b><div class="muted small">${i.live ? 'Live' : 'Onboarding'}</div></td>
            <td><div class="row-actions"><button type="button" class="secondary" data-pack="${i.requestId}" aria-label="Copy registration details for ${i.name}">Copy</button><button type="button" class="secondary" data-pack-dl="${i.requestId}" aria-label="Download registration details for ${i.name}">Download</button></div></td>
            ${data.environments.map((e) => credCell(i, e))}
          </tr>`)}</tbody>
        </table></div>`
      : html`<p class="empty">No institutions yet.</p>`}
    </section>`;

  const exportsSection = () => html`
    <section class="card section" aria-labelledby="ex-h">
      <h2 id="ex-h">Exports</h2>
      <p class="muted">Read-only, for FaydaVerse’s partner portal and pilot reports.</p>
      <div class="row-actions">
        <a class="button secondary" href="/api/export/measures.csv" download>Measures (CSV)</a>
        <a class="button secondary" href="/api/export/requests" download="readylink-records.json">Records (JSON)</a>
      </div>
      ${newToken ? html`<div class="callout ok section-gap" role="status"><div class="grow">
        <p><b>Copy this token now.</b> It won’t be shown again.</p>
        <span class="copyline"><code>${newToken}</code><button type="button" class="secondary copy" data-copy="${newToken}">Copy</button></span></div></div>` : ''}
      <form id="tok-form" class="toolbar invite-row" novalidate>
        <div class="field"><label for="tok-name">New token for</label><input id="tok-name" name="name" type="text" placeholder="FaydaVerse partner portal"></div>
        <button type="submit" class="secondary">Create token</button>
      </form>
      ${exportTokens.length ? html`<div class="table-wrap"><table>
        <thead><tr><th>Token</th><th>Created</th><th>Last used</th><th><span class="sr-only">Actions</span></th></tr></thead>
        <tbody>${exportTokens.map((t) => html`<tr>
          <td><b>${t.name}</b><div class="muted small"><code>${t.prefix}…</code></div></td>
          <td class="small">${fmtDate(t.createdAt)}<div class="muted">${t.createdBy}</div></td>
          <td class="small">${t.lastUsedAt ? ago(t.lastUsedAt) : 'Never'}</td>
          <td><button type="button" class="quiet danger-text" data-revoke="${t.id}" data-name="${t.name}">Revoke</button></td>
        </tr>`)}</tbody></table></div>` : ''}
    </section>`;

  const draw = async () => {
    [data, exportTokens] = await Promise.all([api('/api/admin/integration'), api('/api/admin/export-tokens')]);
    mount(el, html`
      <div class="page-head">
        <div><p class="eyebrow">Administration</p><h1 tabindex="-1">Fayda connection</h1>
          <p>Check each environment, offer it, then add client IDs.</p></div>
        <button type="button" class="secondary" data-act="refresh">Refresh</button>
      </div>
      ${route()}
      <p class="hint guard">Checks only read public settings, over https.</p>
      <div class="envs">${data.environments.map(envCard)}</div>
      ${institutions()}
      ${exportsSection()}`);
    newToken = null;
  };

  const inst = (id) => data.institutions.find((i) => i.requestId === id);
  const redraw = async (focusSel) => { await draw(); if (focusSel) $(focusSel, el)?.focus(); };
  const savedLabel = (form) => (form.dataset.saved ? 'Check again' : 'Save and check');

  on(el, '[data-act=refresh]', 'click', (e, b) => withBusy(b, draw));

  on(el, '.env-form input[name=issuer]', 'input', (e, input) => {
    const form = input.form;
    form.querySelector('[data-label]').textContent =
      input.value.trim().replace(/\/+$/, '') === form.dataset.saved && form.dataset.saved ? 'Check again' : 'Save and check';
  });

  on(el, '[data-suggest]', 'click', (e, b) => {
    const input = $(`#iss-${b.dataset.suggest}`, el);
    input.value = data.knownIssuer;
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.focus();
  });

  on(el, '.env-form', 'submit', (e, form) => {
    e.preventDefault();
    const button = form.querySelector('[type=submit]');
    withBusy(button, async () => {
      clearErrors(form);
      const id = form.dataset.env;
      const issuer = form.querySelector('[name=issuer]').value.trim();
      button.textContent = 'Checking…';
      try {
        if (issuer.replace(/\/+$/, '') !== form.dataset.saved) {
          await api(`/api/admin/integration/environments/${id}`, { method: 'PUT', body: { issuer } });
        }
        const result = await api(`/api/admin/integration/environments/${id}/check`, { method: 'POST' });
        toast(result.ok ? 'Check passed' : 'Check found problems');
        await redraw(`#env-${id}-h`);
      } catch (err) {
        button.textContent = savedLabel(form);
        showError(form, err);
      }
    });
  });

  on(el, '[data-offer]', 'click', (e, b) => withBusy(b, async () => {
    const enabled = b.getAttribute('aria-checked') !== 'true';
    try {
      await api(`/api/admin/integration/environments/${b.dataset.offer}`, { method: 'PUT', body: { enabled } });
      toast(enabled ? 'Offered to institutions' : 'Hidden from institutions');
      await redraw(`[data-offer="${b.dataset.offer}"]`);
    } catch (err) { toast(err.message); }
  }));

  on(el, '[data-pack]', 'click', (e, b) => copy(JSON.stringify(inst(b.dataset.pack).registration, null, 2), b));
  on(el, '[data-pack-dl]', 'click', (e, b) => {
    const i = inst(b.dataset.packDl);
    const slug = i.name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'institution';
    download(`fayda-registration-${slug}.json`, JSON.stringify(i.registration, null, 2));
  });

  on(el, '[data-edit]', 'click', async (e, b) => {
    editing = { req: b.dataset.edit, env: b.dataset.env };
    await redraw(`#cid-${editing.req}-${editing.env}`);
  });
  on(el, '[data-cancel-edit]', 'click', async () => { editing = null; await redraw(); });

  on(el, '.cred-form', 'submit', (e, form) => {
    e.preventDefault();
    withBusy(form.querySelector('[type=submit]'), async () => {
      clearErrors(form);
      try {
        await api(`/api/admin/integration/credentials/${form.dataset.req}/${form.dataset.env}`, {
          method: 'PUT', body: { clientId: form.querySelector('[name=clientId]').value },
        });
        editing = null;
        toast('Client ID saved');
        await redraw();
      } catch (err) { showError(form, err); }
    });
  });

  on(el, '[data-remove]', 'click', (e, b) => {
    if (!window.confirm(`Remove the ${b.dataset.envname} client ID for ${b.dataset.name}? Their app stops working there.`)) return;
    withBusy(b, async () => {
      try {
        await api(`/api/admin/integration/credentials/${b.dataset.remove}/${b.dataset.env}`, { method: 'DELETE' });
        toast('Client ID removed');
        await redraw();
      } catch (err) { toast(err.message); }
    });
  });

  on(el, '[data-copy]', 'click', (e, b) => copy(b.dataset.copy, b));
  on(el, '#tok-form', 'submit', (e, form) => {
    e.preventDefault();
    withBusy(form.querySelector('[type=submit]'), async () => {
      clearErrors(form);
      try {
        ({ token: newToken } = await api('/api/admin/export-tokens', { method: 'POST', body: { name: form.querySelector('[name=name]').value } }));
        await redraw('#ex-h');
      } catch (err) { showError(form, err); }
    });
  });
  on(el, '[data-revoke]', 'click', (e, b) => {
    if (!window.confirm(`Revoke the token for ${b.dataset.name}? Anything using it stops working.`)) return;
    withBusy(b, async () => {
      try {
        await api(`/api/admin/export-tokens/${b.dataset.revoke}`, { method: 'DELETE' });
        toast('Token revoked');
        await redraw();
      } catch (err) { toast(err.message); }
    });
  });

  const env = (id) => data.environments.find((x) => x.id === id);
  on(el, '[data-test-key]', 'click', (e, b) => {
    if (b.dataset.replace && !window.confirm('Make a new key? You’ll need to register ReadyLink with Fayda again.')) return;
    withBusy(b, async () => {
      try {
        await api(`/api/admin/integration/environments/${b.dataset.testKey}/test-client/key`, { method: 'POST' });
        toast('Key created');
        await redraw();
      } catch (err) { toast(err.message); }
    });
  });
  on(el, '[data-test-copy]', 'click', (e, b) => copy(JSON.stringify(env(b.dataset.testCopy).testClient.registration, null, 2), b));
  on(el, '[data-test-download]', 'click', (e, b) =>
    download(`readylink-fayda-${b.dataset.testDownload}-registration.json`, JSON.stringify(env(b.dataset.testDownload).testClient.registration, null, 2)));
  on(el, '.test-client', 'submit', (e, form) => {
    e.preventDefault();
    withBusy(form.querySelector('[type=submit]'), async () => {
      clearErrors(form);
      try {
        await api(`/api/admin/integration/environments/${form.dataset.env}/test-client`, {
          method: 'PUT', body: { clientId: form.querySelector('[name=clientId]').value },
        });
        toast('Client ID saved');
        await redraw(`[data-test-signin="${form.dataset.env}"]`);
      } catch (err) { showError(form, err); }
    });
  });
  on(el, '[data-test-signin]', 'click', (e, b) => withBusy(b, async () => {
    try {
      const { url } = await api(`/api/admin/integration/environments/${b.dataset.testSignin}/test-signin`, { method: 'POST' });
      window.location.assign(url);
    } catch (err) { toast(err.message); }
  }));

  // Back from Fayda: say how it went, then tidy the address.
  const outcome = new URLSearchParams(location.hash.split('?')[1] ?? '').get('signin');
  if (outcome) {
    toast({ passed: 'Real sign-in passed', failed: 'Real sign-in failed. See the result below.', expired: 'That sign-in test expired. Start a new one.' }[outcome] ?? '');
    history.replaceState(null, '', '#/admin/integration');
  }

  await draw();
}
