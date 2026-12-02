// One panel per onboarding step. Each panel registers its event handlers once (delegated) and redraws itself.
import { api, authority } from '../api.js';
import {
  $, html, mount, on, toast, copy, download, debounce, showError, clearErrors, values, withBusy,
  fmtDateTime, fmtTime, fileSize, duration,
} from '../ui.js';
import { createKeyPair, publicKeyOf, samePublicKey, keyBits, readFile } from '../keys.js';
import { STACKS, snippet, settings } from '../quickstart.js';

const stage = (v, key) => v.stages.find((s) => s.key === key);
const head = (s) => html`<header><h2 tabindex="-1">${s.title}</h2><p>${s.summary}</p></header>`;
const callout = (kind, body) => html`<div class="callout ${kind}"><div class="grow">${body}</div></div>`;
const returnedNote = (s) => (s.status === 'Returned' && s.note
  ? callout('warn', html`<p><b>The onboarding team asked for a change.</b> ${s.note}</p>`) : '');
const copyLine = (value, label) => html`<span class="copyline"><code>${value}</code><button type="button" class="secondary copy" data-copy="${value}" aria-label="Copy ${label}">Copy</button></span>`;
const uriRow = (name, value, placeholder) => html`
  <div class="list-input">
    <input type="url" name="${name}" data-list value="${value}" placeholder="${placeholder}" aria-label="Return address" spellcheck="false">
    <button type="button" class="secondary" data-act="remove-uri" aria-label="Remove this address">Remove</button>
  </div>`;

function submitWith(form, work) {
  return withBusy(form.querySelector('[type=submit]'), async () => {
    clearErrors(form);
    try { await work(); } catch (err) { showError(form, err); }
  });
}

function bindUriList(el, addAct, name, placeholder) {
  on(el, `[data-act=${addAct}]`, 'click', (e, btn) => {
    btn.insertAdjacentHTML('beforebegin', uriRow(name, '', placeholder).toString());
    btn.previousElementSibling.querySelector('input').focus();
  });
}

export function renderPanel(el, key, ctx) {
  on(el, '[data-copy]', 'click', (e, b) => copy(b.dataset.copy, b));
  on(el, '[data-act=remove-uri]', 'click', (e, b) => {
    const list = b.closest('fieldset');
    if (list.querySelectorAll('.list-input').length > 1) b.closest('.list-input').remove();
    else b.closest('.list-input').querySelector('input').value = '';
  });
  const panels = { Request: request, Documents: documents, DataAccess: dataAccess, Keys: keys, AppSetup: app, Testing: testing, GoLive: goLive, Live: live };
  return (panels[key] ?? documents)(el, ctx) || null;
}

// ---------------------------------------------------------------- Tell us about you

function request(el, ctx) {
  let editing = false;
  const draw = () => {
    const v = ctx.view;
    const p = v.profile;
    const s = stage(v, 'Request');
    const label = (list, key) => list.find((x) => x.key === key)?.label ?? key;
    mount(el, editing
      ? html`${head(s)}
        <form id="profile" class="card" novalidate>
          <p class="hint">Name and type come from the NBE register.</p>
          <div class="field">
            <label for="pf-use">What will you use Fayda sign-in for?</label>
            <textarea id="pf-use" name="useCase">${p.useCase}</textarea>
          </div>
          <div class="row2">
            <div class="field"><label for="pf-tn">Technical contact</label><input id="pf-tn" name="techContactName" type="text" value="${p.techContactName}"></div>
            <div class="field"><label for="pf-te">Their email</label><input id="pf-te" name="techContactEmail" type="email" value="${p.techContactEmail}"></div>
          </div>
          <div class="row2">
            <div class="field"><label for="pf-tp">Their phone</label><input id="pf-tp" name="techContactPhone" type="tel" value="${p.techContactPhone ?? ''}" placeholder="+251 91 123 4567"></div>
            <div class="field">
              <label for="pf-stack">What does your team build with?</label>
              <select id="pf-stack" name="stack">${ctx.meta.stacks.map((o) => html`<option value="${o.key}" ${o.key === p.stack ? html`selected` : ''}>${o.label}</option>`)}</select>
            </div>
          </div>
          <fieldset class="form-section">
            <legend>For Fayda’s partner portal</legend>
            <span class="hint">Fill these in now to save time later.</span>
            <div class="row2">
              ${p.type === 'Government'
                ? html`<div class="field"><label for="pf-leg">Establishment legislation number</label><input id="pf-leg" name="legislationNumber" type="text" value="${p.legislationNumber ?? ''}"></div>`
                : html`<div class="field"><label for="pf-reg">Registration number</label><input id="pf-reg" name="registrationNumber" type="text" value="${p.registrationNumber ?? ''}"></div>`}
              <div class="field"><label for="pf-tin">TIN</label><input id="pf-tin" name="taxId" type="text" inputmode="numeric" value="${p.taxId ?? ''}"></div>
            </div>
            <div class="row2">
              <div class="field"><label for="pf-ln">Who signs the agreement</label><input id="pf-ln" name="legalContactName" type="text" value="${p.legalContactName ?? ''}"></div>
              <div class="field"><label for="pf-lp">Their phone</label><input id="pf-lp" name="legalContactPhone" type="tel" value="${p.legalContactPhone ?? ''}" placeholder="+251 11 123 4567"></div>
            </div>
            <div class="row2">
              <div class="field"><label for="pf-web">Website</label><input id="pf-web" name="website" type="url" value="${p.website ?? ''}" placeholder="https://"></div>
              <div class="field"><label for="pf-addr">Address</label><input id="pf-addr" name="address" type="text" value="${p.address ?? ''}"></div>
            </div>
            <div class="field"><label for="pf-desc">About your organisation</label><textarea id="pf-desc" name="description">${p.description ?? ''}</textarea></div>
          </fieldset>
          <div class="actions"><button type="submit" class="primary">Save</button><button type="button" class="secondary" data-act="cancel">Cancel</button></div>
        </form>`
      : html`${head(s)}
        <div class="card">
          <dl class="kv">
            <dt>Organisation</dt><dd>${p.name}</dd>
            <dt>Kind</dt><dd>${label(ctx.meta.institutionTypes, p.type)}</dd>
            <dt>Using Fayda for</dt><dd>${p.useCase}</dd>
            <dt>Contact</dt><dd>${p.contactName}, ${p.contactEmail}</dd>
            <dt>Technical contact</dt><dd>${p.techContactName}, ${p.techContactEmail}</dd>
            <dt>Builds with</dt><dd>${label(ctx.meta.stacks, p.stack)}</dd>
            <dt>${p.type === 'Government' ? 'Legislation no.' : 'Registration no.'}</dt><dd>${(p.type === 'Government' ? p.legislationNumber : p.registrationNumber) || '–'}</dd>
            <dt>TIN</dt><dd>${p.taxId || '–'}</dd>
            <dt>Signs the agreement</dt><dd>${p.legalContactName ? `${p.legalContactName}${p.legalContactPhone ? `, ${p.legalContactPhone}` : ''}` : '–'}</dd>
            <dt>Started</dt><dd>${fmtDateTime(v.createdAt)}</dd>
          </dl>
          ${v.liveAt ? '' : html`<div class="actions"><button type="button" class="secondary" data-act="edit">Edit details</button></div>`}
        </div>`);
  };
  on(el, '[data-act=edit]', 'click', () => { editing = true; draw(); });
  on(el, '[data-act=cancel]', 'click', () => { editing = false; draw(); });
  on(el, '#profile', 'submit', (e, form) => {
    e.preventDefault();
    submitWith(form, async () => {
      await api(`/api/requests/${ctx.id}/profile`, { method: 'PUT', body: values(form) });
      toast('Saved');
      await ctx.reload();
    });
  });
  draw();
}

// ---------------------------------------------------------------- Documents

function documents(el, ctx) {
  const draw = () => {
    const v = ctx.view;
    const s = stage(v, 'Documents');
    const canUpload = (d) => s.status !== 'Done' && d.item?.status !== 'Accepted';
    const status = (d) => {
      if (!d.item) return html`<span class="badge">Not sent</span>`;
      return { Received: html`<span class="badge team">Sent</span>`, Accepted: html`<span class="badge ok">Accepted</span>`, Returned: html`<span class="badge warn">New copy needed</span>` }[d.item.status];
    };
    mount(el, html`${head(s)}
      ${returnedNote(s)}
      ${s.status === 'WaitingOnTeam' ? callout('info', html`<p>All sent and under review. Your developers can keep working meanwhile.</p>`) : ''}
      ${s.status === 'Done' ? callout('ok', html`<p>Your documents are accepted.</p>`) : ''}
      <div class="card">
        ${v.documents.map((d) => html`
          <div class="doc">
            <div>
              <b>${d.label}</b> ${status(d)}
              <div class="hint">${d.help}</div>
              ${d.item ? html`<div class="file">${d.item.fileName}, ${fileSize(d.item.size)}, sent ${fmtDateTime(d.item.uploadedAt)}${d.item.uploadedBy ? ` by ${d.item.uploadedBy}` : ''}. Stored encrypted.</div>` : ''}
              ${d.item?.status === 'Returned' && d.item.note ? html`<p class="error-text">${d.item.note}</p>` : ''}
            </div>
            <div>${canUpload(d) ? html`
              <label class="button secondary">${d.item ? 'Replace' : 'Upload'}
                <input type="file" class="sr-only" data-kind="${d.kind}" accept=".pdf,.png,.jpg,.jpeg,application/pdf,image/png,image/jpeg">
              </label>` : ''}</div>
          </div>`)}
      </div>
      <p class="hint">PDF, PNG or JPG, up to 10 MB.</p>`);
  };
  on(el, 'input[type=file][data-kind]', 'change', async (e, input) => {
    const file = input.files[0];
    if (!file) return;
    const label = input.closest('label');
    label.setAttribute('aria-busy', 'true');
    const form = new FormData();
    form.append('kind', input.dataset.kind);
    form.append('file', file);
    try {
      await api(`/api/requests/${ctx.id}/documents`, { method: 'POST', form });
      toast(`Sent ${file.name}`);
      await ctx.reload();
    } catch (err) {
      label.removeAttribute('aria-busy');
      toast(err.message);
    }
  });
  draw();
}

// ---------------------------------------------------------------- Data access

function dataAccess(el, ctx) {
  let editing = false;
  const m = ctx.meta;
  const labels = (keys, list) => keys.map((k) => list.find((x) => x.key === k)?.label ?? k).join(', ');

  const summary = (v, s) => {
    const da = v.dataAccess;
    const decision = {
      AutoApproved: 'Approved straight away under the standard identity policy.',
      Approved: 'Approved by the onboarding team.',
      NeedsReview: 'A person is reviewing this.',
      Returned: 'Sent back for changes.',
    }[da.decision] ?? '';
    return html`
      <div class="card">
        <dl class="kv">
          <dt>Details</dt><dd>${labels(da.claims, m.claims)}</dd>
          <dt>Sign-in</dt><dd>${labels(da.authMethods, m.authMethods)}</dd>
          <dt>Why</dt><dd>${da.purpose}</dd>
          <dt>Status</dt><dd>${decision}</dd>
        </dl>
        ${s.status === 'WaitingOnTeam' && da.reasons.length ? html`<p class="hint">Why a person reviews this: ${da.reasons.join(' ')}</p>` : ''}
        ${da.note ? html`<p class="hint">Note from the onboarding team: ${da.note}</p>` : ''}
        <div class="actions"><button type="button" class="secondary" data-act="edit">Change</button></div>
      </div>`;
  };

  const form = (v) => {
    const da = v.dataAccess;
    const claims = da.claims.length ? da.claims : ['name', 'birthdate', 'gender', 'phone_number'];
    const methods = da.authMethods.length ? da.authMethods : ['otp'];
    const box = (name, item, checked) => html`
      <label class="choice"><input type="checkbox" name="${name}" value="${item.key}" ${checked ? html`checked` : ''}>
        <span><b>${item.label} ${item.sensitive ? html`<span class="badge warn">Needs review</span>` : ''}</b>${item.description ? html`<small>${item.description}</small>` : ''}</span></label>`;
    return html`
      <form id="da" class="card" novalidate>
        <fieldset><legend>Details you’ll receive</legend>${m.claims.map((c) => box('claims', c, claims.includes(c.key)))}</fieldset>
        <fieldset><legend>How people sign in</legend>${m.authMethods.map((a) => box('authMethods', a, methods.includes(a.key)))}</fieldset>
        <div class="field">
          <label for="da-purpose">Why do you need these details?</label>
          <span class="hint">One or two sentences.</span>
          <textarea id="da-purpose" name="purpose">${da.purpose}</textarea>
        </div>
        <div id="da-preview" class="preview" aria-live="polite"></div>
        <div class="actions">
          <button type="submit" class="primary">${da.decision === 'None' ? 'Send' : 'Send changes'}</button>
          ${editing ? html`<button type="button" class="secondary" data-act="cancel">Cancel</button>` : ''}
        </div>
      </form>`;
  };

  const preview = debounce(async () => {
    const f = $('#da', el);
    const box = $('#da-preview', el);
    if (!f || !box) return;
    try {
      const p = await api(`/api/requests/${ctx.id}/data-access/preview`, { method: 'POST', body: values(f) });
      mount(box, p.autoApproved
        ? callout('ok', html`<p>Approved straight away under the standard policy.</p>`)
        : callout('warn', html`<p><b>A person will review this.</b></p><ul>${p.reasons.map((r) => html`<li>${r}</li>`)}</ul>`));
    } catch { /* the preview is a nicety; the real check happens on send */ }
  }, 200);

  const draw = () => {
    const v = ctx.view;
    const s = stage(v, 'DataAccess');
    const showForm = editing || s.status === 'InProgress' || s.status === 'Returned';
    mount(el, html`${head(s)}
      ${returnedNote(s)}
      ${s.status === 'Done' && !editing ? callout('ok', html`<p>Approved.</p>`) : ''}
      ${s.status === 'WaitingOnTeam' && !editing ? callout('info', html`<p>Sent for review. You can keep testing meanwhile.</p>`) : ''}
      ${showForm ? form(v) : summary(v, s)}`);
    if (showForm) preview();
  };

  on(el, '#da', 'change', preview);
  on(el, '[data-act=edit]', 'click', () => { editing = true; draw(); });
  on(el, '[data-act=cancel]', 'click', () => { editing = false; draw(); });
  on(el, '#da', 'submit', (e, f) => {
    e.preventDefault();
    submitWith(f, async () => {
      await api(`/api/requests/${ctx.id}/data-access`, { method: 'PUT', body: values(f) });
      editing = false;
      toast('Sent');
      await ctx.reload();
    });
  });
  draw();
}

// ---------------------------------------------------------------- Keys

function keys(el, ctx) {
  let mode = null;        // 'create' | 'existing'
  let generated = null;   // { privateJwk, publicJwk, privatePem } until it's used
  let replacing = false;

  const summary = (v) => {
    const k = v.keys;
    return html`
      ${callout('ok', html`<p>Your signing key is set up. Your private key stays with you.</p>`)}
      <div class="card">
        <dl class="kv">
          <dt>Key ID</dt><dd>${copyLine(k.kid, 'key ID')}</dd>
          <dt>Type</dt><dd>${keyBits(k.publicJwk)}-bit RSA, signs with RS256</dd>
          <dt>Added</dt><dd>${fmtDateTime(k.submittedAt)}</dd>
          ${k.certificateSubject ? html`<dt>Certificate</dt><dd>${k.certificateSubject}, valid until ${fmtDateTime(k.certificateNotAfter)}</dd>` : ''}
        </dl>
        <p class="hint">Key exposed? Replace it here.</p>
        <div class="actions">
          <a class="button primary" href="#/r/${ctx.id}/AppSetup">Next: register your test app</a>
          <button type="button" class="secondary" data-act="replace">Replace key</button>
        </div>
      </div>`;
  };

  const createBox = () => (!generated
    ? html`
      <p>Your browser makes the key pair. Only the public key is sent.</p>
      <div class="actions"><button type="button" class="primary" data-act="generate">Create my keys</button></div>`
    : html`
      ${callout('warn', html`<p><b>Save your private key now.</b> It’s shown once. Keep it in a secret store, not in code.</p>`)}
      <div class="actions">
        <button type="button" class="secondary" data-act="dl-jwk">Download private key (JSON)</button>
        <button type="button" class="secondary" data-act="dl-pem">Download private key (PEM)</button>
      </div>
      <p class="keyfacts muted">Key ID: <code>${generated.publicJwk.kid}</code></p>
      <div class="field">
        <label class="choice"><input type="checkbox" id="saved" name="saved" data-single><span>I’ve saved my private key somewhere safe</span></label>
      </div>
      <div class="actions"><button type="button" class="primary" data-act="use-generated">Use this key</button></div>`);

  const existingForm = () => html`
    <form id="existing" novalidate>
      <div class="field">
        <label for="pk">Public key</label>
        <span class="hint">JWK or PEM public key. Never paste a private key.</span>
        <textarea id="pk" name="publicKey" class="mono" spellcheck="false"></textarea>
      </div>
      <div class="field">
        <label for="cert">Certificate (optional)</label>
        <span class="hint">PEM certificate for the same key. Can be used instead of the public key.</span>
        <textarea id="cert" name="certificate" class="mono" spellcheck="false"></textarea>
        <div><label class="button secondary">Choose a certificate file<input type="file" class="sr-only" data-fill="cert" accept=".pem,.crt,.cer,.txt"></label></div>
      </div>
      <details class="more">
        <summary>Check that my private key matches (optional)</summary>
        <p class="hint">Runs in your browser only. Nothing is uploaded.</p>
        <div class="field">
          <label for="priv">Private key</label>
          <textarea id="priv" class="mono" spellcheck="false" autocomplete="off"></textarea>
          <div><label class="button secondary">Choose a key file<input type="file" class="sr-only" data-fill="priv" accept=".pem,.json,.key,.txt"></label></div>
        </div>
        <button type="button" class="secondary" data-act="check">Check</button>
        <div id="check-result" aria-live="polite"></div>
      </details>
      <div class="actions"><button type="submit" class="primary">Use this key</button></div>
    </form>`;

  const draw = () => {
    const v = ctx.view;
    const s = stage(v, 'Keys');
    if (s.status === 'Done' && !replacing) {
      mount(el, html`${head(s)}${summary(v)}`);
      return;
    }
    mount(el, html`${head(s)}
      <div class="card keybox">
        <fieldset>
          <legend>How would you like to set up your key?</legend>
          <label class="choice"><input type="radio" name="mode" value="create" ${mode === 'create' ? html`checked` : ''}>
            <span><b>Create keys here</b><small>Recommended. Takes a few seconds, and the private key never leaves this computer.</small></span></label>
          <label class="choice"><input type="radio" name="mode" value="existing" ${mode === 'existing' ? html`checked` : ''}>
            <span><b>I already have a key</b><small>Paste your public key or add your certificate.</small></span></label>
        </fieldset>
        ${mode === 'create' ? createBox() : mode === 'existing' ? existingForm() : ''}
        ${replacing ? html`<div class="actions"><button type="button" class="quiet" data-act="cancel-replace">Keep my current key</button></div>` : ''}
      </div>`);
  };

  const useKey = async (body) => {
    await api(`/api/requests/${ctx.id}/keys`, { method: 'PUT', body });
    generated = null;
    replacing = false;
    mode = null;
    toast('Key saved');
    await ctx.reload();
  };

  on(el, 'input[name=mode]', 'change', (e, input) => { mode = input.value; draw(); });
  on(el, '[data-act=replace]', 'click', () => { replacing = true; mode = null; draw(); });
  on(el, '[data-act=cancel-replace]', 'click', () => { replacing = false; generated = null; draw(); });
  on(el, '[data-act=generate]', 'click', (e, btn) => withBusy(btn, async () => {
    try { generated = await createKeyPair('sig'); draw(); } catch (err) { toast(err.message); }
  }));
  on(el, '[data-act=dl-jwk]', 'click', () => download('private-key.json', JSON.stringify(generated.privateJwk, null, 2)));
  on(el, '[data-act=dl-pem]', 'click', () => download('private-key.pem', generated.privatePem, 'application/x-pem-file'));
  on(el, '[data-act=use-generated]', 'click', (e, btn) => withBusy(btn, async () => {
    const box = el.querySelector('.keybox');
    clearErrors(box);
    if (!$('#saved', el).checked) {
      showError(box, { field: 'saved', message: 'Please save your private key first. You won’t be able to download it again.' });
      return;
    }
    try { await useKey({ publicKey: JSON.stringify(generated.publicJwk) }); } catch (err) { showError(box, err); }
  }));
  on(el, 'input[type=file][data-fill]', 'change', async (e, input) => {
    const file = input.files[0];
    if (!file) return;
    try { $(`#${input.dataset.fill}`, el).value = (await readFile(file)).trim(); } catch (err) { toast(err.message); }
  });
  on(el, '[data-act=check]', 'click', async () => {
    const out = $('#check-result', el);
    try {
      const priv = await publicKeyOf($('#priv', el).value);
      if (!priv.isPrivate) throw new Error('That’s a public key. Paste your private key to check it.');
      const results = [];
      for (const [id, label] of [['pk', 'public key'], ['cert', 'certificate']]) {
        const text = $(`#${id}`, el).value.trim();
        if (!text) continue;
        results.push({ label, match: samePublicKey(priv, await publicKeyOf(text)) });
      }
      const ok = results.every((r) => r.match);
      mount(out, results.length
        ? callout(ok ? 'ok' : 'bad', html`<ul>${results.map((r) => (r.match
          ? html`<li>Matches your ${r.label}.</li>`
          : html`<li><b>Doesn’t match your ${r.label}.</b> They come from different key pairs.</li>`))}</ul>`)
        : callout('info', html`<p>Private key reads fine. Add the public key above to compare.</p>`));
    } catch (err) {
      mount(out, callout('bad', html`<p>${err.message}</p>`));
    }
  });
  on(el, '#existing', 'submit', (e, form) => {
    e.preventDefault();
    submitWith(form, () => useKey({ publicKey: form.publicKey.value, certificate: form.certificate.value }));
  });
  draw();
}

// ---------------------------------------------------------------- Test app

function app(el, ctx) {
  let editing = false;
  let encKey = null;
  const placeholder = 'https://your-app.example/fayda/callback';

  const draw = () => {
    const v = ctx.view;
    const s = stage(v, 'AppSetup');
    const a = v.app;
    if (s.status === 'Locked') {
      mount(el, html`${head(s)}
        ${callout('info', html`<p>Set up your keys first.</p>`)}
        <a class="button secondary" href="#/r/${ctx.id}/Keys">Set up your keys</a>`);
      return;
    }
    if (s.status === 'Done' && !editing) {
      mount(el, html`${head(s)}
        ${callout('ok', html`<p>Your test app is registered.</p>`)}
        <div class="card">
          <dl class="kv">
            <dt>Client ID</dt><dd>${copyLine(a.clientId, 'client ID')}</dd>
            <dt>App name</dt><dd>${a.appName}</dd>
            <dt>Return addresses</dt><dd>${a.redirectUris.map((u) => html`<div><code>${u}</code></div>`)}</dd>
            <dt>Encrypted details</dt><dd>${a.encryption ? 'Yes' : 'No'}</dd>
          </dl>
          <div class="actions">
            <a class="button primary" href="#/r/${ctx.id}/Testing">Next: test your connection</a>
            <button type="button" class="secondary" data-act="edit">Change settings</button>
          </div>
        </div>`);
      return;
    }
    const uris = a.redirectUris.length ? a.redirectUris : [''];
    const encValue = encKey ? JSON.stringify(encKey.publicJwk) : a.encryptionPublicJwk ? JSON.stringify(a.encryptionPublicJwk) : '';
    mount(el, html`${head(s)}
      <form id="app-form" class="card" novalidate>
        <div class="field">
          <label for="app-name">App name</label>
          <span class="hint">People see this name when they sign in.</span>
          <input id="app-name" name="appName" type="text" value="${a.appName || `${v.profile.name} (test)`}">
        </div>
        <fieldset class="field" id="uris">
          <legend>Return addresses</legend>
          <span class="hint">Where people return after signing in. Must match exactly; http://localhost is fine for testing.</span>
          ${uris.map((u) => uriRow('redirectUris', u, placeholder))}
          <button type="button" class="quiet" data-act="add-uri">Add another address</button>
        </fieldset>
        <details class="more" ${encValue ? html`open` : ''}>
          <summary>Encrypt user details (optional)</summary>
          <p class="hint">Optional: Fayda encrypts the details with this key.</p>
          <div class="field">
            <label for="enc">Encryption public key</label>
            <textarea id="enc" name="encryptionPublicKey" class="mono" spellcheck="false">${encValue}</textarea>
          </div>
          <div id="enc-save">${encKey ? encSave() : html`<button type="button" class="secondary" data-act="gen-enc">Create an encryption key here</button>`}</div>
        </details>
        <div class="actions">
          <button type="submit" class="primary">${a.clientId ? 'Save changes' : 'Register app'}</button>
          ${editing ? html`<button type="button" class="secondary" data-act="cancel">Cancel</button>` : ''}
        </div>
      </form>`);
  };

  const encSave = () => html`${callout('warn', html`<p><b>Save the encryption private key now.</b> You need it to read encrypted details.</p>`)}
    <button type="button" class="secondary" data-act="dl-enc">Download encryption private key</button>`;

  bindUriList(el, 'add-uri', 'redirectUris', placeholder);
  on(el, '[data-act=edit]', 'click', () => { editing = true; draw(); });
  on(el, '[data-act=cancel]', 'click', () => { editing = false; encKey = null; draw(); });
  on(el, '[data-act=gen-enc]', 'click', (e, btn) => withBusy(btn, async () => {
    try {
      encKey = await createKeyPair('enc');
      $('#enc', el).value = JSON.stringify(encKey.publicJwk);
      mount($('#enc-save', el), encSave());
    } catch (err) { toast(err.message); }
  }));
  on(el, '[data-act=dl-enc]', 'click', () => download('encryption-private-key.json', JSON.stringify(encKey.privateJwk, null, 2)));
  on(el, '#app-form', 'submit', (e, form) => {
    e.preventDefault();
    submitWith(form, async () => {
      const body = values(form);
      await api(`/api/requests/${ctx.id}/app`, { method: 'PUT', body: { ...body, encryptionPublicKey: body.encryptionPublicKey || null } });
      editing = false;
      encKey = null;
      toast('Test app registered');
      await ctx.reload();
    });
  });
  draw();
}

// ---------------------------------------------------------------- Connection test

const STEP_LABELS = {
  authorize: 'Your app sends someone to sign in',
  signin: 'A test person signs in and agrees to share',
  token: 'Your server swaps the code for tokens',
  userinfo: 'Your server fetches the person’s details',
};

function testing(el, ctx) {
  let tab = STACKS.some((x) => x.key === ctx.view.profile.stack) ? ctx.view.profile.stack : 'other';
  let env = 'test'; // the test service, or a real Fayda environment the administrators have offered
  let lastSeen = '';

  const faydaEnvs = (v) => v.fayda?.environments ?? [];
  const target = (v) => faydaEnvs(v).find((e) => e.id === env) ?? null;
  const faydaClientId = (v, e) => v.fayda?.credentials?.[e.id]?.clientId ?? null;
  const conn = (v) => {
    const e = target(v);
    return {
      authority: e ? e.issuer : authority(),
      clientId: e ? faydaClientId(v, e) ?? 'YOUR-FAYDA-CLIENT-ID' : v.app.clientId,
      redirectUri: (e?.id === 'production' && v.goLive.productionRedirectUris[0]) || v.app.redirectUris[0],
      claims: v.dataAccess.claims.length ? v.dataAccess.claims : ['name', 'birthdate', 'gender', 'phone_number'],
      acrs: (v.dataAccess.authMethods.length ? v.dataAccess.authMethods : ['otp'])
        .map((k) => ctx.meta.authMethods.find((a) => a.key === k)?.acr).filter(Boolean),
    };
  };

  const stateIcon = (state) => ({
    passed: html`<span class="icon done" aria-hidden="true">✓</span>`,
    failed: html`<span class="icon fail" aria-hidden="true">✕</span>`,
  }[state] ?? html`<span class="icon" aria-hidden="true"></span>`);

  const checks = (v) => {
    const s = stage(v, 'Testing');
    return html`
      ${s.status === 'Done'
        ? callout('ok', html`<p><b>Your connection works.</b> A full sign-in completed.</p>`)
        : callout('info', html`<p>Run one full sign-in from your app. This updates live.</p>`)}
      <ol class="checks">
        ${v.connection.steps.map((st) => html`
          <li class="${st.state}">
            ${stateIcon(st.state)}
            <div>
              <b>${STEP_LABELS[st.step]}</b> <span class="sr-only">${st.state}</span>
              <div class="small muted">${st.message || (st.state === 'waiting' ? 'Waiting…' : '')}</div>
              ${st.fix ? html`<div class="fix"><b>How to fix it:</b> ${st.fix}</div>` : ''}
            </div>
          </li>`)}
      </ol>`;
  };

  const events = (v) => (v.connection.events.length
    ? html`<ul class="events">${v.connection.events.slice(0, 15).map((e) => html`
        <li><time datetime="${e.at}">${fmtTime(e.at)}</time>
          <span>${e.ok ? '' : html`<span class="badge bad">${e.code || 'failed'}</span> `}${e.message}</span></li>`)}</ul>`
    : html`<p class="muted small">Nothing yet.</p>`);

  const drawCode = () => {
    const c = conn(ctx.view);
    const st = STACKS.find((x) => x.key === tab);
    const code = snippet(tab, c);
    mount($('#code', el), html`
      <pre><code>${code}</code></pre>
      <div class="actions">
        <button type="button" class="secondary" data-copy="${code}">Copy code</button>
        ${st.file ? html`<a class="button secondary" href="${st.file}" download>${st.fileLabel}</a>` : ''}
      </div>`);
  };

  const draw = () => {
    const v = ctx.view;
    const s = stage(v, 'Testing');
    if (s.status === 'Locked') {
      mount(el, html`${head(s)}
        ${callout('info', html`<p>Register your test app first. Then you can run a test sign-in.</p>`)}
        <a class="button secondary" href="#/r/${ctx.id}/AppSetup">Register your test app</a>`);
      return;
    }
    if (env !== 'test' && !target(v)) env = 'test';
    const c = conn(v);
    const e = target(v);
    lastSeen = JSON.stringify(v.connection);
    const envTabs = faydaEnvs(v).length ? html`
      <div class="tabs" role="tablist" aria-label="Where you connect">
        <button type="button" role="tab" aria-selected="${env === 'test'}" data-env="test">Test service</button>
        ${faydaEnvs(v).map((x) => html`<button type="button" role="tab" aria-selected="${env === x.id}" data-env="${x.id}">${x.name}</button>`)}
      </div>` : '';
    const codeCard = html`
      <div class="card">
        <h3>Code for your app</h3>
        <div class="tabs" role="tablist" aria-label="Language">
          ${STACKS.map((st) => html`<button type="button" role="tab" aria-selected="${st.key === tab}" data-tab="${st.key}">${st.label}</button>`)}
        </div>
        <div id="code"></div>
      </div>`;
    if (e) {
      const id = faydaClientId(v, e);
      const ep = e.endpoints ?? {};
      mount(el, html`${head(s)}
        ${envTabs}
        ${callout('info', html`<p><b>Real Fayda service:</b> real people, real data. Same signing key; only the authority and client ID change.</p>`)}
        ${id ? '' : callout('warn', html`<p><b>Waiting for your ${e.name} client ID.</b> The onboarding team adds it here.</p>`)}
        <div class="card">
          <h3>Your ${e.name} details</h3>
          <dl class="kv">
            <dt>Authority</dt><dd>${copyLine(c.authority, 'authority')}</dd>
            <dt>Discovery</dt><dd>${copyLine(ep.discovery ?? `${c.authority}/.well-known/openid-configuration`, 'discovery address')}</dd>
            <dt>Client ID</dt><dd>${id ? copyLine(id, 'client ID') : html`<span class="muted">Not issued yet</span>`}</dd>
            <dt>Return address</dt><dd>${copyLine(c.redirectUri, 'return address')}</dd>
            <dt>Sign-in</dt><dd><code>${c.acrs.join(' ')}</code></dd>
            <dt>Details</dt><dd>${c.claims.join(', ')}</dd>
          </dl>
          ${e.id === 'production' && !v.goLive.productionRedirectUris.length ? html`<p class="hint">Add your production return addresses in the go-live step.</p>` : ''}
          <div class="actions"><button type="button" class="secondary" data-act="settings">Download settings file</button></div>
        </div>
        ${codeCard}`);
      drawCode();
      return;
    }
    mount(el, html`${head(s)}
      ${envTabs}
      <div id="checks">${checks(v)}</div>
      <div class="card">
        <h3>Your connection details</h3>
        <dl class="kv">
          <dt>Authority</dt><dd>${copyLine(c.authority, 'authority')}</dd>
          <dt>Discovery</dt><dd>${copyLine(`${c.authority}/.well-known/openid-configuration`, 'discovery address')}</dd>
          <dt>Client ID</dt><dd>${copyLine(c.clientId, 'client ID')}</dd>
          <dt>Return address</dt><dd>${v.app.redirectUris.map((u) => html`<div>${copyLine(u, 'return address')}</div>`)}</dd>
          <dt>Sign-in</dt><dd><code>${c.acrs.join(' ')}</code></dd>
          <dt>Details</dt><dd>${c.claims.join(', ')}</dd>
        </dl>
        <div class="actions"><button type="button" class="secondary" data-act="settings">Download settings file</button></div>
      </div>
      ${codeCard}
      <div class="card">
        <h3>Test people</h3>
        <p class="hint">Made-up people. The one-time code is always <b>${ctx.meta.testOtp}</b>.</p>
        <div class="table-wrap"><table>
          <thead><tr><th>Name</th><th>Test ID</th><th><span class="sr-only">Notes</span></th></tr></thead>
          <tbody>${ctx.meta.testPeople.map((p) => html`<tr><td>${p.name}</td><td class="nowrap">${p.displayId}</td><td class="muted small">${p.failsSignIn ? 'Sign-in always fails, for testing errors' : ''}</td></tr>`)}</tbody>
        </table></div>
      </div>
      <div class="card"><h3>Recent activity</h3><div id="events">${events(v)}</div></div>`);
    drawCode();
  };

  on(el, '[data-tab]', 'click', (e, btn) => {
    tab = btn.dataset.tab;
    el.querySelectorAll('[data-tab]').forEach((b) => b.setAttribute('aria-selected', String(b === btn)));
    drawCode();
  });
  on(el, '[data-env]', 'click', (e, btn) => { env = btn.dataset.env; draw(); el.querySelector(`[data-env="${env}"]`)?.focus(); });
  on(el, '[data-act=settings]', 'click', () => download(env === 'test' ? 'readylink-settings.json' : `fayda-${env}-settings.json`, settings(conn(ctx.view))));
  draw();

  // Watch the test service's reports while this step is open.
  const timer = setInterval(async () => {
    if (document.hidden || stage(ctx.view, 'Testing').status === 'Locked') return;
    try {
      const before = stage(ctx.view, 'Testing').status;
      const v = await ctx.fetch();
      if (stage(v, 'Testing').status !== before) { await ctx.reload(); return; }
      const seen = JSON.stringify(v.connection);
      if (seen !== lastSeen && $('#checks', el)) {
        lastSeen = seen;
        mount($('#checks', el), checks(v));
        mount($('#events', el), events(v));
      }
    } catch { /* try again on the next tick */ }
  }, 2500);
  return () => clearInterval(timer);
}

// ---------------------------------------------------------------- Go-live review

function goLive(el, ctx) {
  const placeholder = 'https://app.your-bank.example/fayda/callback';
  const draw = () => {
    const v = ctx.view;
    const s = stage(v, 'GoLive');
    const g = v.goLive;
    const sent = () => html`
      <div class="card"><dl class="kv">
        <dt>Asked</dt><dd>${fmtDateTime(g.requestedAt)}</dd>
        <dt>Security contact</dt><dd>${g.securityContactEmail}</dd>
        <dt>Production addresses</dt><dd>${g.productionRedirectUris.map((u) => html`<div><code>${u}</code></div>`)}</dd>
      </dl></div>`;

    if (s.status === 'Locked') {
      const reqs = [['Documents', 'Your documents are accepted'], ['DataAccess', 'Your data request is approved'], ['Testing', 'Your connection test has passed']];
      mount(el, html`${head(s)}
        <div class="card">
          <p>You can ask for the review when these are done:</p>
          <ul class="checks">
            ${reqs.map(([k, label]) => {
              const done = stage(v, k).status === 'Done';
              return html`<li class="${done ? 'passed' : ''}">${done ? html`<span class="icon done" aria-hidden="true">✓</span>` : html`<span class="icon" aria-hidden="true"></span>`}
                <div>${done ? label : html`<a href="#/r/${ctx.id}/${k}">${label}</a>`}<span class="sr-only">${done ? 'done' : 'not yet'}</span></div></li>`;
            })}
          </ul>
        </div>`);
      return;
    }
    if (s.status === 'WaitingOnTeam') {
      mount(el, html`${head(s)}${callout('info', html`<p>With the onboarding team. Their decision appears here.</p>`)}${sent()}`);
      return;
    }
    if (s.status === 'Done') {
      mount(el, html`${head(s)}${callout('ok', html`<p><b>Approved.</b> You’re live.</p>`)}${sent()}`);
      return;
    }
    const uris = g.productionRedirectUris.length ? g.productionRedirectUris : [''];
    mount(el, html`${head(s)}
      ${returnedNote(s)}
      ${s.status === 'InProgress' ? callout('ok', html`<p>Both tracks are done. Add your production addresses, then ask for the review.</p>`) : ''}
      <form id="golive" class="card" novalidate>
        <div class="field">
          <label for="sec">Security contact email</label>
          <span class="hint">For security issues.</span>
          <input id="sec" name="securityContactEmail" type="email" value="${g.securityContactEmail || v.profile.techContactEmail}">
        </div>
        <fieldset class="field" id="puris">
          <legend>Production return addresses</legend>
          <span class="hint">https only.</span>
          ${uris.map((u) => uriRow('productionRedirectUris', u, placeholder))}
          <button type="button" class="quiet" data-act="add-puri">Add another address</button>
        </fieldset>
        <fieldset class="field">
          <legend>Please confirm</legend>
          <label class="choice"><input type="checkbox" name="c1" data-single><span>We ask only for the details our service needs.</span></label>
          <label class="choice"><input type="checkbox" name="c2" data-single><span>Our private key is kept in a secret store, not in our code.</span></label>
          <label class="choice"><input type="checkbox" name="c3" data-single><span>We check the state, nonce and token signatures on every sign-in.</span></label>
        </fieldset>
        <div class="actions"><button type="submit" class="primary">Ask for the go-live review</button></div>
      </form>`);
  };
  bindUriList(el, 'add-puri', 'productionRedirectUris', placeholder);
  on(el, '#golive', 'submit', (e, form) => {
    e.preventDefault();
    const body = values(form);
    if (!(body.c1 && body.c2 && body.c3)) {
      showError(form, { field: 'c1', message: 'Please confirm all three points.' });
      return;
    }
    submitWith(form, async () => {
      await api(`/api/requests/${ctx.id}/go-live`, {
        method: 'POST',
        body: { securityContactEmail: body.securityContactEmail, productionRedirectUris: body.productionRedirectUris },
      });
      toast('Sent for review');
      await ctx.reload();
    });
  });
  draw();
}

// ---------------------------------------------------------------- Live

function live(el, ctx) {
  const v = ctx.view;
  const s = stage(v, 'Live');
  if (!v.liveAt) {
    mount(el, html`${head(s)}
      ${callout('info', html`<p>Not live yet. Production access opens after the go-live review.</p>`)}
      <a class="button secondary" href="#/r/${ctx.id}/GoLive">Go to the go-live review</a>`);
    return;
  }
  const days = (new Date(v.liveAt) - new Date(v.createdAt)) / 86400000;
  const prod = (v.fayda?.environments ?? []).find((e) => e.id === 'production');
  const prodId = v.fayda?.credentials?.production?.clientId;
  mount(el, html`${head(s)}
    ${callout('ok', html`<p><b>You’re live.</b> Production access was switched on ${fmtDateTime(v.liveAt)}.</p>`)}
    <div class="card"><dl class="kv">
      <dt>Started</dt><dd>${fmtDateTime(v.createdAt)}</dd>
      <dt>Live</dt><dd>${fmtDateTime(v.liveAt)}</dd>
      <dt>Time to connect</dt><dd>${duration(days)} (about ${ctx.meta.baselineDays} days is typical today)</dd>
      <dt>Production addresses</dt><dd>${v.goLive.productionRedirectUris.map((u) => html`<div><code>${u}</code></div>`)}</dd>
      <dt>Security contact</dt><dd>${v.goLive.securityContactEmail}</dd>
    </dl></div>
    ${prod ? html`
      <div class="card">
        <h3>Your production connection</h3>
        <dl class="kv">
          <dt>Authority</dt><dd>${copyLine(prod.issuer, 'authority')}</dd>
          <dt>Client ID</dt><dd>${prodId ? copyLine(prodId, 'client ID') : html`<span class="muted">Not issued yet. The onboarding team adds it once Fayda registers your app.</span>`}</dd>
        </dl>
        <p class="hint">The code and settings file are on the <a href="#/r/${ctx.id}/Testing">testing step</a>, under ${prod.name}.</p>
      </div>` : ''}`);
}
