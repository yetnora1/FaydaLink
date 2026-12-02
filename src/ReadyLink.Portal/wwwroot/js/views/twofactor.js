// Two-step sign-in screens: entering a code, setting up an authenticator app, and saving recovery codes.
import { api } from '../api.js';
import { $, html, raw, mount, on, toast, copy, download, showError, clearErrors, withBusy } from '../ui.js';

let qrLibrary;
/** The QR code library (MIT, served from this site) is loaded only when someone sets up an authenticator. */
function loadQr() {
  qrLibrary ??= new Promise((resolve, reject) => {
    if (window.qrcode) { resolve(window.qrcode); return; }
    const s = document.createElement('script');
    s.src = '/vendor/qrcode-generator-1.4.4.js';
    s.onload = () => resolve(window.qrcode);
    s.onerror = () => reject(new Error('QR library unavailable'));
    document.head.append(s);
  });
  return qrLibrary;
}

async function qrSvg(text) {
  try {
    const qrcode = await loadQr();
    const qr = qrcode(0, 'M');
    qr.addData(text);
    qr.make();
    return qr.createSvgTag({ cellSize: 4, margin: 2, scalable: true });
  } catch {
    return null; // the key below still works without the picture
  }
}

/** Each screen gets its own box, so handlers from an earlier screen don't pile up. */
function freshBox(el) {
  const box = document.createElement('div');
  el.replaceChildren(box);
  return box;
}

/** The second step of sign-in: a code from the authenticator app, or a recovery code. */
export function renderVerify(el, { onDone, onRestart }) {
  const box = freshBox(el);
  let recovery = false;
  const draw = () => {
    mount(box, html`
      <p class="eyebrow">Two-step sign-in</p>
      <h2 tabindex="-1">${recovery ? 'Use a recovery code' : 'Enter your sign-in code'}</h2>
      <p class="muted">${recovery
        ? 'Each recovery code works once.'
        : 'Type the 6-digit code from your authenticator app.'}</p>
      <form id="verify" class="card" novalidate>
        <div class="field">
          <label for="v-code">${recovery ? 'Recovery code' : 'Code'}</label>
          ${recovery
            ? html`<input id="v-code" name="code" class="code-input" type="text" autocomplete="off" maxlength="11" placeholder="xxxxx-xxxxx" spellcheck="false">`
            : html`<input id="v-code" name="code" class="code-input" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="7" placeholder="123456" spellcheck="false">`}
        </div>
        <button type="submit" class="primary full">Sign in</button>
        <p class="hint center"><button type="button" class="quiet" data-act="toggle">${recovery ? 'Use a code from my app instead' : 'Lost your phone? Use a recovery code'}</button></p>
      </form>
      <p class="center small"><button type="button" class="quiet" data-act="restart">Start again</button></p>`);
    $('#v-code', box).focus();
  };
  on(box, '[data-act=toggle]', 'click', () => { recovery = !recovery; draw(); });
  on(box, '[data-act=restart]', 'click', () => onRestart());
  on(box, '#verify', 'submit', (e, form) => {
    e.preventDefault();
    withBusy(form.querySelector('[type=submit]'), async () => {
      clearErrors(form);
      try {
        await onDone(await api('/api/auth/2fa/verify', { method: 'POST', body: { code: form.code.value } }));
      } catch (err) {
        if (err.status === 401) { toast(err.message); onRestart(); } else showError(form, err);
      }
    });
  });
  draw();
}

/** Setting up an authenticator app: scan or type the key, confirm with a code, then save the recovery codes. */
export async function renderSetup(el, setup, { confirmPath, intro, onDone, onCancel, onRestart }) {
  const box = freshBox(el);
  const svg = await qrSvg(setup.uri);
  mount(box, html`
    <p class="eyebrow">Two-step sign-in</p>
    <h2 tabindex="-1">Set up your authenticator app</h2>
    <p class="muted">${intro}</p>
    <form id="setup" class="card" novalidate>
      <ol class="setup-steps">
        <li><b>Open an authenticator app</b> (Google or Microsoft Authenticator, Authy) and add an account.</li>
        <li><b>Scan this code</b>, or type the key below.
          ${svg ? html`<div class="qr" role="img" aria-label="QR code for adding ReadyLink to your authenticator app">${raw(svg)}</div>` : ''}
          <span class="copyline"><code class="key">${setup.key}</code><button type="button" class="secondary copy" data-copy="${setup.key.replace(/ /g, '')}">Copy key</button></span>
          <p class="small"><a href="${setup.uri}">Using this phone? Open it in your authenticator app</a></p></li>
        <li><b>Type the 6-digit code</b> the app now shows for ReadyLink.
          <div class="field">
            <label for="s-code" class="sr-only">Code</label>
            <input id="s-code" name="code" class="code-input" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="7" placeholder="123456" spellcheck="false">
          </div></li>
      </ol>
      <button type="submit" class="primary full">Turn on two-step sign-in</button>
      ${onCancel ? html`<p class="center"><button type="button" class="quiet" data-act="cancel">Cancel</button></p>` : ''}
    </form>`);

  on(box, '[data-copy]', 'click', (e, b) => copy(b.dataset.copy, b));
  on(box, '[data-act=cancel]', 'click', () => onCancel?.());
  on(box, '#setup', 'submit', (e, form) => {
    e.preventDefault();
    withBusy(form.querySelector('[type=submit]'), async () => {
      clearErrors(form);
      try {
        const result = await api(confirmPath, { method: 'POST', body: { code: form.code.value } });
        renderRecoveryCodes(el, result.recoveryCodes, () => onDone(result));
      } catch (err) {
        if (err.status === 401 && onRestart) { toast(err.message); onRestart(); } else showError(form, err);
      }
    });
  });
  $('h2', box).focus();
}

/** Shows recovery codes once, and asks the person to confirm they've saved them. */
export function renderRecoveryCodes(el, codes, onContinue, { title = 'Save your recovery codes' } = {}) {
  const box = freshBox(el);
  const text = `ReadyLink recovery codes\nEach code works once. Keep them somewhere safe.\n\n${codes.join('\n')}\n`;
  mount(box, html`
    <p class="eyebrow">Two-step sign-in is on</p>
    <h2 tabindex="-1">${title}</h2>
    <p class="muted">Each code signs you in once if you lose your phone. Keep them safe; they won’t be shown again.</p>
    <div class="card" id="codes-card">
      <ol class="recovery">${codes.map((c) => html`<li><code>${c}</code></li>`)}</ol>
      <div class="actions">
        <button type="button" class="secondary" data-act="copy-codes">Copy all</button>
        <button type="button" class="secondary" data-act="download-codes">Download as a text file</button>
      </div>
      <div class="field section">
        <label class="choice"><input type="checkbox" id="codes-saved" name="saved"><span>I’ve saved my recovery codes</span></label>
      </div>
      <button type="button" class="primary full" data-act="continue">Continue</button>
    </div>`);
  on(box, '[data-act=copy-codes]', 'click', (e, b) => copy(text, b));
  on(box, '[data-act=download-codes]', 'click', () => download('readylink-recovery-codes.txt', text, 'text/plain'));
  on(box, '[data-act=continue]', 'click', () => {
    const card = $('#codes-card', box);
    clearErrors(card);
    if (!$('#codes-saved', box).checked) {
      showError(card, { field: 'saved', message: 'Please save your recovery codes first. You won’t see them again.' });
      return;
    }
    onContinue();
  });
  $('h2', box).focus();
}
