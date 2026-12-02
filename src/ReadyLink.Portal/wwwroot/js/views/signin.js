// Sign in, and create an account for an institution (chosen from the NBE register).
import { api, meta } from '../api.js';
import { $, html, mount, on, showError, clearErrors, values, withBusy } from '../ui.js';
import { setMe, homeFor, takeNext, initials } from '../session.js';
import { renderVerify, renderSetup } from './twofactor.js';

export function authSide() {
  return html`
    <aside class="auth-side"><div class="side-inner">
      <h1>Connect your institution to Fayda, step by step</h1>
      <p>Paperwork and technical setup run side by side.</p>
      <ol>
        <li><span class="num">1</span><div><b>Register your institution</b><span>Pick it from the NBE register.</span></div></li>
        <li><span class="num">2</span><div><b>Build and test from day one</b><span>Ready-made connectors and a test sign-in service.</span></div></li>
        <li><span class="num">3</span><div><b>One review, then live</b><span>One check, then production access.</span></div></li>
      </ol>
    </div></aside>`;
}

export function passwordField(id, name, label, autocomplete, hint) {
  return html`
    <div class="field">
      <label for="${id}">${label}</label>
      ${hint ? html`<span class="hint" id="${id}-hint">${hint}</span>` : ''}
      <div class="pw">
        <input id="${id}" name="${name}" type="password" autocomplete="${autocomplete}" ${hint ? html`aria-describedby="${id}-hint"` : ''}>
        <button type="button" data-toggle-pw="${id}" aria-label="Show password">Show</button>
      </div>
    </div>`;
}

export function bindPasswordToggles(el) {
  on(el, '[data-toggle-pw]', 'click', (e, b) => {
    const input = $(`#${b.dataset.togglePw}`, el);
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    b.textContent = show ? 'Hide' : 'Show';
    b.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
  });
}

export async function signedIn(me) {
  setMe(me);
  location.hash = takeNext() || homeFor(me);
}

// ---------------------------------------------------------------- sign in

/** After a correct password (or a new account from an invite): finish, ask for a code, or set up two-step sign-in. */
export function continueSignIn(cardEl, result, restart) {
  if (result.next === 'done') return signedIn(result.me);
  if (result.next === 'verify') {
    renderVerify(cardEl, { onDone: (r) => signedIn(r.me), onRestart: restart });
    return null;
  }
  return renderSetup(cardEl, result.setup, {
    confirmPath: '/api/auth/2fa/setup',
    intro: 'Required for the onboarding team. It takes a minute.',
    onDone: (r) => signedIn(r.me),
    onRestart: restart,
  });
}

const restartSignIn = () => window.dispatchEvent(new HashChangeEvent('hashchange'));

export async function signin(el) {
  document.title = 'Sign in | ReadyLink';
  mount(el, html`
    <div class="auth">
      ${authSide()}
      <div class="auth-main">
        <div class="auth-card" id="auth-card">
          <p class="eyebrow">Welcome back</p>
          <h2 tabindex="-1">Sign in to ReadyLink</h2>
          <p class="muted">For institutions and the onboarding team.</p>
          <form id="signin" class="card" novalidate>
            <div class="field"><label for="si-email">Work email</label><input id="si-email" name="email" type="email" autocomplete="username"></div>
            ${passwordField('si-pw', 'password', 'Password', 'current-password')}
            <button type="submit" class="primary full">Continue</button>
            <p class="hint">Forgot your password? Ask your administrator for a reset link.</p>
          </form>
          <p class="center small">New to ReadyLink? <a href="#/signup">Create an account for your institution</a></p>
        </div>
      </div>
    </div>`);

  const form = $('#signin', el);
  bindPasswordToggles(el);
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    withBusy(form.querySelector('[type=submit]'), async () => {
      clearErrors(form);
      try {
        const result = await api('/api/auth/signin', { method: 'POST', body: values(form) });
        await continueSignIn($('#auth-card', el), result, restartSignIn);
      } catch (err) {
        showError(form, err);
      }
    });
  });
}

// ---------------------------------------------------------------- create an account

export async function signup(el) {
  document.title = 'Create an account | ReadyLink';
  const [m, register] = await Promise.all([meta(), api('/api/register')]);
  const typeLabel = (key) => m.institutionTypes.find((t) => t.key === key)?.label ?? key;
  const counts = Object.fromEntries(register.categories.map((c) => [c.key, register.institutions.filter((i) => i.category === c.key).length]));
  const unlicensedTypes = m.institutionTypes.filter((t) => !m.licensedTypes.includes(t.key));
  const SHORT = { bank: 'Banks', insurer: 'Insurers', microfinance: 'Microfinance', 'capital-goods': 'Capital goods', 'payment-operator': 'Payment operators', 'payment-issuer': 'Payment issuers', 'forex-bureau': 'Forex bureaus' };
  let chosen = null;
  let other = false;
  let category = 'all';
  let query = '';

  mount(el, html`
    <div class="auth">
      ${authSide()}
      <div class="auth-main">
        <div class="auth-card wide">
          <p class="eyebrow">Create an account</p>
          <h2 tabindex="-1">Register your institution</h2>
          <p class="muted">One account per organisation. Already registered? Ask a colleague to invite you.</p>
          <form id="signup" class="card" novalidate>
            <div class="field" id="org-field">
              <span class="label">Your institution</span>
              <div id="org-picker"></div>
              <input type="hidden" name="registerId">
            </div>

            <div class="form-section">
              <h2>About you</h2>
              <div class="field"><label for="su-name">Your full name</label><input id="su-name" name="name" type="text" autocomplete="name"></div>
              <div class="field"><label for="su-email">Work email</label><input id="su-email" name="email" type="email" autocomplete="email"></div>
              ${passwordField('su-pw', 'password', 'Password', 'new-password', 'At least 12 characters. A short sentence is easy to remember and hard to guess.')}
            </div>

            <div class="form-section">
              <h2>Your connection</h2>
              <div class="field">
                <label for="su-use">What will you use Fayda sign-in for?</label>
                <span class="hint">For example: checking identity when a customer opens an account.</span>
                <textarea id="su-use" name="useCase"></textarea>
              </div>
              <div class="row2">
                <div class="field"><label for="su-tn">Technical contact</label><input id="su-tn" name="techContactName" type="text"></div>
                <div class="field"><label for="su-te">Their email</label><input id="su-te" name="techContactEmail" type="email"></div>
              </div>
              <div class="field">
                <label for="su-stack">What does your team build with?</label>
                <select id="su-stack" name="stack">${m.stacks.map((o) => html`<option value="${o.key}">${o.label}</option>`)}</select>
              </div>
            </div>

            <button type="submit" class="primary full">Create account and start</button>
            <p class="hint">You confirm you may act for this organisation.</p>
          </form>
          <p class="center small">Already have an account? <a href="#/signin">Sign in</a></p>
        </div>
      </div>
    </div>`);

  const form = $('#signup', el);
  const picker = $('#org-picker', el);
  bindPasswordToggles(el);

  const results = () => {
    const q = query.trim().toLowerCase();
    const list = register.institutions.filter((i) => (category === 'all' || i.category === category)
      && (!q || i.name.toLowerCase().includes(q) || i.legalName.toLowerCase().includes(q)));
    return { shown: list.slice(0, 40), total: list.length };
  };

  const drawResults = () => {
    const { shown, total } = results();
    mount($('#org-results', el), shown.length
      ? html`${shown.map((i) => html`
          <button type="button" data-pick="${i.id}">
            <span class="initials" aria-hidden="true">${initials(i.name)}</span>
            <span><b>${i.name}</b><small>${typeLabel(i.type)}</small></span>
          </button>`)}
          ${total > shown.length ? html`<p class="hint center">Showing ${shown.length} of ${total}. Keep typing to narrow it down.</p>` : ''}`
      : html`<p class="hint center">No match. Check the spelling, or choose “not on the register”.</p>`);
  };

  const drawPicker = () => {
    form.registerId.value = chosen?.id ?? '';
    if (chosen) {
      mount(picker, html`
        <div class="chosen">
          <span class="initials" aria-hidden="true">${initials(chosen.name)}</span>
          <div class="grow"><b>${chosen.name}</b><small>${typeLabel(chosen.type)}. On the NBE register as “${chosen.legalName}”.</small></div>
          <button type="button" class="secondary copy" data-act="change-org">Change</button>
        </div>`);
      return;
    }
    if (other) {
      mount(picker, html`
        <div class="soft">
          <div class="field">
            <label for="su-otype">Kind of organisation</label>
            <select id="su-otype" name="organisationType">${unlicensedTypes.map((t) => html`<option value="${t.key}">${t.label}</option>`)}</select>
          </div>
          <div class="field">
            <label for="su-oname">Organisation name</label>
            <input id="su-oname" name="organisationName" type="text" autocomplete="organization">
          </div>
          <p class="hint">Organisations not on the register are reviewed by a person.</p>
          <button type="button" class="quiet" data-act="use-register">Choose from the NBE register instead</button>
        </div>`);
      return;
    }
    mount(picker, html`
      <label for="org-search" class="sr-only">Search the NBE register</label>
      <input id="org-search" type="search" placeholder="Search ${register.institutions.length} licensed institutions by name" autocomplete="off" value="${query}">
      <div class="chips" role="group" aria-label="Kind of institution">
        <button type="button" data-cat="all" aria-pressed="${category === 'all'}">All</button>
        ${register.categories.map((c) => html`<button type="button" data-cat="${c.key}" aria-pressed="${category === c.key}" title="${c.label}">${SHORT[c.key] ?? c.label} ${counts[c.key]}</button>`)}
      </div>
      <div class="picker-results" id="org-results" aria-live="polite"></div>
      <p class="hint">From the ${register.source}, retrieved ${register.retrieved}.
        <button type="button" class="quiet" data-act="other-org">My organisation isn’t on the register</button></p>`);
    drawResults();
  };

  on(el, '#org-search', 'input', (e, input) => { query = input.value; drawResults(); });
  on(el, '[data-cat]', 'click', (e, b) => {
    category = b.dataset.cat;
    el.querySelectorAll('[data-cat]').forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
    drawResults();
  });
  on(el, '[data-pick]', 'click', (e, b) => {
    chosen = register.institutions.find((i) => i.id === b.dataset.pick);
    drawPicker();
    $('#su-name', el).focus();
  });
  on(el, '[data-act=change-org]', 'click', () => { chosen = null; drawPicker(); $('#org-search', el)?.focus(); });
  on(el, '[data-act=other-org]', 'click', () => { other = true; chosen = null; drawPicker(); $('#su-otype', el).focus(); });
  on(el, '[data-act=use-register]', 'click', () => { other = false; drawPicker(); $('#org-search', el).focus(); });

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    withBusy(form.querySelector('[type=submit]'), async () => {
      clearErrors(form);
      if (!chosen && !other) {
        showError(form, { field: 'registerId', message: 'Choose your institution from the list.' });
        return;
      }
      try {
        await api('/api/auth/signup', { method: 'POST', body: values(form) });
        await signedIn(await api('/api/auth/me'));
      } catch (err) {
        showError(form, err);
      }
    });
  });

  drawPicker();
}
