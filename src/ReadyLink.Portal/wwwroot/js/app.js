// Hash router with sign-in and role checks. Each view renders into <main> and may return a cleanup function.
import { whenSessionEnds } from './api.js';
import { $, html, mount, toast } from './ui.js';
import { loadMe, currentUser, setMe, homeFor, isTeam, isAdmin, isInstitution, roleLabel, initials, signOut, rememberNext } from './session.js';
import { signin, signup } from './views/signin.js';
import { invite, reset } from './views/invite.js';
import { account } from './views/account.js';
import { people, audit } from './views/admin.js';
import { integration } from './views/integration.js';
import { workspace } from './views/workspace.js';
import { team, teamDetail } from './views/team.js';
import { help } from './views/help.js';

const main = $('#app');
let cleanup = null;
let lastPage = '';

const ROUTES = [
  { re: /^\/signin$/, public: true, flush: true, guestOnly: true, view: (el) => signin(el) },
  { re: /^\/signup$/, public: true, flush: true, guestOnly: true, view: (el) => signup(el) },
  { re: /^\/invite\/([\w-]+)$/, public: true, flush: true, view: (el, [token]) => invite(el, token) },
  { re: /^\/reset\/([\w-]+)$/, public: true, flush: true, view: (el, [token]) => reset(el, token) },
  { re: /^\/help(?:\/([\w-]+))?$/, public: true, view: (el, [id]) => help(el, id) },
  { re: /^\/account$/, view: (el) => account(el) },
  { re: /^\/r\/([\w-]+)(?:\/(\w+))?$/, role: 'institution', view: (el, [id, stage]) => workspace(el, id, stage) },
  { re: /^\/team$/, role: 'team', view: (el) => team(el) },
  { re: /^\/team\/r\/([\w-]+)$/, role: 'team', view: (el, [id]) => teamDetail(el, id) },
  { re: /^\/admin\/people$/, role: 'admin', view: (el) => people(el) },
  { re: /^\/admin\/audit$/, role: 'admin', view: (el) => audit(el) },
  { re: /^\/admin\/integration$/, role: 'admin', view: (el) => integration(el) },
];

const allowed = (role, user) =>
  !role || (role === 'institution' && isInstitution(user)) || (role === 'team' && isTeam(user)) || (role === 'admin' && isAdmin(user));

function renderNav(user, path) {
  // Administration pages use the gold console theme, so it's always clear when you're in them.
  document.body.classList.toggle('console', path.startsWith('/admin/'));
  const link = (href, label, extra = '') => html`<a href="${href}" ${path.startsWith(href.slice(1)) ? html`aria-current="page"` : ''} class="${extra}">${label}</a>`;
  let links;
  if (!user) {
    links = html`${link('#/help', 'Help')}${link('#/signin', 'Sign in')}<a class="cta" href="#/signup">Create account</a>`;
  } else {
    const primary = isInstitution(user)
      ? (user.requestId ? link(`#/r/${user.requestId}`, 'My connection') : '')
      : html`${link('#/team', 'Onboarding')}${isAdmin(user) ? html`${link('#/admin/people', 'People')}${link('#/admin/integration', 'Integration')}${link('#/admin/audit', 'Audit log')}` : ''}`;
    links = html`${primary}${link('#/help', 'Help')}
      <details class="menu" id="account-menu">
        <summary aria-label="Account menu"><span class="avatar" aria-hidden="true">${initials(user.name)}</span></summary>
        <div class="menu-panel">
          <div class="who"><b>${user.name}</b><span>${user.email}</span><br><span>${user.organisation?.name ?? roleLabel(user.role)}</span></div>
          <a href="#/account">Account and security</a>
          <button type="button" id="sign-out">Sign out</button>
        </div>
      </details>`;
  }
  mount($('#nav'), links);
  $('#sign-out')?.addEventListener('click', () => signOut());
}

// Close the account menu when clicking elsewhere.
document.addEventListener('click', (e) => {
  const menu = $('#account-menu');
  if (menu?.open && !menu.contains(e.target)) menu.open = false;
});

whenSessionEnds(() => {
  if (!currentUser()) return;
  setMe(null);
  rememberNext(location.hash);
  toast('Your session ended. Please sign in again.');
  location.hash = '#/signin';
});

async function render() {
  if (typeof cleanup === 'function') cleanup();
  cleanup = null;
  $('#account-menu')?.removeAttribute('open');

  const path = (location.hash.replace(/^#/, '') || '/').split('?')[0];
  let user;
  try {
    user = await loadMe();
  } catch {
    mount(main, html`<div class="narrow"><h1 tabindex="-1">We couldn’t reach ReadyLink</h1><p class="muted">Check your connection and reload the page.</p></div>`);
    return;
  }

  if (path === '/') { location.replace(homeFor(user)); return; }
  const route = ROUTES.find((r) => r.re.test(path));
  if (!route) {
    renderNav(user, path);
    mount(main, html`<div class="narrow"><h1 tabindex="-1">Page not found</h1><a href="#/">Go to the start</a></div>`);
    return;
  }
  if (!route.public && !user) { rememberNext(location.hash); location.replace('#/signin'); return; }
  if (route.guestOnly && user) { location.replace(homeFor(user)); return; }
  if (!allowed(route.role, user)) { location.replace(homeFor(user)); return; }

  renderNav(user, path);
  main.classList.toggle('flush', Boolean(route.flush));
  const page = path.split('/').slice(0, 3).join('/');
  const newPage = page !== lastPage;
  lastPage = page;

  // Each page gets a fresh container, so the event handlers it adds go away with it when the page changes.
  const view = document.createElement('div');
  main.replaceChildren(view);
  try {
    cleanup = await route.view(view, path.match(route.re).slice(1));
  } catch (err) {
    main.classList.remove('flush');
    mount(main, html`
      <div class="narrow">
        <h1 tabindex="-1">${err?.status === 404 ? 'We couldn’t find that' : err?.status === 403 ? 'You don’t have access to this' : 'Something went wrong'}</h1>
        <p class="muted">${err?.message || 'Please try again.'}</p>
        <a class="button secondary" href="#/">Go to the start</a>
      </div>`);
  }

  if (newPage) {
    window.scrollTo({ top: 0 });
    main.querySelector('h1, h2')?.focus({ preventScroll: true });
  }
}

window.addEventListener('hashchange', render);
render();
