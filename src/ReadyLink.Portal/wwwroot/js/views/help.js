// Help: short articles, search, and an error-code explainer.
import { api } from '../api.js';
import { $, html, mount, on, debounce } from '../ui.js';
import { errorHelp } from './questions.js';

const articleLink = (a) => html`<a class="article-link" href="#/help/${a.id}"><b>${a.title}</b><span>${a.body[0]}</span></a>`;

export async function help(el, articleId) {
  const all = await api('/api/answers/all');

  if (articleId) {
    const a = all.articles.find((x) => x.id === articleId);
    if (!a) throw Object.assign(new Error('That help article wasn’t found.'), { status: 404 });
    document.title = `${a.title} | Help`;
    const related = all.articles.filter((x) => x.id !== a.id && x.stage && x.stage === a.stage).slice(0, 3);
    mount(el, html`
      <div class="narrow">
        <a class="back" href="#/help">All help</a>
        <h1 tabindex="-1">${a.title}</h1>
        ${a.body.map((p) => html`<p>${p}</p>`)}
        ${related.length ? html`<section class="section"><h2>Related</h2><div class="articles">${related.map(articleLink)}</div></section>` : ''}
      </div>`);
    return;
  }

  document.title = 'Help | ReadyLink';
  mount(el, html`
    <div class="narrow">
      <h1 tabindex="-1">Help</h1>
      <p class="muted">Short answers. Paste an error code to see what it means.</p>
      <div class="field">
        <label for="help-q" class="sr-only">Search help</label>
        <input id="help-q" type="search" placeholder="Search, or paste an error like invalid_client" autocomplete="off">
      </div>
      <div id="help-results" aria-live="polite"></div>
      <section class="section">
        <h2>Error codes</h2>
        <div class="table-wrap"><table>
          <thead><tr><th>Code</th><th>What it means</th></tr></thead>
          <tbody>${all.errors.map((e) => html`<tr><td><code>${e.code}</code></td><td>${e.meaning} ${e.articleId ? html`<a href="#/help/${e.articleId}">More</a>` : ''}</td></tr>`)}</tbody>
        </table></div>
      </section>
    </div>`);

  const results = $('#help-results', el);
  const showAll = () => mount(results, html`<div class="articles">${all.articles.map(articleLink)}</div>`);
  const search = debounce(async (q) => {
    if (!q.trim()) { showAll(); return; }
    try {
      const r = await api(`/api/answers?q=${encodeURIComponent(q)}`);
      mount(results, html`
        ${r.error ? errorHelp(r.error) : ''}
        ${r.articles.length ? html`<div class="articles">${r.articles.map(articleLink)}</div>`
          : html`<p class="empty">Nothing matched. Try other words.</p>`}`);
    } catch { /* keep the last results */ }
  }, 200);
  on(el, '#help-q', 'input', (e, input) => search(input.value));
  showAll();
}
