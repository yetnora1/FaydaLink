// Ask a question: matching help articles are suggested while typing; if none fits, it goes to the onboarding team.
import { api } from '../api.js';
import { $, html, mount, on, toast, debounce, showError, clearErrors, withBusy, ago } from '../ui.js';

export function errorHelp(e) {
  return html`<div class="callout info"><div class="grow"><p><b><code>${e.code}</code></b>: ${e.meaning}</p><p><b>What to do:</b> ${e.fix}</p></div></div>`;
}

export function renderQuestions(el, stageKey, ctx) {
  const titleOf = (key) => ctx.view.stages.find((s) => s.key === key)?.title?.toLowerCase();

  const item = (q) => html`
    <div class="card">
      <div class="q">${q.text}</div>
      <div class="small muted">${q.askedBy ? `${q.askedBy} asked` : 'Asked'} ${ago(q.askedAt)}${q.stage ? ` about ${titleOf(q.stage)}` : ''}</div>
      ${q.answeredBy === 'team'
        ? html`<p class="a"><b>${q.answeredByName ? `${q.answeredByName}, onboarding team` : 'Onboarding team'}:</b> ${q.answer}</p>`
        : q.answeredBy === 'hub'
          ? html`<p class="a">Answered by the help article <a href="#/help/${q.articleId}">${q.answer}</a></p>`
          : html`<p><span class="badge team">Waiting for an answer</span></p>`}
    </div>`;

  const draw = () => {
    const qs = ctx.view.questions;
    mount(el, html`
      <section class="section" aria-labelledby="q-head">
        <h2 id="q-head">Questions</h2>
        <form id="ask" class="card" novalidate>
          <div class="field">
            <label for="q-text">Ask about this step</label>
            <span class="hint">Answers appear as you type.</span>
            <textarea id="q-text" name="text" placeholder="For example: what goes in the aud of the client assertion?"></textarea>
          </div>
          <div id="suggest" class="suggest" aria-live="polite"></div>
          <div class="actions"><button type="submit" class="secondary">Send to the onboarding team</button></div>
        </form>
        ${qs.length ? html`<div class="qa section">${qs.map(item)}</div>` : ''}
      </section>`);
  };

  const suggest = debounce(async (text) => {
    const box = $('#suggest', el);
    if (!box) return;
    if (text.trim().length < 3) { mount(box, ''); return; }
    try {
      const r = await api(`/api/answers?q=${encodeURIComponent(text)}&stage=${encodeURIComponent(stageKey)}`);
      mount(box, html`
        ${r.error ? errorHelp(r.error) : ''}
        ${r.articles.length ? html`
          <p class="small muted">These might answer it:</p>
          ${r.articles.map((a) => html`
            <details>
              <summary>${a.title}</summary>
              ${a.body.map((p) => html`<p>${p}</p>`)}
              <button type="button" class="secondary copy" data-article="${a.id}">This answers my question</button>
            </details>`)}` : ''}`);
    } catch { /* suggestions are optional */ }
  }, 300);

  on(el, '#q-text', 'input', (e, t) => suggest(t.value));

  on(el, '[data-article]', 'click', (e, b) => withBusy(b, async () => {
    const form = $('#ask', el);
    try {
      await api(`/api/requests/${ctx.id}/questions`, {
        method: 'POST', body: { text: $('#q-text', el).value, stage: stageKey, articleId: b.dataset.article },
      });
      toast('Glad that helped');
      await ctx.reload();
    } catch (err) { showError(form, err); }
  }));

  on(el, '#ask', 'submit', (e, form) => {
    e.preventDefault();
    withBusy(form.querySelector('[type=submit]'), async () => {
      clearErrors(form);
      try {
        await api(`/api/requests/${ctx.id}/questions`, { method: 'POST', body: { text: form.querySelector('[name=text]').value, stage: stageKey } });
        toast('Sent. The answer will appear here.');
        await ctx.reload();
      } catch (err) { showError(form, err); }
    });
  });

  draw();
}
