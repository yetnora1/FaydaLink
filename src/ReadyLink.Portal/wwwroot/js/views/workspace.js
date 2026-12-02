import { api, meta } from '../api.js';
import { $, html, mount, duration, fmtDate } from '../ui.js';
import { renderPanel } from './panels.js';
import { renderQuestions } from './questions.js';

const GROUPS = [
  ['Getting started', ['Request']],
  ['Paperwork', ['Documents', 'DataAccess']],
  ['Technical setup', ['Keys', 'AppSetup', 'Testing']],
  ['Finish', ['GoLive', 'Live']],
];

const LOCKED = {
  AppSetup: 'After your keys',
  Testing: 'After your test app',
  GoLive: 'When both tracks are done',
  Live: 'After the go-live review',
};

export function stageStatusText(s) {
  switch (s.status) {
    case 'Done': return s.key === 'Request' || s.key === 'Live' ? 'Done' : `Done${s.startedAt && s.completedAt ? ` in ${duration((new Date(s.completedAt) - new Date(s.startedAt)) / 86400000)}` : ''}`;
    case 'InProgress': return 'Your turn';
    case 'Returned': return 'Changes asked';
    case 'WaitingOnTeam': return 'With the onboarding team';
    default: return LOCKED[s.key] ?? 'Not yet';
  }
}

export function stageIcon(status) {
  return {
    Done: html`<span class="icon done" aria-hidden="true">✓</span>`,
    InProgress: html`<span class="icon todo" aria-hidden="true">•</span>`,
    Returned: html`<span class="icon back" aria-hidden="true">!</span>`,
    WaitingOnTeam: html`<span class="icon wait" aria-hidden="true">…</span>`,
  }[status] ?? html`<span class="icon" aria-hidden="true"></span>`;
}

export async function workspace(el, id, stageKey) {
  const m = await meta();
  let view = await api(`/api/requests/${encodeURIComponent(id)}`);
  const active = stageKey && view.stages.some((s) => s.key === stageKey) ? stageKey : view.next.stage || 'Documents';
  let stopPanel = null;
  document.title = `${view.profile.name} | ReadyLink`;

  const ctx = {
    id,
    meta: m,
    get view() { return view; },
    /** Reloads and re-renders everything (after a change). */
    async reload() { view = await api(`/api/requests/${encodeURIComponent(id)}`); draw(); },
    /** Reloads data without re-rendering (for polling). */
    async fetch() { view = await api(`/api/requests/${encodeURIComponent(id)}`); return view; },
    go(stage) { location.hash = `#/r/${id}/${stage}`; },
  };

  // Panels that end with their own "Next" button; the top callout would only repeat it.
  const PANEL_NEXT = { Keys: 'AppSetup', AppSetup: 'Testing' };

  function nextCallout() {
    const n = view.next;
    if (n.kind === 'done') return '';
    if (n.kind === 'waiting') {
      return html`<div class="callout info"><div class="grow"><p>${n.text}</p></div></div>`;
    }
    if (n.stage === active) return '';
    if (PANEL_NEXT[active] === n.stage && view.stages.find((s) => s.key === active)?.status === 'Done') return '';
    const title = view.stages.find((s) => s.key === n.stage)?.title;
    return html`
      <div class="callout ${n.kind === 'returned' ? 'warn' : 'info'}">
        <div class="grow"><p><b>Next:</b> ${n.text}</p></div>
        <a class="button secondary" href="#/r/${id}/${n.stage}">${title ?? 'Open this step'}</a>
      </div>`;
  }

  function draw() {
    stopPanel?.();
    stopPanel = null;
    const byKey = Object.fromEntries(view.stages.map((s) => [s.key, s]));
    mount(el, html`
      <div class="ws-head">
        <div>
          <p class="eyebrow">Your connection to Fayda</p>
          <h1 tabindex="-1">${view.profile.name}</h1>
          <p class="muted">${view.liveAt ? `Live since ${fmtDate(view.liveAt)}` : `Day ${view.day} of your connection`}</p>
        </div>
      </div>
      ${nextCallout()}
      <div class="ws">
        <nav class="steps" aria-label="Steps">
          ${GROUPS.map(([label, keys]) => html`
            <div>
              <h3>${label}</h3>
              <ol>${keys.map((k) => {
                const s = byKey[k];
                return html`
                  <li><a class="step" href="#/r/${id}/${k}" ${k === active ? html`aria-current="step"` : ''}>
                    ${stageIcon(s.status)}
                    <span><span class="t">${s.title}</span><span class="s">${stageStatusText(s)}</span></span>
                  </a></li>`;
              })}</ol>
            </div>`)}
        </nav>
        <div class="panel">
          <div id="stage-panel"></div>
          <div id="questions"></div>
        </div>
      </div>`);
    stopPanel = renderPanel($('#stage-panel', el), active, ctx);
    renderQuestions($('#questions', el), active, ctx);
    // On phones the steps are a swipeable row: bring the current one into view without moving the page.
    const current = $('.step[aria-current="step"]', el);
    const strip = $('.steps', el);
    if (current && strip && strip.scrollWidth > strip.clientWidth) {
      strip.scrollLeft = current.offsetLeft - strip.offsetLeft - 8;
    }
  }

  draw();
  return () => stopPanel?.();
}
