// The onboarding team's view: only the cases that need a person, and the pilot's measures.
import { api, meta } from '../api.js';
import { $, html, mount, on, toast, showError, clearErrors, withBusy, values, duration, fmtDate, fmtDateTime, fmtTime, fileSize } from '../ui.js';
import { stageIcon, stageStatusText } from './workspace.js';

const REVIEW_PATH = { documents: 'documents', dataAccess: 'data-access', goLive: 'go-live' };
const pct = (share) => (share === null || share === undefined ? '–' : `${Math.round(share * 100)}%`);
const hours = (h) => (h === null || h === undefined ? '–' : h < 1 ? 'under an hour' : h < 48 ? `${Math.round(h)} hours` : `${Math.round(h / 24 * 10) / 10} days`);
const waited = (iso) => duration((Date.now() - new Date(iso).getTime()) / 86400000);

function queueItem(i) {
  const kv = (pairs) => html`<dl class="kv">${pairs.map(([k, v]) => html`<dt>${k}</dt><dd>${v}</dd>`)}</dl>`;
  let body = '';
  if (i.kind === 'documents') {
    body = html`<ul>${i.details.map((d) => html`<li>${d.label}: ${d.fileName}, ${fileSize(d.size)}${d.sha256 ? html`, <span class="muted small" title="SHA-256 fingerprint of the file as uploaded">SHA-256 ${d.sha256.slice(0, 12)}…</span>` : ''}
      <a href="/api/requests/${i.requestId}/documents/${d.id}" target="_blank" rel="noopener">Open</a></li>`)}</ul>`;
  } else if (i.kind === 'dataAccess') {
    body = kv([['Details', i.details.claims.join(', ')], ['Sign-in', i.details.methods.join(', ')], ['Why', i.details.purpose], ['Review because', i.details.reasons.join(' ')]]);
  } else if (i.kind === 'goLive') {
    body = kv([['Security contact', i.details.securityContactEmail], ['Production addresses', i.details.productionRedirectUris.join(', ')],
      ['Sent back before', i.details.returnedCount ? `${i.details.returnedCount} time(s)` : 'Never']]);
  } else if (i.kind === 'question') {
    body = html`<p class="q">${i.details.text}</p><p class="small muted">${i.details.askedBy ? `From ${i.details.askedBy}` : ''}${i.details.stage ? `${i.details.askedBy ? ', about' : 'About'}: ${i.details.stage}` : ''}</p>`;
  }

  const actions = i.kind === 'question'
    ? html`
      <form class="answer" data-id="${i.requestId}" data-qid="${i.questionId}" novalidate>
        <div class="field"><label for="a-${i.questionId}">Your answer</label><textarea id="a-${i.questionId}" name="text"></textarea></div>
        <div class="actions"><button type="submit" class="primary">Send answer</button></div>
      </form>`
    : html`
      <div class="actions">
        <button type="button" class="primary" data-approve data-kind="${i.kind}" data-id="${i.requestId}">${{ documents: 'Accept documents', dataAccess: 'Approve', goLive: 'Approve go-live' }[i.kind]}</button>
        <button type="button" class="secondary" data-show-changes>Ask for changes</button>
      </div>
      <form class="changes hidden" data-kind="${i.kind}" data-id="${i.requestId}" novalidate>
        ${i.kind === 'documents' ? html`<fieldset class="field"><legend>Which documents?</legend>
          ${i.details.map((d) => html`<label class="choice"><input type="checkbox" name="returnKinds" value="${d.kind}"><span>${d.label}</span></label>`)}
          <span class="hint">Leave all unticked to send every document back.</span></fieldset>` : ''}
        <div class="field"><label>What should they change?<textarea name="note"></textarea></label></div>
        <div class="actions"><button type="submit" class="primary">Send back</button><button type="button" class="secondary" data-hide-changes>Cancel</button></div>
      </form>`;

  return html`
    <article class="card qitem">
      <header>
        <h3>${i.title}</h3>
        <span class="small muted">${i.institution}. Waiting ${waited(i.since)}. <a href="#/team/r/${i.requestId}">Details</a></span>
      </header>
      ${body}
      ${actions}
    </article>`;
}

function metricsView(m) {
  const maxStage = Math.max(1, ...m.stages.map((s) => (s.medianInstitutionDays ?? 0) + (s.medianTeamDays ?? 0)));
  const scale = Math.max(m.baselineDays, ...m.daysToLive.each.map((e) => e.days)) * 1.05;
  return html`
    <div class="figures">
      <div class="figure"><b>${m.daysToLive.median ?? '–'}</b><span>median days from request to live (about ${m.baselineDays} today)</span></div>
      <div class="figure"><b>${pct(m.firstTimeComplete.share)}</b><span>complete the first time (${m.firstTimeComplete.count} of ${m.firstTimeComplete.of})</span></div>
      <div class="figure"><b>${m.questions.perInstitution ?? '–'}</b><span>questions per institution, ${m.questions.answeredByArticles} answered by help articles</span></div>
      <div class="figure"><b>${hours(m.questions.medianTeamAnswerHours)}</b><span>median time for the team to answer</span></div>
    </div>
    <div class="grid2">
      <div class="card">
        <h3>Days in each step</h3>
        <div class="legend"><span><i class="inst"></i>Institution’s turn</span><span><i class="team"></i>Waiting on the team</span></div>
        <div class="bars">
          ${m.stages.map((s) => html`
            <div class="bar-row">
              <span>${s.title}</span>
              <span class="track" aria-hidden="true"><i class="inst" data-w="${((s.medianInstitutionDays ?? 0) / maxStage) * 100}"></i><i class="team" data-w="${((s.medianTeamDays ?? 0) / maxStage) * 100}"></i></span>
              <span class="v">${s.completed ? duration(s.medianDays) : 'none yet'}</span>
            </div>`)}
        </div>
        <p class="hint">Median of finished steps. The two tracks overlap.</p>
      </div>
      <div class="card">
        <h3>Days from request to live</h3>
        ${m.daysToLive.each.length ? html`
          <div class="bars">
            ${m.daysToLive.each.map((e) => html`
              <div class="bar-row">
                <a href="#/team/r/${e.id}">${e.name}</a>
                <span class="track" aria-hidden="true"><i class="inst" data-w="${(e.days / scale) * 100}"></i><i class="base" data-left="${(m.baselineDays / scale) * 100}"></i></span>
                <span class="v">${duration(e.days)}</span>
              </div>`)}
          </div>
          <p class="hint">The line marks today’s typical ${m.baselineDays} days.</p>`
        : html`<p class="muted">No institution is live yet.</p>`}
      </div>
    </div>`;
}

export async function team(el) {
  document.title = 'Onboarding team | ReadyLink';
  const m = await meta();
  const typeLabel = (key) => m.institutionTypes.find((t) => t.key === key)?.label ?? key;

  const draw = async () => {
    const [queue, metrics, list] = await Promise.all([api('/api/team/queue'), api('/api/metrics'), api('/api/requests')]);
    mount(el, html`
      <div class="page-head">
        <div><p class="eyebrow">Onboarding team</p><h1 tabindex="-1">What needs you today</h1>
          <p>Only cases that need a person.</p></div>
      </div>

      <section aria-labelledby="needs">
        <h2 id="needs">Needs you <span class="badge">${queue.length}</span></h2>
        ${queue.length ? html`<div class="queue">${queue.map(queueItem)}</div>` : html`<p class="empty">Nothing needs you right now.</p>`}
      </section>

      <section class="section" aria-labelledby="how">
        <h2 id="how">How onboarding is going</h2>
        ${metricsView(metrics)}
      </section>

      <section class="section" aria-labelledby="all">
        <h2 id="all">All connections</h2>
        <div class="table-wrap"><table>
          <thead><tr><th>Institution</th><th>Kind</th><th>Started</th><th>Status</th></tr></thead>
          <tbody>${list.map((r) => html`
            <tr>
              <td><a href="#/team/r/${r.id}">${r.name}</a></td>
              <td>${typeLabel(r.type)}</td>
              <td>${fmtDate(r.createdAt)}</td>
              <td>${r.liveAt ? `Live after ${duration(r.days)}` : html`Day ${Math.floor(r.days) + 1}: ${r.current.map((c) => c.title).join(', ') || 'waiting'}`}</td>
            </tr>`)}</tbody>
        </table></div>
      </section>`);
  };

  const act = async (button, work, message) => withBusy(button, async () => {
    try {
      await work();
      toast(message);
      await draw();
    } catch (err) {
      const form = button.closest('form');
      if (form) showError(form, err); else toast(err.message);
    }
  });

  on(el, '[data-approve]', 'click', (e, b) => act(b,
    () => api(`/api/requests/${b.dataset.id}/review/${REVIEW_PATH[b.dataset.kind]}`, { method: 'POST', body: { approve: true } }),
    'Approved'));
  on(el, '[data-show-changes]', 'click', (e, b) => {
    const form = b.closest('article').querySelector('form.changes');
    form.classList.remove('hidden');
    form.querySelector('textarea').focus();
  });
  on(el, '[data-hide-changes]', 'click', (e, b) => b.closest('form').classList.add('hidden'));
  on(el, 'form.changes', 'submit', (e, form) => {
    e.preventDefault();
    clearErrors(form);
    const v = values(form);
    act(form.querySelector('[type=submit]'),
      () => api(`/api/requests/${form.dataset.id}/review/${REVIEW_PATH[form.dataset.kind]}`, { method: 'POST', body: { approve: false, note: v.note, returnKinds: v.returnKinds ?? [] } }),
      'Sent back with your note');
  });
  on(el, 'form.answer', 'submit', (e, form) => {
    e.preventDefault();
    clearErrors(form);
    act(form.querySelector('[type=submit]'),
      () => api(`/api/requests/${form.dataset.id}/questions/${form.dataset.qid}/answer`, { method: 'POST', body: { text: form.querySelector('[name=text]').value } }),
      'Answer sent');
  });

  await draw();
}

const FAYDA_ENVS = { sandbox: 'Fayda sandbox', production: 'Fayda production' };

export async function teamDetail(el, id) {
  const [v, m] = await Promise.all([api(`/api/requests/${encodeURIComponent(id)}`), meta()]);
  document.title = `${v.profile.name} | Onboarding team`;
  const label = (list, key) => list.find((x) => x.key === key)?.label ?? key;
  const p = v.profile;

  mount(el, html`
    <a class="back" href="#/team">Onboarding team</a>
    <h1 tabindex="-1">${p.name}</h1>
    <p class="muted">${label(m.institutionTypes, p.type)}. Started ${fmtDateTime(v.createdAt)}. ${v.liveAt ? `Live since ${fmtDateTime(v.liveAt)}.` : `Day ${v.day}.`}
      Sent back ${v.returnedCount === 0 ? 'never' : `${v.returnedCount} time(s)`}.</p>

    <div class="grid2">
      <div class="card">
        <h3>Steps</h3>
        <ol class="checks">${v.stages.filter((s) => s.key !== 'Request').map((s) => html`
          <li>${stageIcon(s.status)}<div><b>${s.title}</b>
            <div class="small muted">${stageStatusText(s)}${s.institutionDays + s.teamDays > 0 ? `. Institution ${duration(s.institutionDays)}, team ${duration(s.teamDays)}` : ''}</div></div></li>`)}</ol>
      </div>
      <div class="card">
        <h3>Organisation and setup</h3>
        <dl class="kv">
          <dt>Using Fayda for</dt><dd>${p.useCase}</dd>
          <dt>Contact</dt><dd>${p.contactName}, ${p.contactEmail}</dd>
          <dt>Technical contact</dt><dd>${p.techContactName}, ${p.techContactEmail}</dd>
          <dt>Details asked for</dt><dd>${v.dataAccess.claims.map((c) => label(m.claims, c)).join(', ') || '–'}</dd>
          <dt>Sign-in</dt><dd>${v.dataAccess.authMethods.map((c) => label(m.authMethods, c)).join(', ') || '–'}</dd>
          <dt>Why</dt><dd>${v.dataAccess.purpose || '–'}</dd>
          <dt>Key ID</dt><dd>${v.keys.kid ? html`<code>${v.keys.kid}</code>` : '–'}</dd>
          <dt>Test client ID</dt><dd>${v.app.clientId ? html`<code>${v.app.clientId}</code>` : '–'}</dd>
          ${Object.entries(v.fayda?.credentials ?? {}).map(([env, c]) => html`<dt>${FAYDA_ENVS[env] ?? env} client ID</dt><dd><code>${c.clientId}</code></dd>`)}
          <dt>Test addresses</dt><dd>${v.app.redirectUris.join(', ') || '–'}</dd>
          <dt>Production addresses</dt><dd>${v.goLive.productionRedirectUris.join(', ') || '–'}</dd>
        </dl>
      </div>
    </div>

    <div class="grid2 section">
      <div class="card">
        <h3>Documents</h3>
        ${v.documents.map((d) => html`<div class="doc"><div><b>${d.label}</b>
          ${d.item ? html`<div class="file">${d.item.fileName}, ${fileSize(d.item.size)}, ${d.item.status.toLowerCase()}
            <a href="/api/requests/${v.id}/documents/${d.item.id}" target="_blank" rel="noopener">Open</a></div>` : html`<div class="file">Not sent</div>`}</div></div>`)}
      </div>
      <div class="card">
        <h3>Connection test activity</h3>
        ${v.connection.events.length ? html`<ul class="events">${v.connection.events.slice(0, 12).map((e) => html`
          <li><time datetime="${e.at}">${fmtTime(e.at)}</time><span>${e.ok ? '' : html`<span class="badge bad">${e.code || 'failed'}</span> `}${e.message}</span></li>`)}</ul>`
        : html`<p class="muted">No test sign-ins yet.</p>`}
      </div>
    </div>

    <div class="card section">
      <h3>Timeline</h3>
      <ul class="events wide">${v.timeline.map((t) => html`<li><time datetime="${t.at}">${fmtDateTime(t.at)}</time><span><b>${t.who}:</b> ${t.text}</span></li>`)}</ul>
    </div>
    `);
}
