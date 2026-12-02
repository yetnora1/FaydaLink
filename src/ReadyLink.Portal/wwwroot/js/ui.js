// Small helpers shared by every view. `html` escapes every value unless it was built with `html` or `raw`.

class Raw {
  constructor(value) { this.value = value; }
  toString() { return this.value; }
}

export const raw = (value) => new Raw(String(value));

export function esc(value) {
  if (value === null || value === undefined) return '';
  return String(value).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
}

function part(v) {
  if (v instanceof Raw) return v.value;
  if (Array.isArray(v)) return v.map(part).join('');
  if (v === false || v === null || v === undefined) return '';
  return esc(v);
}

export function html(strings, ...values) {
  let out = strings[0];
  values.forEach((v, i) => { out += part(v) + strings[i + 1]; });
  return new Raw(out);
}

export function mount(el, content) {
  el.innerHTML = content instanceof Raw ? content.value : esc(content);
  // Widths come from data attributes so the page needs no inline styles (strict CSP).
  el.querySelectorAll('[data-w]').forEach((n) => { n.style.width = `${Math.max(0, Math.min(100, Number(n.dataset.w)))}%`; });
  el.querySelectorAll('[data-left]').forEach((n) => { n.style.left = `${Math.max(0, Math.min(100, Number(n.dataset.left)))}%`; });
}

export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

export function on(root, selector, event, handler) {
  root.addEventListener(event, (e) => {
    const target = e.target.closest(selector);
    if (target && root.contains(target)) handler(e, target);
  });
}

// ---------- dates and durations ----------

export function fmtDateTime(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  return `${d.toLocaleDateString(undefined, { day: 'numeric', month: 'short' })}, ${d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })}`;
}

export function fmtDate(iso) {
  if (!iso) return '';
  return new Date(iso).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });
}

export function fmtTime(iso) {
  return iso ? new Date(iso).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }) : '';
}

export function duration(days) {
  if (days === null || days === undefined) return '–';
  const hours = days * 24;
  if (hours < 1) return 'under an hour';
  if (hours < 24) { const h = Math.round(hours); return `${h} hour${h === 1 ? '' : 's'}`; }
  const d = Math.round(days * 10) / 10;
  return `${d} day${d === 1 ? '' : 's'}`;
}

export function ago(iso) {
  const minutes = (Date.now() - new Date(iso).getTime()) / 60000;
  if (minutes < 2) return 'just now';
  if (minutes < 60) return `${Math.round(minutes)} minutes ago`;
  return `${duration(minutes / 1440)} ago`;
}

export function fileSize(bytes) {
  if (bytes < 1024) return `${bytes} bytes`;
  if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

export const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

// ---------- feedback ----------

let toastTimer;
export function toast(message) {
  let t = $('.toast');
  if (!t) {
    t = document.createElement('div');
    t.className = 'toast';
    t.setAttribute('role', 'status');
    document.body.append(t);
  }
  t.textContent = message;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.remove(), 3200);
}

export async function copy(text, button) {
  try {
    await navigator.clipboard.writeText(text);
    if (button) {
      const label = button.textContent;
      button.textContent = 'Copied';
      setTimeout(() => { button.textContent = label; }, 1500);
    } else toast('Copied');
  } catch {
    toast('Copy didn’t work here. Select the text and copy it yourself.');
  }
}

export function download(fileName, text, type = 'application/json') {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = fileName;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function debounce(fn, ms = 300) {
  let t;
  return (...args) => { clearTimeout(t); t = setTimeout(() => fn(...args), ms); };
}

// ---------- forms ----------

export function clearErrors(form) {
  $$('.invalid', form).forEach((n) => n.classList.remove('invalid'));
  $$('.error-text', form).forEach((n) => n.remove());
}

/** Shows an API error next to the field it names, or at the top of the form. */
export function showError(form, err) {
  clearErrors(form);
  const message = err?.message || 'Something went wrong. Please try again.';
  const input = err?.field ? form.querySelector(`[name="${CSS.escape(err.field)}"]`) : null;
  const holder = input?.closest('.field, fieldset') || null;
  const p = document.createElement('p');
  p.className = 'error-text';
  p.setAttribute('role', 'alert');
  p.textContent = message;
  if (holder) {
    holder.classList.add('invalid');
    holder.append(p);
    input.focus();
  } else {
    form.prepend(p);
    p.scrollIntoView({ block: 'nearest' });
  }
}

export async function withBusy(button, work) {
  if (button?.getAttribute('aria-busy') === 'true') return;
  button?.setAttribute('aria-busy', 'true');
  try { return await work(); } finally { button?.removeAttribute('aria-busy'); }
}

export function values(form) {
  const data = {};
  for (const el of form.elements) {
    if (!el.name || el.disabled) continue;
    if (el.type === 'checkbox') {
      if (el.dataset.single !== undefined) { data[el.name] = el.checked; continue; }
      data[el.name] ??= [];
      if (el.checked) data[el.name].push(el.value);
    } else if (el.type === 'radio') {
      if (el.checked) data[el.name] = el.value;
    } else if (el.dataset.list !== undefined) {
      data[el.name] ??= [];
      if (el.value.trim()) data[el.name].push(el.value.trim());
    } else if (el.type !== 'file' && el.type !== 'button' && el.type !== 'submit') {
      data[el.name] = el.value;
    }
  }
  return data;
}
