// Light or dark. Loaded as a plain blocking script in <head> so the theme is set before the first paint (no flash).
// Follows the device setting until the person picks one with the header button; their choice is then remembered.
(() => {
  const KEY = 'readylink.theme';
  const root = document.documentElement;
  const system = window.matchMedia('(prefers-color-scheme: dark)');

  const stored = () => {
    try { const v = localStorage.getItem(KEY); return v === 'light' || v === 'dark' ? v : null; } catch { return null; }
  };
  const current = () => stored() ?? (system.matches ? 'dark' : 'light');

  function apply(theme) {
    root.dataset.theme = theme;
    const button = document.getElementById('theme-toggle');
    if (button) {
      const label = theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode';
      button.setAttribute('aria-label', label);
      button.title = label;
    }
  }

  apply(current());

  // While no choice is saved, keep following the device; another tab's choice applies here too.
  system.addEventListener('change', () => { if (!stored()) apply(current()); });
  window.addEventListener('storage', (e) => { if (e.key === KEY) apply(current()); });

  document.addEventListener('DOMContentLoaded', () => {
    const button = document.getElementById('theme-toggle');
    if (!button) return;
    apply(current());
    button.addEventListener('click', () => {
      const next = root.dataset.theme === 'dark' ? 'light' : 'dark';
      try { localStorage.setItem(KEY, next); } catch { /* private mode: still switch for this page */ }
      apply(next);
    });
  });
})();
