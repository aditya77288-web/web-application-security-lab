export const THEME_STORAGE_KEY = 'sentinelx-theme';
export const DEFAULT_THEME = 'dark';

export function resolveTheme(savedValue) {
  if (savedValue === 'light' || savedValue === 'dark') {
    return savedValue;
  }
  return DEFAULT_THEME;
}

export function nextTheme(currentTheme) {
  return currentTheme === 'dark' ? 'light' : 'dark';
}

export function applyTheme(theme, root = globalThis.document?.documentElement) {
  const normalized = resolveTheme(theme);
  if (root && typeof root.setAttribute === 'function') {
    root.setAttribute('data-theme', normalized);
  }
  return normalized;
}

export function persistTheme(theme, storage = globalThis.localStorage) {
  const normalized = resolveTheme(theme);
  if (!storage || typeof storage.setItem !== 'function') {
    return false;
  }
  try {
    storage.setItem(THEME_STORAGE_KEY, normalized);
    return true;
  } catch {
    return false;
  }
}

export function readStoredTheme(storage = globalThis.localStorage) {
  if (!storage || typeof storage.getItem !== 'function') {
    return DEFAULT_THEME;
  }
  try {
    return resolveTheme(storage.getItem(THEME_STORAGE_KEY));
  } catch {
    return DEFAULT_THEME;
  }
}

export function initThemeToggle(buttonEl, onChange) {
  let current = resolveTheme(
    document.documentElement.getAttribute('data-theme') || readStoredTheme()
  );

  const syncButton = () => {
    const isDark = current === 'dark';
    buttonEl.setAttribute('aria-pressed', String(isDark));
    buttonEl.setAttribute(
      'aria-label',
      isDark ? 'Switch to light theme' : 'Switch to dark theme'
    );
    buttonEl.title = isDark ? 'Switch to light theme' : 'Switch to dark theme';
  };

  applyTheme(current);
  syncButton();

  buttonEl.addEventListener('click', () => {
    const root = document.documentElement;
    root.classList.add('is-theme-switching');
    current = nextTheme(current);
    applyTheme(current);
    persistTheme(current);
    syncButton();
    // Force style recalc so inherited glass text updates cleanly before transitions re-enable
    void root.offsetHeight;
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        root.classList.remove('is-theme-switching');
      });
    });
    if (typeof onChange === 'function') {
      onChange(current);
    }
  });
}
