import { el } from './dom.js';

export function showToast(message, kind = 'info') {
  const region = document.getElementById('toast-region');
  if (!region) return;

  const toast = el('div', `toast${kind === 'error' ? ' is-error' : ''}`, message);
  toast.setAttribute('role', kind === 'error' ? 'alert' : 'status');
  region.append(toast);

  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translate3d(0, 6px, 0)';
    setTimeout(() => toast.remove(), 220);
  }, 2800);
}

export async function copyText(value, successMessage = 'Copied to clipboard') {
  try {
    await navigator.clipboard.writeText(value);
    showToast(successMessage);
    return true;
  } catch {
    showToast('Clipboard access unavailable in this context', 'error');
    return false;
  }
}
