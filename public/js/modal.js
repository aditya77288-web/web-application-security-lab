import { clear, el } from './dom.js';

let initialized = false;
let currentOnClose = null;
let lastFocusedEl = null;

function getElements() {
  return {
    dialog: document.getElementById('modal-dialog'),
    title: document.getElementById('modal-title'),
    subtitle: document.getElementById('modal-subtitle'),
    body: document.getElementById('modal-body'),
    footer: document.getElementById('modal-footer'),
    closeBtn: document.getElementById('modal-close'),
  };
}

function getFocusableElements(container) {
  return Array.from(
    container.querySelectorAll(
      'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), iframe, [tabindex]:not([tabindex="-1"])'
    )
  ).filter((node) => {
    if (node.hidden) return false;
    const style = window.getComputedStyle(node);
    return style.display !== 'none' && style.visibility !== 'hidden';
  });
}

function restoreFocus() {
  const target = lastFocusedEl;
  lastFocusedEl = null;
  if (target && target.isConnected && typeof target.focus === 'function') {
    target.focus();
  }
}

export function trapFocusInDialog(dialog, event) {
  if (event.key !== 'Tab') return;
  const focusables = getFocusableElements(dialog);
  if (focusables.length === 0) {
    event.preventDefault();
    return;
  }
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  const active = document.activeElement;
  if (event.shiftKey) {
    if (active === first || !dialog.contains(active)) {
      event.preventDefault();
      last.focus();
    }
  } else if (active === last || !dialog.contains(active)) {
    event.preventDefault();
    first.focus();
  }
}

export function initModal() {
  if (initialized) return;
  const { dialog, closeBtn } = getElements();
  if (!dialog || !closeBtn) return;

  closeBtn.addEventListener('click', () => closeModal());
  dialog.addEventListener('click', (event) => {
    if (event.target === dialog) closeModal();
  });
  dialog.addEventListener('keydown', (event) => trapFocusInDialog(dialog, event));
  dialog.addEventListener('cancel', () => {
    if (currentOnClose) {
      const cb = currentOnClose;
      currentOnClose = null;
      cb();
    }
    requestAnimationFrame(restoreFocus);
  });

  initialized = true;
}

export function openModal({
  title = '',
  subtitle = '',
  bodyNodes = [],
  footerNodes = [],
  size = 'default',
  onClose = null,
}) {
  initModal();
  const { dialog, title: titleEl, subtitle: subEl, body, footer, closeBtn } = getElements();
  if (!dialog) return;

  if (!dialog.open && document.activeElement instanceof HTMLElement) {
    lastFocusedEl = document.activeElement;
  }

  dialog.classList.remove('modal-compact', 'modal-wide');
  if (size === 'compact') dialog.classList.add('modal-compact');
  if (size === 'wide') dialog.classList.add('modal-wide');

  titleEl.textContent = title;
  subEl.textContent = subtitle;
  subEl.hidden = !subtitle;
  if (subtitle) {
    dialog.setAttribute('aria-describedby', 'modal-subtitle');
  } else {
    dialog.removeAttribute('aria-describedby');
  }

  clear(body);
  for (const node of bodyNodes) {
    if (node) body.append(node);
  }

  clear(footer);
  for (const node of footerNodes) {
    if (node) footer.append(node);
  }
  footer.hidden = footerNodes.length === 0;

  currentOnClose = onClose;
  if (!dialog.open) {
    dialog.showModal();
  }
  body.scrollTop = 0;
  // Move initial focus cleanly to the first interactive control inside body, or close button
  const firstBodyControl = getFocusableElements(body)[0];
  if (firstBodyControl) {
    firstBodyControl.focus();
  } else {
    closeBtn.focus();
  }
}

export function closeModal() {
  const { dialog } = getElements();
  if (!dialog) return;
  if (dialog.open) {
    dialog.close();
  }
  if (currentOnClose) {
    const cb = currentOnClose;
    currentOnClose = null;
    cb();
  }
  restoreFocus();
}

export function openConfirmModal({
  title = 'Confirm action',
  subtitle = '',
  message = '',
  warning = '',
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  destructive = false,
  onConfirm,
}) {
  const bodyNodes = [];
  if (message) {
    bodyNodes.push(el('p', 'modal-copy', message));
  }
  if (warning) {
    bodyNodes.push(el('div', 'notice-strip', warning));
  }
  const errorLine = el('p', 'form-feedback');
  errorLine.id = 'confirm-modal-error';
  errorLine.setAttribute('role', 'alert');
  errorLine.setAttribute('aria-live', 'polite');
  bodyNodes.push(errorLine);

  const cancelBtn = el('button', 'btn btn-glass btn-sm', cancelLabel);
  cancelBtn.type = 'button';
  cancelBtn.addEventListener('click', () => closeModal());

  const confirmBtn = el(
    'button',
    `btn ${destructive ? 'btn-danger' : 'btn-luminous'} btn-sm`,
    confirmLabel
  );
  confirmBtn.type = 'button';
  confirmBtn.addEventListener('click', async () => {
    confirmBtn.disabled = true;
    cancelBtn.disabled = true;
    errorLine.textContent = '';
    const original = confirmBtn.textContent;
    confirmBtn.textContent = 'Working...';
    try {
      await onConfirm();
      closeModal();
    } catch (err) {
      errorLine.textContent = err?.message || 'Action failed. Please try again.';
      confirmBtn.disabled = false;
      cancelBtn.disabled = false;
      confirmBtn.textContent = original;
    }
  });

  openModal({
    title,
    subtitle,
    bodyNodes,
    footerNodes: [cancelBtn, confirmBtn],
    size: 'compact',
  });
}
