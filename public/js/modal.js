import { clear, el } from './dom.js';

let initialized = false;
let currentOnClose = null;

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

export function initModal() {
  if (initialized) return;
  const { dialog, closeBtn } = getElements();
  if (!dialog || !closeBtn) return;

  closeBtn.addEventListener('click', () => closeModal());
  dialog.addEventListener('click', (event) => {
    if (event.target === dialog) closeModal();
  });
  dialog.addEventListener('cancel', () => {
    if (currentOnClose) {
      const cb = currentOnClose;
      currentOnClose = null;
      cb();
    }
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
  const { dialog, title: titleEl, subtitle: subEl, body, footer } = getElements();
  if (!dialog) return;

  dialog.classList.remove('modal-compact', 'modal-wide');
  if (size === 'compact') dialog.classList.add('modal-compact');
  if (size === 'wide') dialog.classList.add('modal-wide');

  titleEl.textContent = title;
  subEl.textContent = subtitle;
  subEl.hidden = !subtitle;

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
