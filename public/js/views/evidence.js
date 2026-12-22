import { clear, el, formatBytes } from '../dom.js';
import { copyText } from '../toast.js';

function statusTextClass(kind) {
  if (kind === 'error') return 'state-err';
  if (kind === 'ok' || kind === 'safe') return 'state-ok';
  return 'state-info';
}

export function renderEvidenceView(container, evidenceItems, openLightbox) {
  clear(container);

  const headerPanel = el('section', 'glass-plane');
  const row = el('div', 'section-heading-row');
  const titleWrap = el('div');
  titleWrap.append(
    el('h1', 'section-title', 'Evidence Gallery'),
    el(
      'p',
      'section-desc',
      'All five preserved screenshots from the local OWASP Juice Shop lab and isolated Python demonstration, verified with SHA-256 checksums.'
    )
  );

  const filters = el('div', 'segmented');
  filters.setAttribute('role', 'group');
  filters.setAttribute('aria-label', 'Filter evidence by response type');

  const grid = el('div', 'evidence-grid');
  let activeFilter = 'all';

  const drawCards = () => {
    const filtered = evidenceItems.filter((item) => {
      if (activeFilter === 'all') return true;
      if (activeFilter === '200') return item.status.startsWith('200');
      if (activeFilter === '500') return item.status.startsWith('500');
      if (activeFilter === 'demo') return item.statusKind === 'safe';
      return true;
    });

    clear(grid);
    if (filtered.length === 0) {
      grid.append(el('div', 'glass-plane empty-state', 'No evidence items match this filter.'));
      return;
    }

    // Feature Evidence-01 as a full-width spotlight when showing All
    const ordered =
      activeFilter === 'all'
        ? [...filtered].sort((a, b) => (a.id === 'sql-error' ? -1 : b.id === 'sql-error' ? 1 : 0))
        : filtered;

    for (const item of ordered) {
      const isFeatured = activeFilter === 'all' && item.id === 'sql-error';
      const card = el(
        'article',
        `glass-plane glass-interactive evidence-card${isFeatured ? ' is-featured' : ''}`
      );

      const mediaBtn = el('button', 'evidence-media');
      mediaBtn.type = 'button';
      mediaBtn.setAttribute('aria-label', `Inspect ${item.title}`);

      const img = el('img');
      img.src = item.url;
      img.alt = item.title;
      img.loading = 'lazy';
      img.referrerPolicy = 'no-referrer';
      img.addEventListener('error', () => {
        img.remove();
        mediaBtn.append(
          el('div', 'evidence-media-fallback', `Preview unavailable · ${item.displayName}`)
        );
      });

      mediaBtn.append(img);
      mediaBtn.addEventListener('click', () => openLightbox(item));

      const content = el('div', 'evidence-content');
      const metaLine = el('div', 'evidence-meta-line');
      metaLine.append(
        el('span', `state-text ${statusTextClass(item.statusKind)}`, item.status),
        el('span', '', '·'),
        el('span', '', formatBytes(item.sizeBytes))
      );

      content.append(
        metaLine,
        el('h2', 'evidence-title', item.title),
        el('div', 'evidence-req', item.request),
        el('p', 'evidence-summary', item.summary),
        el('p', 'outcome-note', item.interpretation)
      );

      const footer = el('div', 'evidence-footer');
      const shortHash = item.sha256 ? `SHA-256 ${item.sha256.slice(0, 12)}…` : 'Missing file';
      footer.append(el('code', 'hash-code', shortHash));

      if (item.sha256) {
        const copyBtn = el('button', 'btn btn-glass btn-sm', 'Copy Hash');
        copyBtn.type = 'button';
        copyBtn.addEventListener('click', () =>
          copyText(item.sha256, `SHA-256 copied for ${item.displayName}`)
        );
        footer.append(copyBtn);
      }

      content.append(footer);
      card.append(mediaBtn, content);
      grid.append(card);
    }
  };

  for (const [key, label] of [
    ['all', 'All'],
    ['200', 'HTTP 200'],
    ['500', 'HTTP 500'],
    ['demo', 'Demo'],
  ]) {
    const btn = el('button', `seg-btn${key === 'all' ? ' is-active' : ''}`, label);
    btn.type = 'button';
    btn.setAttribute('aria-pressed', String(key === 'all'));
    btn.addEventListener('click', () => {
      activeFilter = key;
      filters.querySelectorAll('.seg-btn').forEach((b) => {
        const isCurrent = b === btn;
        b.classList.toggle('is-active', isCurrent);
        b.setAttribute('aria-pressed', String(isCurrent));
      });
      drawCards();
    });
    filters.append(btn);
  }

  row.append(titleWrap, filters);
  headerPanel.append(row);

  drawCards();
  container.append(headerPanel, grid);
}
