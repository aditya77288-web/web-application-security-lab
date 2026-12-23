import { clear, el } from '../dom.js';
import { renderEvidenceView } from './evidence.js';
import { renderMethodologyView } from './methodology.js';

export function renderArchiveView(container, evidenceItems, overview, openLightbox) {
  clear(container);

  const switchBar = el('section', 'glass-plane');
  const row = el('div', 'section-heading-row');
  const titleWrap = el('div');
  titleWrap.append(
    el('h1', 'section-title', 'Preserved Evidence & Methodology Archive'),
    el(
      'p',
      'section-desc',
      'Original Phase 1 OWASP Juice Shop lab screenshots, SHA-256 verification checksums, test matrix, and reporting limitations.'
    )
  );

  const segmented = el('div', 'segmented');
  segmented.setAttribute('role', 'tablist');
  segmented.setAttribute('aria-label', 'Archive sections');

  const evidenceTab = el('button', 'seg-btn is-active', 'Evidence Gallery');
  evidenceTab.id = 'archive-tab-evidence';
  evidenceTab.type = 'button';
  evidenceTab.setAttribute('role', 'tab');
  evidenceTab.setAttribute('aria-selected', 'true');
  evidenceTab.setAttribute('aria-controls', 'archive-panel');
  evidenceTab.tabIndex = 0;

  const methodTab = el('button', 'seg-btn', 'Methodology & Matrix');
  methodTab.id = 'archive-tab-methodology';
  methodTab.type = 'button';
  methodTab.setAttribute('role', 'tab');
  methodTab.setAttribute('aria-selected', 'false');
  methodTab.setAttribute('aria-controls', 'archive-panel');
  methodTab.tabIndex = -1;

  segmented.append(evidenceTab, methodTab);
  row.append(titleWrap, segmented);
  switchBar.append(row);

  const subContainer = el('div', 'archive-subview');
  subContainer.id = 'archive-panel';
  subContainer.setAttribute('role', 'tabpanel');

  const showEvidence = ({ focusTab = false } = {}) => {
    evidenceTab.classList.add('is-active');
    evidenceTab.setAttribute('aria-selected', 'true');
    evidenceTab.tabIndex = 0;
    methodTab.classList.remove('is-active');
    methodTab.setAttribute('aria-selected', 'false');
    methodTab.tabIndex = -1;
    subContainer.setAttribute('aria-labelledby', evidenceTab.id);
    renderEvidenceView(subContainer, evidenceItems, openLightbox);
    if (focusTab) evidenceTab.focus();
  };

  const showMethodology = ({ focusTab = false } = {}) => {
    methodTab.classList.add('is-active');
    methodTab.setAttribute('aria-selected', 'true');
    methodTab.tabIndex = 0;
    evidenceTab.classList.remove('is-active');
    evidenceTab.setAttribute('aria-selected', 'false');
    evidenceTab.tabIndex = -1;
    subContainer.setAttribute('aria-labelledby', methodTab.id);
    renderMethodologyView(subContainer, overview);
    if (focusTab) methodTab.focus();

    // Append original Phase 1 Product-Search Test Matrix so zero Phase 1 content is lost
    if (overview?.testMatrix?.length) {
      const matrixPanel = el('section', 'glass-plane');
      matrixPanel.append(
        el('h2', 'section-title', 'Original Product-Search Test Matrix'),
        el('p', 'section-desc', 'Verbatim recorded Burp Suite Repeater and browser responses from the OWASP Juice Shop lab.')
      );
      const tableWrap = el('div', 'table-wrap');
      const table = el('table');
      const thead = el('thead');
      const htr = el('tr');
      htr.append(
        el('th', '', 'Test Input'),
        el('th', '', 'Observed Response'),
        el('th', '', 'Interpretation')
      );
      thead.append(htr);
      const tbody = el('tbody');
      for (const item of overview.testMatrix) {
        const tr = el('tr');
        const inputTd = el('td');
        inputTd.append(el('span', 'field-mono', item.test));
        const obsTd = el('td', '', item.observedResponse);
        const interpTd = el('td', '', item.interpretation);
        tr.append(inputTd, obsTd, interpTd);
        tbody.append(tr);
      }
      table.append(thead, tbody);
      tableWrap.append(table);
      matrixPanel.append(tableWrap);
      subContainer.append(matrixPanel);
    }
  };

  evidenceTab.addEventListener('click', () => showEvidence());
  methodTab.addEventListener('click', () => showMethodology());
  segmented.addEventListener('keydown', (event) => {
    if (['ArrowRight', 'ArrowLeft', 'Home', 'End'].includes(event.key)) {
      event.preventDefault();
      if (event.key === 'Home') showEvidence({ focusTab: true });
      else if (event.key === 'End') showMethodology({ focusTab: true });
      else if (document.activeElement === evidenceTab) showMethodology({ focusTab: true });
      else showEvidence({ focusTab: true });
    }
  });

  container.append(switchBar, subContainer);
  showEvidence();
}
