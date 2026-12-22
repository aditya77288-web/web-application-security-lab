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
  evidenceTab.type = 'button';
  evidenceTab.setAttribute('role', 'tab');
  evidenceTab.setAttribute('aria-selected', 'true');

  const methodTab = el('button', 'seg-btn', 'Methodology & Matrix');
  methodTab.type = 'button';
  methodTab.setAttribute('role', 'tab');
  methodTab.setAttribute('aria-selected', 'false');

  segmented.append(evidenceTab, methodTab);
  row.append(titleWrap, segmented);
  switchBar.append(row);

  const subContainer = el('div', 'archive-subview');

  const showEvidence = () => {
    evidenceTab.classList.add('is-active');
    evidenceTab.setAttribute('aria-selected', 'true');
    methodTab.classList.remove('is-active');
    methodTab.setAttribute('aria-selected', 'false');
    renderEvidenceView(subContainer, evidenceItems, openLightbox);
  };

  const showMethodology = () => {
    methodTab.classList.add('is-active');
    methodTab.setAttribute('aria-selected', 'true');
    evidenceTab.classList.remove('is-active');
    evidenceTab.setAttribute('aria-selected', 'false');
    renderMethodologyView(subContainer, overview);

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

  evidenceTab.addEventListener('click', showEvidence);
  methodTab.addEventListener('click', showMethodology);

  container.append(switchBar, subContainer);
  showEvidence();
}
