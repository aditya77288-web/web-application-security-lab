import { clear, el } from '../dom.js';
import { renderCvssView } from './cvss.js';
import { renderSqlLabView } from './sqlLab.js';

export function renderToolsView(container, { demoData, initialTab = 'cvss', onCreateFindingWithCvss }) {
  clear(container);

  const switchBar = el('section', 'glass-plane');
  const row = el('div', 'section-heading-row');
  const titleWrap = el('div');
  titleWrap.append(
    el('h1', 'section-title', 'Security Assessment Tools'),
    el(
      'p',
      'section-desc',
      'Official FIRST CVSS v3.1 Base Score Calculator and isolated parameterized SQL injection demonstration.'
    )
  );

  const segmented = el('div', 'segmented');
  segmented.setAttribute('role', 'tablist');
  segmented.setAttribute('aria-label', 'Security tools');

  const cvssTab = el('button', 'seg-btn', 'CVSS 3.1 Calculator');
  cvssTab.id = 'tools-tab-cvss';
  cvssTab.type = 'button';
  cvssTab.setAttribute('role', 'tab');
  cvssTab.setAttribute('aria-controls', 'tools-panel');

  const sqlTab = el('button', 'seg-btn', 'SQL Injection Lab');
  sqlTab.id = 'tools-tab-sql';
  sqlTab.type = 'button';
  sqlTab.setAttribute('role', 'tab');
  sqlTab.setAttribute('aria-controls', 'tools-panel');

  segmented.append(cvssTab, sqlTab);
  row.append(titleWrap, segmented);
  switchBar.append(row);

  const subContainer = el('div', 'subview-stack');
  subContainer.id = 'tools-panel';
  subContainer.setAttribute('role', 'tabpanel');

  const showCvss = ({ focusTab = false } = {}) => {
    cvssTab.classList.add('is-active');
    cvssTab.setAttribute('aria-selected', 'true');
    cvssTab.tabIndex = 0;
    sqlTab.classList.remove('is-active');
    sqlTab.setAttribute('aria-selected', 'false');
    sqlTab.tabIndex = -1;
    subContainer.setAttribute('aria-labelledby', cvssTab.id);
    renderCvssView(subContainer, { onCreateFindingWithCvss });
    if (focusTab) cvssTab.focus();
  };

  const showSql = ({ focusTab = false } = {}) => {
    sqlTab.classList.add('is-active');
    sqlTab.setAttribute('aria-selected', 'true');
    sqlTab.tabIndex = 0;
    cvssTab.classList.remove('is-active');
    cvssTab.setAttribute('aria-selected', 'false');
    cvssTab.tabIndex = -1;
    subContainer.setAttribute('aria-labelledby', sqlTab.id);
    renderSqlLabView(subContainer, demoData);
    if (focusTab) sqlTab.focus();
  };

  cvssTab.addEventListener('click', () => showCvss());
  sqlTab.addEventListener('click', () => showSql());
  segmented.addEventListener('keydown', (event) => {
    if (['ArrowRight', 'ArrowLeft', 'Home', 'End'].includes(event.key)) {
      event.preventDefault();
      if (event.key === 'Home') showCvss({ focusTab: true });
      else if (event.key === 'End') showSql({ focusTab: true });
      else if (document.activeElement === cvssTab) showSql({ focusTab: true });
      else showCvss({ focusTab: true });
    }
  });

  container.append(switchBar, subContainer);

  if (initialTab === 'sql-lab') showSql();
  else showCvss();

  return { showCvss, showSql };
}
