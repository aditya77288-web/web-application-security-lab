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
  cvssTab.type = 'button';
  cvssTab.setAttribute('role', 'tab');

  const sqlTab = el('button', 'seg-btn', 'SQL Injection Lab');
  sqlTab.type = 'button';
  sqlTab.setAttribute('role', 'tab');

  segmented.append(cvssTab, sqlTab);
  row.append(titleWrap, segmented);
  switchBar.append(row);

  const subContainer = el('div', 'subview-stack');

  const showCvss = () => {
    cvssTab.classList.add('is-active');
    cvssTab.setAttribute('aria-selected', 'true');
    sqlTab.classList.remove('is-active');
    sqlTab.setAttribute('aria-selected', 'false');
    renderCvssView(subContainer, { onCreateFindingWithCvss });
  };

  const showSql = () => {
    sqlTab.classList.add('is-active');
    sqlTab.setAttribute('aria-selected', 'true');
    cvssTab.classList.remove('is-active');
    cvssTab.setAttribute('aria-selected', 'false');
    renderSqlLabView(subContainer, demoData);
  };

  cvssTab.addEventListener('click', showCvss);
  sqlTab.addEventListener('click', showSql);

  container.append(switchBar, subContainer);

  if (initialTab === 'sql-lab') showSql();
  else showCvss();

  return { showCvss, showSql };
}
