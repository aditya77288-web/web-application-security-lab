import { clear, el } from '../dom.js';
import { copyText } from '../toast.js';

export function renderMethodologyView(container, overview) {
  clear(container);

  const headerPanel = el('section', 'glass-plane');
  headerPanel.append(
    el('h1', 'section-title', 'Methodology, Limitations & Reporting Guidance'),
    el(
      'p',
      'section-desc',
      'Scope documentation and accurate reporting language from the original assessment report.'
    )
  );

  const topGrid = el('section', 'equal-split');

  const objPanel = el('article', 'glass-plane glass-interactive');
  objPanel.append(el('h2', 'section-title', 'Objectives'));
  const objList = el('ul', 'clean-list');
  for (const item of overview.objectives) {
    objList.append(el('li', '', item));
  }
  objPanel.append(objList);

  const retestPanel = el('article', 'glass-plane glass-interactive');
  retestPanel.append(el('h2', 'section-title', 'Remediation & Retest Plan'));
  const retestList = el('ol', 'timeline-list');
  overview.retestPlan.forEach((item, idx) => {
    const li = el('li', 'timeline-step');
    li.append(el('span', 'step-num', String(idx + 1).padStart(2, '0')), el('span', '', item));
    retestList.append(li);
  });
  retestPanel.append(retestList);
  topGrid.append(objPanel, retestPanel);

  const toolsPanel = el('section', 'glass-plane');
  toolsPanel.append(el('h2', 'section-title', 'Tools & Lab Architecture'));
  const tableWrap = el('div', 'table-wrap');
  const table = el('table');
  const thead = el('thead');
  const htr = el('tr');
  htr.append(el('th', '', 'Tool'), el('th', '', 'Purpose'));
  thead.append(htr);
  const tbody = el('tbody');
  for (const row of overview.toolsTable) {
    const tr = el('tr');
    tr.append(el('td', '', row.tool), el('td', '', row.purpose));
    tbody.append(tr);
  }
  table.append(thead, tbody);
  tableWrap.append(table);
  toolsPanel.append(tableWrap);

  const bottomGrid = el('section', 'equal-split');

  const limitPanel = el('article', 'glass-plane glass-interactive');
  limitPanel.append(el('h2', 'section-title', 'Scope Limitations'));
  const limitList = el('ul', 'clean-list');
  for (const item of overview.limitations) {
    limitList.append(el('li', '', item));
  }
  limitPanel.append(limitList);

  const langPanel = el('article', 'glass-plane glass-interactive');
  langPanel.append(
    el('h2', 'section-title', 'Preferred Reporting Language'),
    el('p', 'section-desc', 'Verbatim guidance separating observed facts from conclusions.')
  );
  const quotes = el('div', 'quote-list');
  for (const statement of overview.preferredLanguage) {
    const item = el('div', 'quote-item');
    item.append(el('p', '', statement));
    const btn = el('button', 'btn btn-glass btn-sm', 'Copy Statement');
    btn.type = 'button';
    btn.style.alignSelf = 'flex-start';
    btn.addEventListener('click', () => copyText(statement, 'Reporting statement copied'));
    item.append(btn);
    quotes.append(item);
  }
  langPanel.append(quotes);
  bottomGrid.append(limitPanel, langPanel);

  container.append(headerPanel, topGrid, toolsPanel, bottomGrid);
}
