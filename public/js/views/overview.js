import { clear, el } from '../dom.js';
import {
  formatShortDate,
  formatTimestamp,
  severityClass,
  severityFillClass,
} from '../format.js';

const SVG_NS = 'http://www.w3.org/2000/svg';

function svgEl(tag, attrs = {}) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs)) {
    node.setAttribute(key, String(value));
  }
  return node;
}

function buildSeverityRing(severityDistribution, totalFindings) {
  const total = Math.max(totalFindings, 0);
  const divisor = total || 1;
  const radius = 68;
  const circumference = 2 * Math.PI * radius;
  const gap = total > 1 ? 6 : 0;

  const panel = el('div', 'ring-panel');
  const wrap = el('div', 'ring-wrap');

  const ordered = [
    ['Critical', severityDistribution.Critical || 0, 'ring-seg-critical', 'swatch-critical'],
    ['High', severityDistribution.High || 0, 'ring-seg-high', 'swatch-high'],
    ['Medium', severityDistribution.Medium || 0, 'ring-seg-medium', 'swatch-medium'],
    ['Low', severityDistribution.Low || 0, 'ring-seg-low', 'swatch-low'],
    ['Informational', severityDistribution.Informational || 0, 'ring-seg-inf', 'swatch-inf'],
  ];

  const ariaSummary = ordered.map(([label, cnt]) => `${cnt} ${label}`).join(', ');
  const svg = svgEl('svg', {
    class: 'ring-svg',
    viewBox: '0 0 176 176',
    role: 'img',
    'aria-label': `${total} tracked findings: ${ariaSummary}`,
  });

  svg.append(svgEl('circle', { class: 'ring-track', cx: 88, cy: 88, r: radius }));

  let offset = 0;
  for (const [, count, segClass] of ordered) {
    if (count <= 0) continue;
    const rawLen = (count / divisor) * circumference;
    const drawLen = Math.max(2, rawLen - gap);
    svg.append(
      svgEl('circle', {
        class: `ring-seg ${segClass}`,
        cx: 88,
        cy: 88,
        r: radius,
        'stroke-dasharray': `${drawLen.toFixed(2)} ${circumference.toFixed(2)}`,
        'stroke-dashoffset': `${(-offset).toFixed(2)}`,
      })
    );
    offset += rawLen;
  }

  const center = el('div', 'ring-center');
  center.append(
    el('span', 'ring-number', String(total)),
    el('span', 'ring-caption', total === 1 ? 'Finding' : 'Findings')
  );
  wrap.append(svg, center);

  const legend = el('div', 'ring-legend');
  for (const [label, count, , swatchClass] of ordered) {
    const row = el('div', 'legend-row');
    const left = el('span', 'legend-swatch-label');
    left.append(el('span', `legend-bar ${swatchClass}`), el('span', '', label));
    row.append(left, el('span', '', String(count)));
    legend.append(row);
  }

  panel.append(wrap, legend);
  return panel;
}

function buildDistributionCard(title, description, entries, maxBase) {
  const card = el('article', 'glass-plane glass-interactive');
  card.append(el('h2', 'section-title', title), el('p', 'section-desc', description));

  const list = el('div', 'dist-list');
  const denom = Math.max(maxBase, 1);
  for (const { label, count, fillClass } of entries) {
    const row = el('div', 'dist-row');
    const track = el('div', 'dist-track');
    track.setAttribute('aria-hidden', 'true');
    const fill = el('div', `dist-fill ${fillClass || ''}`.trim());
    const pct = count > 0 ? Math.max(6, Math.round((count / denom) * 100)) : 0;
    fill.style.width = `${pct}%`;
    track.append(fill);
    row.append(el('span', 'dist-label', label), track, el('span', 'dist-count', String(count)));
    list.append(row);
  }

  card.append(list);
  return card;
}

export function renderOverviewView(container, dashboard, actions = {}) {
  clear(container);

  const totals = dashboard?.totals || {};
  const severityDist = dashboard?.severityDistribution || {};
  const statusDist = dashboard?.statusDistribution || {};
  const assessmentStatusDist = dashboard?.assessmentStatusDistribution || {};
  const confirmationDist = dashboard?.confirmationDistribution || {};
  const recentFindings = dashboard?.recentFindings || [];
  const recentActivity = dashboard?.recentActivity || [];

  // Hero Chamber with live SVG severity ring
  const hero = el('section', 'glass-plane glass-interactive hero-chamber');
  const heroMain = el('div');
  heroMain.append(
    el('p', 'hero-kicker', 'SentinelX 2.0 · Live SQLite Workspace'),
    el('h1', 'hero-title', 'Executive Security Dashboard'),
    el(
      'p',
      'hero-subtitle',
      'Real-time assessment coverage, vulnerability intelligence, and remediation posture calculated directly from persisted database records.'
    )
  );

  const metaLine = el('div', 'hero-meta-line');
  const asmCount = totals.assessments ?? 0;
  const openCount = totals.open ?? 0;
  const retestCount = totals.retestCount ?? 0;
  metaLine.append(
    el('span', '', `${asmCount} ${asmCount === 1 ? 'assessment' : 'assessments'}`),
    el('span', '', '·'),
    el('span', '', `${openCount} open ${openCount === 1 ? 'finding' : 'findings'}`),
    el('span', '', '·'),
    el('span', '', `${totals.evidenceCount ?? 0} vault evidence`),
    el('span', '', '·'),
    el('span', '', `${retestCount} ${retestCount === 1 ? 'retest' : 'retests'}`)
  );
  heroMain.append(metaLine);

  const ctaRow = el('div', 'hero-actions');
  const newAsmBtn = el('button', 'btn btn-luminous', 'New Assessment');
  newAsmBtn.type = 'button';
  newAsmBtn.addEventListener('click', () => actions.onNewAssessment?.());

  const newFindingBtn = el('button', 'btn btn-glass', 'New Finding');
  newFindingBtn.type = 'button';
  newFindingBtn.addEventListener('click', () => actions.onNewFinding?.());

  const reportLink = el('a', 'btn btn-glass', 'Original Report (.docx)');
  reportLink.href = '/api/report';

  ctaRow.append(newAsmBtn, newFindingBtn, reportLink);
  heroMain.append(ctaRow);

  hero.append(heroMain, buildSeverityRing(severityDist, totals.findings ?? 0));

  // Primary Executive Stat Ribbon (100% live counts)
  const ribbon = el('section', 'glass-plane stat-ribbon stat-ribbon-5');
  for (const [value, label, sub] of [
    [
      String(totals.assessments ?? 0),
      'Total Assessments',
      `${totals.activeAssessments ?? 0} active · ${totals.completedAssessments ?? 0} completed`,
    ],
    [
      String(totals.findings ?? 0),
      'Total Findings',
      `${confirmationDist.Confirmed ?? 0} confirmed · ${confirmationDist.Provisional ?? 0} provisional`,
    ],
    [
      String((totals.critical ?? 0) + (totals.high ?? 0)),
      'Critical & High',
      `${totals.critical ?? 0} critical · ${totals.high ?? 0} high`,
    ],
    [
      String(totals.open ?? 0),
      'Open Findings',
      `${totals.inRemediation ?? 0} in remediation · ${totals.retestPending ?? 0} retest`,
    ],
    [
      String(totals.verifiedFixed ?? 0),
      'Verified Fixed',
      `${totals.medium ?? 0} medium · ${totals.low ?? 0} low · ${totals.informational ?? 0} info`,
    ],
  ]) {
    const cell = el('div', 'stat-cell');
    cell.append(
      el('span', 'stat-value', value),
      el('span', 'stat-label', label),
      el('span', 'stat-sub', sub)
    );
    ribbon.append(cell);
  }

  // Distributions Split
  const distGrid = el('section', 'equal-split');
  distGrid.append(
    buildDistributionCard(
      'Severity Distribution',
      'Breakdown across all persisted vulnerability and test-outcome records.',
      [
        { label: 'Critical', count: severityDist.Critical || 0, fillClass: severityFillClass('Critical') },
        { label: 'High', count: severityDist.High || 0, fillClass: severityFillClass('High') },
        { label: 'Medium', count: severityDist.Medium || 0, fillClass: severityFillClass('Medium') },
        { label: 'Low', count: severityDist.Low || 0, fillClass: severityFillClass('Low') },
        { label: 'Informational', count: severityDist.Informational || 0, fillClass: severityFillClass('Informational') },
      ],
      totals.findings || 0
    ),
    buildDistributionCard(
      'Remediation & Finding Status',
      'Live workflow distribution from Open through Verified Fixed.',
      [
        { label: 'Open', count: statusDist.Open || 0, fillClass: 'fill-medium' },
        { label: 'In Remediation', count: statusDist['In Remediation'] || 0, fillClass: 'fill-low' },
        { label: 'Retest Pending', count: statusDist['Retest Pending'] || 0, fillClass: 'fill-info' },
        { label: 'Verified Fixed', count: statusDist['Verified Fixed'] || 0, fillClass: 'fill-ok' },
        { label: 'Accepted Risk', count: statusDist['Accepted Risk'] || 0, fillClass: 'fill-high' },
        { label: 'False Positive', count: statusDist['False Positive'] || 0, fillClass: 'fill-info' },
      ],
      totals.findings || 0
    )
  );

  // Recent Findings + Recent Activity split
  const bottomSplit = el('section', 'editorial-split');

  const recentPanel = el('article', 'glass-plane');
  const recentHead = el('div', 'section-heading-row');
  const recentTitleWrap = el('div');
  recentTitleWrap.append(
    el('h2', 'section-title', 'Recent Findings & Test Outcomes'),
    el('p', 'section-desc', 'Select any record to inspect evidence, classification, or CVSS status.')
  );
  const viewAllBtn = el('button', 'btn btn-glass btn-sm', 'View All Findings');
  viewAllBtn.type = 'button';
  viewAllBtn.addEventListener('click', () => actions.navigate?.('findings'));
  recentHead.append(recentTitleWrap, viewAllBtn);
  recentPanel.append(recentHead);

  const tableWrap = el('div', 'table-wrap');
  const table = el('table');
  const thead = el('thead');
  const htr = el('tr');
  htr.append(
    el('th', '', 'Finding'),
    el('th', '', 'Severity'),
    el('th', '', 'State'),
    el('th', '', 'Status'),
    el('th', '', 'CVSS')
  );
  thead.append(htr);
  const tbody = el('tbody');

  if (recentFindings.length === 0) {
    const tr = el('tr');
    const td = el('td', 'empty-state', 'No findings recorded yet. Create your first finding to populate this table.');
    td.colSpan = 5;
    tr.append(td);
    tbody.append(tr);
  } else {
    for (const f of recentFindings) {
      const tr = el('tr', 'row-link');
      const titleTd = el('td');
      const titleBtn = el('button', 'table-title-btn', f.title);
      titleBtn.type = 'button';
      titleBtn.addEventListener('click', () => actions.onOpenFinding?.(f.id));
      titleTd.append(
        titleBtn,
        el('span', 'cell-sub', `${f.id} · ${f.assessmentName || f.assessmentId} · ${formatShortDate(f.discoveryDate || f.createdAt)}`)
      );

      const sevTd = el('td');
      sevTd.append(el('span', `state-text ${severityClass(f.severity)}`, f.severity));

      const confTd = el('td', '', f.confirmationState);
      const statusTd = el('td', '', f.status);
      const cvssTd = el(
        'td',
        'field-mono',
        f.cvssScore !== null && f.cvssScore !== undefined ? f.cvssScore.toFixed(1) : 'Unscored'
      );

      tr.append(titleTd, sevTd, confTd, statusTd, cvssTd);
      tbody.append(tr);
    }
  }

  table.append(thead, tbody);
  tableWrap.append(table);
  recentPanel.append(tableWrap);

  // Activity Feed + Assessment status breakdown summary
  const activityPanel = el('article', 'glass-plane');
  const actHead = el('div', 'section-heading-row');
  const actTitleWrap = el('div');
  actTitleWrap.append(
    el('h2', 'section-title', 'Recent Activity'),
    el('p', 'section-desc', 'Audit log persisted in SQLite.')
  );
  const asmBtn = el('button', 'btn btn-glass btn-sm', 'Assessments');
  asmBtn.type = 'button';
  asmBtn.addEventListener('click', () => actions.navigate?.('assessments'));
  actHead.append(actTitleWrap, asmBtn);
  activityPanel.append(actHead);

  if (recentActivity.length === 0) {
    activityPanel.append(el('p', 'empty-state', 'No activity recorded yet.'));
  } else {
    const feed = el('ul', 'activity-list');
    for (const entry of recentActivity) {
      const li = el('li', 'activity-item');
      const dotClass =
        entry.action === 'deleted'
          ? 'activity-dot dot-deleted'
          : entry.entityType === 'finding'
            ? 'activity-dot dot-finding'
            : 'activity-dot';
      const body = el('div');
      body.append(
        el('p', 'activity-summary', entry.summary),
        el('p', 'activity-meta', `${entry.entityId} · ${entry.action} · ${formatTimestamp(entry.createdAt)}`)
      );
      li.append(el('span', dotClass), body);
      feed.append(li);
    }
    activityPanel.append(feed);
  }

  bottomSplit.append(recentPanel, activityPanel);

  // Compact assessment status summary ribbon
  const asmRibbon = el('section', 'glass-plane stat-ribbon stat-ribbon-5');
  for (const statusName of ['Draft', 'Planned', 'In Progress', 'Completed', 'Archived']) {
    const cell = el('div', 'stat-cell');
    cell.append(
      el('span', 'stat-value', String(assessmentStatusDist[statusName] || 0)),
      el('span', 'stat-label', statusName),
      el('span', 'stat-sub', 'Assessments')
    );
    asmRibbon.append(cell);
  }

  const notice = el(
    'div',
    'notice-strip',
    'Authorization rule: Every target registered in SentinelX requires explicit authorization confirmation. Original OWASP Juice Shop findings (F-01 provisional Medium, T-02 not demonstrated Informational) remain preserved without fabricated CVSS scores.'
  );

  container.append(hero, ribbon, distGrid, bottomSplit, asmRibbon, notice);
}
