import {
  fetchAssessments,
  fetchDashboard,
  fetchFindings,
  fetchReference,
  fetchReports,
  fetchRetestDashboard,
  fetchRetests,
  fetchVaultEvidence,
  requestJson,
} from './api.js';
import { clear, el, renderSkeletons } from './dom.js';
import { initModal, trapFocusInDialog } from './modal.js';
import { initThemeToggle } from './theme.js';
import { copyText, showToast } from './toast.js';
import { renderArchiveView } from './views/archive.js';
import {
  openAssessmentFormModal,
  renderAssessmentsView,
} from './views/assessments.js';
import {
  openFindingDetailModal,
  openFindingFormModal,
  renderFindingsView,
} from './views/findings.js';
import { renderOverviewView } from './views/overview.js';
import { renderReportsView } from './views/reports.js';
import {
  openCreateRetestModal,
  openRetestDetailModal,
  renderRetestingView,
} from './views/retesting.js';
import { renderToolsView } from './views/tools.js';
import { openEvidenceDetailModal, renderVaultView } from './views/vault.js';

const VALID_VIEWS = new Set([
  'overview',
  'assessments',
  'findings',
  'vault',
  'retesting',
  'reports',
  'tools',
  'archive',
]);

const state = {
  activeView: 'overview',
  dashboard: null,
  reference: null,
  assessments: [],
  findings: [],
  vaultEvidence: [],
  retestDashboard: null,
  retests: [],
  reports: [],
  reportStats: null,
  overview: null,
  evidenceItems: [],
  toolsController: null,
  lightboxIndex: -1,
};

function updateNavLens() {
  const lens = document.getElementById('nav-lens');
  const activeTab = document.querySelector(`.nav-tab[data-view="${state.activeView}"]`);
  if (!lens || !activeTab || activeTab.offsetWidth === 0) {
    return;
  }
  lens.style.width = `${activeTab.offsetWidth}px`;
  lens.style.transform = `translate3d(${activeTab.offsetLeft}px, 0, 0)`;
}

function navigate(rawViewId, { focusView = false } = {}) {
  let viewId = rawViewId;
  // Back-compat aliases for direct navigation into grouped Tools tabs
  if (rawViewId === 'cvss') {
    viewId = 'tools';
    state.toolsController?.showCvss?.();
  } else if (rawViewId === 'sql-lab') {
    viewId = 'tools';
    state.toolsController?.showSql?.();
  }

  if (!VALID_VIEWS.has(viewId)) return;
  state.activeView = viewId;

  document.querySelectorAll('.nav-tab').forEach((btn) => {
    const isCurrent = btn.dataset.view === viewId;
    btn.classList.toggle('is-active', isCurrent);
    if (isCurrent) btn.setAttribute('aria-current', 'page');
    else btn.removeAttribute('aria-current');
  });

  document.querySelectorAll('.dock-btn').forEach((btn) => {
    const isCurrent = btn.dataset.view === viewId;
    btn.classList.toggle('is-active', isCurrent);
    if (isCurrent) btn.setAttribute('aria-current', 'page');
    else btn.removeAttribute('aria-current');
  });

  let activePanel = null;
  document.querySelectorAll('.view-panel').forEach((panel) => {
    const isActive = panel.id === `view-${viewId}`;
    panel.classList.toggle('is-active', isActive);
    if (isActive) activePanel = panel;
  });

  updateNavLens();
  window.scrollTo({ top: 0, behavior: 'smooth' });

  const viewLabel = activePanel?.getAttribute('aria-label') || viewId;
  const announcer = document.getElementById('view-announcer');
  if (announcer) {
    announcer.textContent = '';
    requestAnimationFrame(() => {
      announcer.textContent = `${viewLabel} view`;
    });
  }

  if (focusView && activePanel) {
    const heading = activePanel.querySelector('h1');
    if (heading) {
      heading.setAttribute('tabindex', '-1');
      heading.focus({ preventScroll: true });
    } else {
      document.getElementById('workspace-main')?.focus({ preventScroll: true });
    }
  }
}

function setupPointerRefraction() {
  if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
    return;
  }

  document.addEventListener(
    'pointermove',
    (event) => {
      const target =
        event.target instanceof Element ? event.target.closest('.glass-interactive') : null;
      if (!target) return;
      const rect = target.getBoundingClientRect();
      target.style.setProperty('--mx', `${(event.clientX - rect.left).toFixed(1)}px`);
      target.style.setProperty('--my', `${(event.clientY - rect.top).toFixed(1)}px`);
    },
    { passive: true }
  );
}

function setupLightbox() {
  const dialog = document.getElementById('lightbox-dialog');
  const closeBtn = document.getElementById('lightbox-close');
  const prevBtn = document.getElementById('lightbox-prev');
  const nextBtn = document.getElementById('lightbox-next');
  const copyHashBtn = document.getElementById('lightbox-copy-hash');
  let lightboxTrigger = null;

  const restoreLightboxFocus = () => {
    const target = lightboxTrigger;
    lightboxTrigger = null;
    if (target && target.isConnected && typeof target.focus === 'function') {
      target.focus();
    }
  };

  const showAt = (index) => {
    if (state.evidenceItems.length === 0) return;
    const total = state.evidenceItems.length;
    state.lightboxIndex = (index + total) % total;
    const item = state.evidenceItems[state.lightboxIndex];

    document.getElementById('lightbox-title').textContent = item.title;
    document.getElementById('lightbox-subtitle').textContent = `${item.displayName} · ${item.status}`;
    const img = document.getElementById('lightbox-image');
    img.src = item.url;
    img.alt = item.title;
    document.getElementById('lightbox-caption').textContent = `${item.summary} ${item.interpretation}`;
    document.getElementById('lightbox-hash').textContent = item.sha256
      ? `SHA-256: ${item.sha256}`
      : 'SHA-256 unavailable';
    copyHashBtn.hidden = !item.sha256;
    if (!dialog.open) {
      if (document.activeElement instanceof HTMLElement) {
        lightboxTrigger = document.activeElement;
      }
      dialog.showModal();
      closeBtn.focus();
    }
  };

  const closeLightbox = () => {
    if (dialog.open) dialog.close();
    restoreLightboxFocus();
  };

  closeBtn.addEventListener('click', closeLightbox);
  prevBtn.addEventListener('click', () => showAt(state.lightboxIndex - 1));
  nextBtn.addEventListener('click', () => showAt(state.lightboxIndex + 1));
  copyHashBtn.addEventListener('click', () => {
    const item = state.evidenceItems[state.lightboxIndex];
    if (item?.sha256) copyText(item.sha256, 'SHA-256 checksum copied');
  });

  dialog.addEventListener('click', (event) => {
    if (event.target === dialog) closeLightbox();
  });
  dialog.addEventListener('cancel', () => {
    requestAnimationFrame(restoreLightboxFocus);
  });

  dialog.addEventListener('keydown', (event) => {
    trapFocusInDialog(dialog, event);
    if (event.key === 'ArrowLeft') showAt(state.lightboxIndex - 1);
    if (event.key === 'ArrowRight') showAt(state.lightboxIndex + 1);
  });

  return {
    openByItem: (item) => {
      const idx = state.evidenceItems.findIndex((entry) => entry.id === item.id);
      showAt(idx >= 0 ? idx : 0);
    },
    openById: (id) => {
      const idx = state.evidenceItems.findIndex((entry) => entry.id === id);
      if (idx >= 0) showAt(idx);
    },
  };
}

function showLoadError(message, onRetry) {
  const banner = document.getElementById('global-error');
  clear(banner);
  banner.hidden = false;
  banner.append(el('span', '', message));
  const retryBtn = el('button', 'btn btn-glass btn-sm', 'Retry');
  retryBtn.type = 'button';
  retryBtn.addEventListener('click', () => {
    banner.hidden = true;
    onRetry();
  });
  banner.append(retryBtn);
}

function renderDynamicViews(lightbox) {
  const overviewEl = document.getElementById('view-overview');
  const assessmentsEl = document.getElementById('view-assessments');
  const findingsEl = document.getElementById('view-findings');
  const vaultEl = document.getElementById('view-vault');
  const retestingEl = document.getElementById('view-retesting');
  const reportsEl = document.getElementById('view-reports');

  const onRefresh = () => refreshDynamicData(lightbox);

  const openVaultItem = (evId) =>
    openEvidenceDetailModal(evId, {
      assessments: state.assessments,
      findings: state.findings,
      retests: state.retests,
      reference: state.reference,
      onRefresh,
    });

  const openRetest = (rtId) =>
    openRetestDetailModal(rtId, {
      reference: state.reference,
      onRefresh,
    });

  const createRetestForFinding = (findingId) =>
    openCreateRetestModal({
      findings: state.findings,
      evidenceItems: state.vaultEvidence,
      reference: state.reference,
      prefillFindingId: findingId,
      onSaved: onRefresh,
    });

  const openFinding = (id) =>
    openFindingDetailModal(id, {
      assessments: state.assessments,
      reference: state.reference,
      onChanged: onRefresh,
      openEvidenceById: lightbox.openById,
      onOpenVaultItem: openVaultItem,
      onOpenRetest: openRetest,
      onCreateRetest: createRetestForFinding,
      navigate,
    });

  const openNewFinding = (prefill = {}) =>
    openFindingFormModal({
      assessments: state.assessments,
      reference: state.reference,
      prefill,
      onSaved: onRefresh,
    });

  renderOverviewView(overviewEl, state.dashboard, {
    navigate,
    onNewAssessment: () =>
      openAssessmentFormModal({ reference: state.reference, onSaved: onRefresh }),
    onNewFinding: () => openNewFinding(),
    onOpenFinding: openFinding,
  });

  renderAssessmentsView(assessmentsEl, state.assessments, state.reference, {
    onRefresh,
    onAddFindingForAssessment: (assessmentId) => openNewFinding({ assessmentId }),
    onOpenFinding: openFinding,
  });

  renderFindingsView(findingsEl, state.findings, state.assessments, state.reference, {
    onRefresh,
    openEvidenceById: lightbox.openById,
    onOpenVaultItem: openVaultItem,
    onOpenRetest: openRetest,
    onCreateRetest: createRetestForFinding,
    navigate,
  });

  renderVaultView(vaultEl, state.vaultEvidence, {
    assessments: state.assessments,
    findings: state.findings,
    retests: state.retests,
    reference: state.reference,
    onRefresh,
  });

  renderRetestingView(retestingEl, state.retestDashboard, state.retests, {
    findings: state.findings,
    evidenceItems: state.vaultEvidence,
    reference: state.reference,
    onRefresh,
  });

  renderReportsView(reportsEl, state.reports, state.reportStats, {
    assessments: state.assessments,
    reference: state.reference,
    onRefresh,
  });
}

async function refreshDynamicData(lightbox) {
  try {
    const [dashboard, assessmentsPayload, findingsPayload, vaultPayload, retestDash, retestsPayload, reportsPayload] =
      await Promise.all([
        fetchDashboard(),
        fetchAssessments({ sort: 'newest' }),
        fetchFindings({ sort: 'severity' }),
        fetchVaultEvidence({ sort: 'newest' }),
        fetchRetestDashboard(),
        fetchRetests({ sort: 'newest' }),
        fetchReports({ sort: 'newest' }),
      ]);
    state.dashboard = dashboard;
    state.assessments = assessmentsPayload.items || [];
    state.findings = findingsPayload.items || [];
    state.vaultEvidence = vaultPayload.items || [];
    state.retestDashboard = retestDash;
    state.retests = retestsPayload.items || [];
    state.reports = reportsPayload.items || [];
    state.reportStats = reportsPayload.stats || null;
    renderDynamicViews(lightbox);
  } catch (err) {
    showToast(err?.message || 'Failed to refresh workspace data', 'error');
  }
}

async function loadWorkspace(lightbox) {
  const overviewEl = document.getElementById('view-overview');
  const toolsEl = document.getElementById('view-tools');
  const archiveEl = document.getElementById('view-archive');

  renderSkeletons(overviewEl, 3);

  try {
    const [
      dashboard,
      reference,
      assessmentsPayload,
      findingsPayload,
      vaultPayload,
      retestDash,
      retestsPayload,
      reportsPayload,
      overview,
      evidencePayload,
      demoData,
    ] = await Promise.all([
      fetchDashboard(),
      fetchReference(),
      fetchAssessments({ sort: 'newest' }),
      fetchFindings({ sort: 'severity' }),
      fetchVaultEvidence({ sort: 'newest' }),
      fetchRetestDashboard(),
      fetchRetests({ sort: 'newest' }),
      fetchReports({ sort: 'newest' }),
      requestJson('/api/overview'),
      requestJson('/api/evidence'),
      requestJson('/api/sql-demo'),
    ]);

    state.dashboard = dashboard;
    state.reference = reference;
    state.assessments = assessmentsPayload.items || [];
    state.findings = findingsPayload.items || [];
    state.vaultEvidence = vaultPayload.items || [];
    state.retestDashboard = retestDash;
    state.retests = retestsPayload.items || [];
    state.reports = reportsPayload.items || [];
    state.reportStats = reportsPayload.stats || null;
    state.overview = overview;
    state.evidenceItems = evidencePayload.items || [];

    const onRefresh = () => refreshDynamicData(lightbox);

    renderDynamicViews(lightbox);
    state.toolsController = renderToolsView(toolsEl, {
      demoData,
      initialTab: 'cvss',
      onCreateFindingWithCvss: (prefill) =>
        openFindingFormModal({
          assessments: state.assessments,
          reference: state.reference,
          prefill,
          onSaved: async () => {
            await onRefresh();
            navigate('findings');
          },
        }),
    });
    renderArchiveView(archiveEl, state.evidenceItems, state.overview, lightbox.openByItem);
    document.getElementById('global-error').hidden = true;
  } catch (err) {
    clear(overviewEl);
    showLoadError(
      err.message || 'Unable to load assessment data from the server.',
      () => loadWorkspace(lightbox)
    );
    showToast('Failed to load workspace data', 'error');
  }
}

function init() {
  initThemeToggle(document.getElementById('theme-toggle'), (theme) => {
    showToast(`Switched to ${theme} theme`);
  });

  initModal();

  document.querySelectorAll('.nav-tab, .dock-btn').forEach((btn) => {
    btn.addEventListener('click', () => navigate(btn.dataset.view, { focusView: true }));
  });

  document.querySelectorAll('[data-view-link]').forEach((link) => {
    link.addEventListener('click', (event) => {
      event.preventDefault();
      navigate(link.dataset.viewLink, { focusView: true });
    });
  });

  window.addEventListener('resize', updateNavLens);
  if (document.fonts && document.fonts.ready) {
    document.fonts.ready.then(updateNavLens);
  }

  setupPointerRefraction();
  const lightbox = setupLightbox();

  requestAnimationFrame(updateNavLens);
  loadWorkspace(lightbox);
}

init();
