import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../src/app.js';

const require = createRequire(import.meta.url);
const axe = require('axe-core');

function loadPlaywright() {
  for (const candidate of ['playwright-core', 'playwright', '/usr/local/share/bun-global/node_modules/playwright-core']) {
    try {
      return require(candidate);
    } catch {
      // try next candidate
    }
  }
  throw new Error('Playwright is not installed. Install playwright-core or run in an environment with Chromium.');
}

function getArgValue(flag) {
  const idx = process.argv.indexOf(flag);
  return idx !== -1 && idx + 1 < process.argv.length ? process.argv[idx + 1] : null;
}

function srgbToLinear(c) {
  const n = c / 255;
  return n <= 0.03928 ? n / 12.92 : Math.pow((n + 0.055) / 1.055, 2.4);
}

function relLuminance([r, g, b]) {
  return 0.2126 * srgbToLinear(r) + 0.7152 * srgbToLinear(g) + 0.0722 * srgbToLinear(b);
}

function contrastRatio(fg, bg) {
  const l1 = relLuminance(fg);
  const l2 = relLuminance(bg);
  const hi = Math.max(l1, l2);
  const lo = Math.min(l1, l2);
  return Number(((hi + 0.05) / (lo + 0.05)).toFixed(2));
}

function parseRgb(str) {
  const m = String(str).match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : [0, 0, 0];
}

// Measure rendered pixel contrast by hiding only text pixels (color: transparent) momentarily,
// taking a tiny clipped PNG screenshot, and reading the background RGB at the element's center
// via an in-page offscreen canvas using data URI decode? Wait — CSP blocks data: img if not allowed,
// so instead we sample using a clean temporary helper page or PNG inflate in Node!
import zlib from 'node:zlib';

function decodePngCenterRgb(pngBuf) {
  let offset = 8;
  let width = 0;
  let height = 0;
  let bitDepth = 8;
  let colorType = 6;
  const idatChunks = [];
  while (offset < pngBuf.length) {
    const len = pngBuf.readUInt32BE(offset);
    const type = pngBuf.subarray(offset + 4, offset + 8).toString('ascii');
    const data = pngBuf.subarray(offset + 8, offset + 8 + len);
    if (type === 'IHDR') {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      bitDepth = data[8];
      colorType = data[9];
    } else if (type === 'IDAT') {
      idatChunks.push(data);
    } else if (type === 'IEND') {
      break;
    }
    offset += 12 + len;
  }
  if (bitDepth !== 8 || (colorType !== 6 && colorType !== 2)) {
    throw new Error(`Unsupported PNG format: bitDepth=${bitDepth}, colorType=${colorType}`);
  }
  const bpp = colorType === 6 ? 4 : 3;
  const stride = width * bpp;
  const raw = zlib.inflateSync(Buffer.concat(idatChunks));
  const recon = Buffer.alloc(height * stride);
  const paeth = (a, b, c) => {
    const p = a + b - c;
    const pa = Math.abs(p - a);
    const pb = Math.abs(p - b);
    const pc = Math.abs(p - c);
    return pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
  };
  for (let y = 0; y < height; y += 1) {
    const filter = raw[y * (stride + 1)];
    const rowIn = y * (stride + 1) + 1;
    const rowOut = y * stride;
    for (let x = 0; x < stride; x += 1) {
      const a = x >= bpp ? recon[rowOut + x - bpp] : 0;
      const b = y > 0 ? recon[rowOut - stride + x] : 0;
      const c = y > 0 && x >= bpp ? recon[rowOut - stride + x - bpp] : 0;
      const val = raw[rowIn + x];
      if (filter === 0) recon[rowOut + x] = val;
      else if (filter === 1) recon[rowOut + x] = (val + a) & 0xff;
      else if (filter === 2) recon[rowOut + x] = (val + b) & 0xff;
      else if (filter === 3) recon[rowOut + x] = (val + Math.floor((a + b) / 2)) & 0xff;
      else recon[rowOut + x] = (val + paeth(a, b, c)) & 0xff;
    }
  }
  const cx = Math.floor(width / 2);
  const cy = Math.floor(height / 2);
  const idx = cy * stride + cx * bpp;
  return [recon[idx], recon[idx + 1], recon[idx + 2]];
}

async function measureContrastList(page, items) {
  const results = [];
  for (const item of items) {
    const info = await page.evaluate((sel) => {
      const el = document.querySelector(sel);
      if (!el) return null;
      if (!el.closest('.floating-nav') && !el.closest('.mobile-dock')) {
        el.scrollIntoView({ block: 'center', behavior: 'instant' });
      }
      const rect = el.getBoundingClientRect();
      if (rect.width < 2 || rect.height < 2) return null;
      const cs = window.getComputedStyle(el);
      return {
        color: cs.color,
        fontSize: cs.fontSize,
        fontWeight: cs.fontWeight,
        x: Math.max(0, Math.floor(rect.left + rect.width * 0.2)),
        y: Math.max(0, Math.floor(rect.top + rect.height * 0.5)),
        w: Math.max(4, Math.min(20, Math.floor(rect.width * 0.6))),
        h: Math.max(4, Math.min(16, Math.floor(rect.height * 0.6))),
        left: Math.max(0, Math.floor(rect.left)),
        top: Math.max(0, Math.floor(rect.top)),
        width: Math.max(4, Math.floor(rect.width)),
        height: Math.max(4, Math.floor(rect.height)),
      };
    }, item.selector);
    if (!info) continue;

    // Sample background directly underneath the text center by momentarily making text transparent
    // (preserving all backdrop-filter glass surfaces and gradient fills untouched).
    await page.evaluate((sel) => {
      const el = document.querySelector(sel);
      if (!el) return;
      el.dataset._origColor = el.style.color || '';
      el.style.color = 'transparent';
    }, item.selector);
    await page.waitForTimeout(40);
    // Sample the element's right-side padding, not the glyph at its center.
    // This avoids treating the text's own anti-aliased pixels as the background.
    const clipX = Math.max(0, Math.floor(info.left + info.width - 8));
    const clipY = Math.max(0, Math.floor(info.top + info.height / 2) - 4);
    const png = await page.screenshot({
      type: 'png',
      clip: { x: clipX, y: clipY, width: 8, height: 8 },
    });
    await page.evaluate((sel) => {
      const el = document.querySelector(sel);
      if (!el) return;
      el.style.color = el.dataset._origColor || '';
      delete el.dataset._origColor;
    }, item.selector);

    const bg = decodePngCenterRgb(png);
    const fg = parseRgb(info.color);
    results.push({
      name: item.name,
      fg: `rgb(${fg[0]}, ${fg[1]}, ${fg[2]})`,
      bg: `rgb(${bg[0]}, ${bg[1]}, ${bg[2]})`,
      fontSize: info.fontSize,
      fontWeight: info.fontWeight,
      ratio: contrastRatio(fg, bg),
    });
  }
  return results;
}

async function runAxe(page, label) {
  const res = await page.evaluate(async () => {
    return window.axe.run(document, {
      runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'best-practice'] },
    });
  });
  return {
    label,
    violations: res.violations.map((v) => ({
      id: v.id,
      impact: v.impact,
      help: v.help,
      count: v.nodes.length,
      targets: v.nodes.map((n) => n.target.join(' ')),
    })),
    passesCount: res.passes.length,
    incompleteCount: res.incomplete.length,
  };
}

async function main() {
  const jsonOut = getArgValue('--json');
  const { chromium } = loadPlaywright();
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinelx-a11y-'));
  const app = createApp({
    dbPath: path.join(tempDir, 'a11y.db'),
    vaultDir: path.join(tempDir, 'vault'),
    reportsDir: path.join(tempDir, 'reports'),
  });

  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const browser = await chromium.launch({ headless: true });

  const report = {
    axe: [],
    contrast: {},
    keyboard: {},
    consoleErrors: [],
    failedRequests: [],
    externalRequests: [],
    overflowIssues: [],
  };

  try {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    // Inject axe-core via init script so strict CSP (script-src 'self') remains 100% untouched
    await context.addInitScript({ content: axe.source });
    const page = await context.newPage();

    page.on('console', (msg) => {
      if (msg.type() === 'error') report.consoleErrors.push(msg.text());
    });
    page.on('pageerror', (err) => report.consoleErrors.push(String(err)));
    page.on('requestfailed', (req) => report.failedRequests.push(`${req.method()} ${req.url()} (${req.failure()?.errorText})`));
    page.on('request', (req) => {
      const u = req.url();
      if (u.startsWith('http://') || u.startsWith('https://')) {
        if (!u.startsWith(baseUrl)) report.externalRequests.push(u);
      }
    });

    await page.goto(baseUrl, { waitUntil: 'networkidle' });
    await page.waitForSelector('.hero-chamber');
    await page.waitForTimeout(250);

    // 1. Dark theme contrast (desktop top + bottom)
    const topTargets = [
      { name: 'hero-kicker', selector: '.hero-kicker' },
      { name: 'hero-subtitle', selector: '.hero-subtitle' },
      { name: 'hero-meta-line', selector: '.hero-meta-line' },
      { name: 'ring-caption', selector: '.ring-caption' },
      { name: 'ring-legend-label', selector: '.ring-legend .legend-row:first-child .legend-swatch-label span:last-child' },
      { name: 'ring-legend-count', selector: '.ring-legend .legend-row:first-child > span:last-child' },
      { name: 'stat-label', selector: '.stat-cell .stat-label' },
      { name: 'stat-sub', selector: '.stat-cell .stat-sub' },
      { name: 'nav-tab-inactive', selector: '.nav-tab[data-view="findings"]' },
      { name: 'nav-tab-active', selector: '.nav-tab.is-active' },
      { name: 'btn-luminous', selector: '.hero-actions .btn-luminous' },
      { name: 'btn-glass', selector: '.hero-actions .btn-glass' },
    ];
    const bottomTargets = [
      { name: 'dist-label', selector: '.dist-label' },
      { name: 'dist-count', selector: '.dist-count' },
      { name: 'table-th', selector: '#view-overview table thead th' },
      { name: 'cell-sub', selector: '#view-overview .cell-sub' },
      { name: 'activity-meta', selector: '#view-overview .activity-meta' },
      { name: 'footer-capsule', selector: '.footer-capsule span' },
    ];

    report.contrast.darkTop = await measureContrastList(page, topTargets);
    report.contrast.darkBottom = await measureContrastList(page, bottomTargets);
    await page.evaluate(() => window.scrollTo(0, 0));

    // 2. Scan all views in dark theme
    report.axe.push(await runAxe(page, 'dashboard-dark'));
    for (const view of ['assessments', 'findings', 'vault', 'retesting', 'reports', 'tools', 'archive']) {
      await page.click(`.nav-tab[data-view="${view}"]`);
      await page.waitForTimeout(200);
      report.axe.push(await runAxe(page, `${view}-dark`));
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
      if (overflow) report.overflowIssues.push(`${view}-dark-1440`);
    }

    // Check Tools tablist keyboard navigation (ArrowRight -> SQL Lab)
    await page.click('.nav-tab[data-view="tools"]');
    await page.waitForTimeout(150);
    await page.focus('#tools-tab-cvss');
    await page.keyboard.press('ArrowRight');
    await page.waitForTimeout(200);
    const activeTabAfterArrow = await page.evaluate(() => ({
      activeId: document.activeElement?.id,
      sqlSelected: document.getElementById('tools-tab-sql')?.getAttribute('aria-selected'),
      panelLabel: document.getElementById('tools-panel')?.getAttribute('aria-labelledby'),
    }));
    report.keyboard.tablistArrowRight = activeTabAfterArrow;
    report.axe.push(await runAxe(page, 'sql-lab-dark'));

    // 3. Test live dark -> light theme toggle contrast immediately after rAF settling (catches stale paint bugs!)
    await page.click('.nav-tab[data-view="overview"]');
    await page.waitForTimeout(150);
    await page.click('#theme-toggle');
    await page.waitForTimeout(150);
    report.contrast.lightTopToggled = await measureContrastList(page, topTargets);
    report.contrast.lightBottomToggled = await measureContrastList(page, bottomTargets);
    await page.evaluate(() => window.scrollTo(0, 0));
    report.axe.push(await runAxe(page, 'dashboard-light'));

    // 4. Test keyboard nav, skip link, announcer, dialog focus trap/Escape/restore, and form validation
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.focus('.skip-link');
    const skipHref = await page.evaluate(() => document.activeElement?.getAttribute('href'));
    await page.click('.nav-tab[data-view="findings"]');
    await page.waitForTimeout(200);
    const navCheck = await page.evaluate(() => ({
      activeTag: document.activeElement?.tagName,
      activeText: document.activeElement?.textContent?.trim(),
      announcer: document.getElementById('view-announcer')?.textContent?.trim(),
      ariaCurrent: document.querySelector('.nav-tab[data-view="findings"]')?.getAttribute('aria-current'),
    }));
    report.keyboard.skipLinkHref = skipHref;
    report.keyboard.viewNav = navCheck;

    // Modals + validation check
    await page.click('#view-findings button:has-text("New Finding")');
    await page.waitForTimeout(150);
    report.axe.push(await runAxe(page, 'modal-new-finding'));
    const modalMeta = await page.evaluate(() => ({
      describedBy: document.getElementById('modal-dialog')?.getAttribute('aria-describedby'),
      initialFocusTag: document.activeElement?.tagName,
      initialFocusId: document.activeElement?.id,
    }));
    // Trigger empty title validation
    await page.click('#modal-footer button:has-text("Create Finding")');
    await page.waitForTimeout(100);
    const validationCheck = await page.evaluate(() => ({
      invalid: document.getElementById('fnd-title')?.getAttribute('aria-invalid'),
      describedBy: document.getElementById('fnd-title')?.getAttribute('aria-describedby'),
      errorText: document.getElementById('fnd-form-error')?.textContent?.trim(),
      focusedId: document.activeElement?.id,
    }));
    // Test Shift+Tab wrap inside dialog
    await page.focus('#modal-close');
    await page.keyboard.press('Shift+Tab');
    const wrappedInside = await page.evaluate(() => Boolean(document.getElementById('modal-dialog')?.contains(document.activeElement)));
    await page.keyboard.press('Escape');
    await page.waitForTimeout(150);
    const afterEsc = await page.evaluate(() => ({
      modalOpen: document.getElementById('modal-dialog')?.open,
      restoredText: document.activeElement?.textContent?.trim(),
    }));
    report.keyboard.modal = { ...modalMeta, validationCheck, wrappedInside, afterEsc };

    // Remaining key dialogs axe scan
    await page.click('.nav-tab[data-view="assessments"]');
    await page.click('#view-assessments button:has-text("New Assessment")');
    await page.waitForTimeout(150);
    report.axe.push(await runAxe(page, 'modal-new-assessment'));
    await page.keyboard.press('Escape');

    await page.click('.nav-tab[data-view="vault"]');
    await page.click('#view-vault button:has-text("Upload Evidence")');
    await page.waitForTimeout(150);
    report.axe.push(await runAxe(page, 'modal-upload-evidence'));
    await page.keyboard.press('Escape');

    await page.click('.nav-tab[data-view="reports"]');
    await page.click('#view-reports button:has-text("+ Generate Report")');
    await page.waitForTimeout(150);
    report.axe.push(await runAxe(page, 'modal-generate-report'));
    await page.keyboard.press('Escape');

    // Lightbox Escape + focus restore test
    await page.click('.nav-tab[data-view="archive"]');
    await page.waitForTimeout(150);
    const firstEvBtn = page.locator('#view-archive button.evidence-preview-btn, #view-archive button:has-text("Inspect")').first();
    if (await firstEvBtn.count()) {
      await firstEvBtn.focus();
      await firstEvBtn.click();
      await page.waitForTimeout(150);
      const lbOpen = await page.evaluate(() => document.getElementById('lightbox-dialog')?.open);
      await page.keyboard.press('Escape');
      await page.waitForTimeout(150);
      const lbClosed = await page.evaluate(() => !document.getElementById('lightbox-dialog')?.open);
      report.keyboard.lightbox = { lbOpen, lbClosed };
    }

    // 5. Reduced motion check
    const rmContext = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      reducedMotion: 'reduce',
    });
    const rmPage = await rmContext.newPage();
    await rmPage.goto(baseUrl, { waitUntil: 'networkidle' });
    report.keyboard.reducedMotionAnim = await rmPage.evaluate(() => {
      const r = document.querySelector('.ribbon-violet');
      return r ? window.getComputedStyle(r).animationName : 'missing';
    });
    await rmContext.close();

    // 6. Tablet (768x1024) overflow & axe
    await page.setViewportSize({ width: 768, height: 1024 });
    await page.click('.dock-btn[data-view="overview"]');
    await page.waitForTimeout(150);
    report.axe.push(await runAxe(page, 'dashboard-tablet-light'));
    if (await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1)) {
      report.overflowIssues.push('dashboard-tablet-768');
    }

    // 7. Mobile (390x844) light & dark dock contrast + axe
    await page.setViewportSize({ width: 390, height: 844 });
    await page.waitForTimeout(150);
    report.axe.push(await runAxe(page, 'dashboard-mobile-light'));
    report.contrast.mobileLightDock = await measureContrastList(page, [
      { name: 'dock-btn-inactive', selector: '.dock-btn[data-view="findings"] span[aria-hidden="true"]' },
      { name: 'dock-btn-active', selector: '.dock-btn.is-active span[aria-hidden="true"]' },
    ]);
    if (await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1)) {
      report.overflowIssues.push('dashboard-mobile-light-390');
    }

    await page.click('#theme-toggle');
    await page.waitForTimeout(150);
    report.axe.push(await runAxe(page, 'dashboard-mobile-dark'));
    report.contrast.mobileDarkDock = await measureContrastList(page, [
      { name: 'dock-btn-inactive', selector: '.dock-btn[data-view="findings"] span[aria-hidden="true"]' },
      { name: 'dock-btn-active', selector: '.dock-btn.is-active span[aria-hidden="true"]' },
    ]);

    await context.close();
  } finally {
    await browser.close();
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(tempDir, { recursive: true, force: true });
  }

  if (jsonOut) {
    fs.writeFileSync(jsonOut, JSON.stringify(report, null, 2));
  }

  const totalViolations = report.axe.reduce((acc, r) => acc + r.violations.length, 0);
  const contrastFails = [];
  for (const [group, rows] of Object.entries(report.contrast)) {
    for (const row of rows) {
      if (row.ratio < 4.5) contrastFails.push({ group, ...row });
    }
  }

  console.log(`Scanned ${report.axe.length} view/theme/dialog/viewport states.`);
  console.log(`axe-core violations: ${totalViolations}`);
  console.log(`Contrast failures (<4.5:1): ${contrastFails.length}`);
  console.log(`Console errors: ${report.consoleErrors.length}`);
  console.log(`Failed requests: ${report.failedRequests.length}`);
  console.log(`External requests: ${report.externalRequests.length}`);
  console.log(`Horizontal overflow issues: ${report.overflowIssues.length}`);

  if (totalViolations > 0) {
    console.log('VIOLATIONS:', JSON.stringify(report.axe.filter((r) => r.violations.length > 0), null, 2));
  }
  if (contrastFails.length > 0) {
    console.log('CONTRAST FAILS:', JSON.stringify(contrastFails, null, 2));
  }
  if (report.consoleErrors.length || report.failedRequests.length || report.externalRequests.length || report.overflowIssues.length) {
    console.log('RUNTIME ISSUES:', JSON.stringify({
      consoleErrors: report.consoleErrors,
      failedRequests: report.failedRequests,
      externalRequests: report.externalRequests,
      overflowIssues: report.overflowIssues,
    }, null, 2));
  }

  if (
    totalViolations > 0 ||
    contrastFails.length > 0 ||
    report.consoleErrors.length > 0 ||
    report.failedRequests.length > 0 ||
    report.externalRequests.length > 0 ||
    report.overflowIssues.length > 0
  ) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
