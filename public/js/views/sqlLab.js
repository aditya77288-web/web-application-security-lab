import { postSqlDemo, requestJson } from '../api.js';
import { clear, el } from '../dom.js';
import { copyText } from '../toast.js';

function buildQueryCard(label, result, kind) {
  const card = el('div', `query-outcome ${kind === 'unsafe' ? 'is-unsafe' : 'is-safe'}`);
  const head = el('div', 'outcome-head');
  head.append(
    el('span', 'outcome-title', label),
    el(
      'span',
      `state-text ${kind === 'unsafe' ? 'state-err' : 'state-ok'}`,
      kind === 'unsafe' ? 'Concatenated' : 'Parameterized'
    )
  );

  const pre = el('pre', 'code-block', result.query);
  const resultLine = result.error
    ? el('p', 'outcome-result state-err', result.error)
    : el('p', 'outcome-result', `Rows: ${JSON.stringify(result.rows)}`);

  card.append(head, pre);

  if (kind === 'safe' && typeof result.parameter === 'string') {
    card.append(el('p', 'outcome-note', `Bound parameter: ${JSON.stringify(result.parameter)}`));
  }

  card.append(resultLine, el('p', 'outcome-note', result.note));

  const copyBtn = el('button', 'btn btn-glass btn-sm', 'Copy SQL');
  copyBtn.type = 'button';
  copyBtn.style.alignSelf = 'flex-start';
  copyBtn.addEventListener('click', () => copyText(result.query, 'SQL statement copied'));
  card.append(copyBtn);

  return card;
}

export function renderSqlLabView(container, baselineData) {
  clear(container);

  const labPanel = el('section', 'glass-plane');
  labPanel.append(
    el('h1', 'section-title', 'SQL Injection Prevention Studio'),
    el(
      'p',
      'section-desc',
      'Isolated simulation mirroring scripts/secure_sql_demo.py across alice, bob, and charlie. Not a live connection or patch to OWASP Juice Shop.'
    )
  );

  const form = el('form', 'sql-form');
  form.noValidate = true;

  const labelRow = el('div', 'form-label-row');
  const label = el('label', '', 'Test username input');
  label.htmlFor = 'sql-username-input';
  const charCount = el('span', 'char-count', '0 / 200');
  charCount.id = 'sql-char-count';
  labelRow.append(label, charCount);

  const inputRow = el('div', 'input-action-row');
  const input = el('input', 'field-input field-mono');
  input.id = 'sql-username-input';
  input.name = 'username';
  input.type = 'text';
  input.maxLength = 200;
  input.value = "' OR '1'='1' --";
  input.placeholder = 'Enter a username or SQL-like string';
  input.autocomplete = 'off';
  input.setAttribute('aria-describedby', 'sql-char-count sql-feedback');

  const submitBtn = el('button', 'btn btn-luminous', 'Run Comparison');
  submitBtn.type = 'submit';
  inputRow.append(input, submitBtn);

  const feedback = el('p', 'form-feedback');
  feedback.id = 'sql-feedback';
  feedback.setAttribute('role', 'alert');
  feedback.setAttribute('aria-live', 'polite');

  const presets = el('div', 'preset-row');
  presets.append(el('span', 'preset-label', 'Presets:'));
  for (const [presetValue, presetLabel] of [
    ['alice', 'alice'],
    ["' OR '1'='1' --", "' OR '1'='1' --"],
    ["'", 'Single quote'],
    ['bob', 'bob'],
  ]) {
    const btn = el('button', 'btn btn-glass btn-sm', presetLabel);
    btn.type = 'button';
    btn.addEventListener('click', () => {
      input.value = presetValue;
      updateCount();
      executeComparison(presetValue);
    });
    presets.append(btn);
  }

  form.append(labelRow, inputRow, feedback, presets);

  const resultGrid = el('div', 'comparison-grid');

  const updateCount = () => {
    charCount.textContent = `${input.value.length} / 200`;
  };

  const executeComparison = async (value) => {
    feedback.textContent = '';
    input.removeAttribute('aria-invalid');
    if (value.length > 200) {
      feedback.textContent = 'Error: Input must be 200 characters or fewer.';
      input.setAttribute('aria-invalid', 'true');
      input.focus();
      return;
    }

    submitBtn.disabled = true;
    submitBtn.textContent = 'Running...';
    try {
      const data = await postSqlDemo(value);
      resultGrid.replaceChildren(
        buildQueryCard('Unsafe query', data.unsafe, 'unsafe'),
        buildQueryCard('Safe query', data.safe, 'safe')
      );
    } catch (err) {
      feedback.textContent = `Error: ${err.message || 'Unable to run comparison.'}`;
      input.setAttribute('aria-invalid', 'true');
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = 'Run Comparison';
    }
  };

  input.addEventListener('input', updateCount);
  form.addEventListener('submit', (event) => {
    event.preventDefault();
    executeComparison(input.value);
  });

  labPanel.append(form, resultGrid);

  const baselinePanel = el('section', 'glass-plane');
  baselinePanel.append(
    el('h2', 'section-title', 'Baseline Script Output'),
    el(
      'p',
      'section-desc',
      'Matches the command-line run captured in Evidence-02-SQL-Injection-Prevention-Demo.png.'
    )
  );

  for (const run of baselineData.runs) {
    const groupTitle = el('h3', '', `${run.label}: ${JSON.stringify(run.input)}`);
    groupTitle.style.margin = '20px 0 8px';
    groupTitle.style.fontSize = '14.5px';
    const grid = el('div', 'comparison-grid');
    grid.style.marginTop = '0';
    grid.append(
      buildQueryCard('Unsafe query', run.unsafe, 'unsafe'),
      buildQueryCard('Safe query', run.safe, 'safe')
    );
    baselinePanel.append(groupTitle, grid);
  }

  const conclusion = el('p', 'outcome-note', `Conclusion: ${baselineData.conclusion}`);
  conclusion.style.marginTop = '16px';
  baselinePanel.append(conclusion);

  const sourcePanel = el('section', 'glass-plane');
  const sourceHead = el('div', 'section-heading-row');
  const sourceMeta = el('div');
  sourceMeta.append(
    el('h2', 'section-title', 'Recovered Original Python Script'),
    el(
      'p',
      'section-desc',
      'Read-only copy of scripts/secure_sql_demo.py recovered from the original repository history.'
    )
  );
  const toggleBtn = el('button', 'btn btn-glass btn-sm', 'View Source');
  toggleBtn.type = 'button';
  toggleBtn.setAttribute('aria-expanded', 'false');
  sourceHead.append(sourceMeta, toggleBtn);

  const sourceWrap = el('div', 'source-panel');
  sourceWrap.hidden = true;
  const sourcePre = el('pre', 'code-block code-block-source');
  const copySourceBtn = el('button', 'btn btn-glass btn-sm', 'Copy Python Source');
  copySourceBtn.type = 'button';
  copySourceBtn.style.marginTop = '10px';
  copySourceBtn.addEventListener('click', () =>
    copyText(sourcePre.textContent || '', 'Python script copied')
  );
  sourceWrap.append(sourcePre, copySourceBtn);

  let loadedSource = false;
  toggleBtn.addEventListener('click', async () => {
    const willOpen = sourceWrap.hidden;
    if (willOpen && !loadedSource) {
      toggleBtn.textContent = 'Loading...';
      try {
        const data = await requestJson('/api/sql-demo/source');
        sourcePre.textContent = data.source;
        loadedSource = true;
      } catch (err) {
        sourcePre.textContent = err.message || 'Source file unavailable.';
      }
    }
    sourceWrap.hidden = !willOpen;
    toggleBtn.setAttribute('aria-expanded', String(willOpen));
    toggleBtn.textContent = willOpen ? 'Hide Source' : 'View Source';
  });

  sourcePanel.append(sourceHead, sourceWrap);

  container.append(labPanel, baselinePanel, sourcePanel);
  updateCount();
  executeComparison(input.value);
}
