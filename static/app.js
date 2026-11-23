'use strict';
const $ = (id) => document.getElementById(id);
// Public hosting sends submitted email text to the web server rather than localhost.
if (!['localhost', '127.0.0.1', '::1'].includes(window.location.hostname)) {
  const statusLabel = document.querySelector('.topright span:last-child');
  const privacyLabel = document.querySelector('.private span:last-child');
  if (statusLabel) statusLabel.textContent = 'ONLINE DEMO';
  if (privacyLabel) privacyLabel.textContent = 'Online demo: email text is sent to the server for analysis. Do not paste private information.';
}
const state = { result: null };
const descriptions = {
  legitimate: 'No major warning signs detected',
  spam: 'Likely unsolicited promotional content',
  phishing: 'Possible impersonation or credential theft'
};
const agentTitles = { content: 'Content Agent', url: 'URL Agent', header: 'Header Agent' };

function element(tag, text = '', cls = '', parent = null) {
  const node = document.createElement(tag);
  if (text !== '') node.textContent = text;
  if (cls) node.className = cls;
  if (parent) parent.appendChild(node);
  return node;
}
function showError(text) {
  $('error').textContent = text;
  $('error').classList.remove('hidden');
}
function hideError() { $('error').classList.add('hidden'); }
function setEmail(value) {
  $('email').value = value;
  $('charCount').textContent = `${value.length.toLocaleString()} characters`;
  hideError();
}
function resetResults() {
  state.result = null;
  $('placeholder').classList.remove('hidden');
  $('result').classList.add('hidden');
}
async function loadFile(file) {
  if (!file) return;
  if (!/\.(eml|txt)$/i.test(file.name)) { showError('Please choose an .eml or .txt file.'); return; }
  if (file.size > 256000) { showError('This file is larger than 256 KB. Remove attachments and retry.'); return; }
  try {
    const raw = await file.text();
    setEmail(raw);
    $('fileName').textContent = file.name;
    resetResults();
  } catch (_) { showError('Could not read this file.'); }
}
for (const btn of document.querySelectorAll('[data-sample]')) {
  btn.addEventListener('click', async () => {
    const name = btn.dataset.sample;
    try {
      const response = await fetch(`/api/sample/${encodeURIComponent(name)}`);
      if (!response.ok) throw new Error('Could not load the sample.');
      const sample = await response.json();
      setEmail(sample.email);
      $('fileName').textContent = `${name}.eml (example)`;
      resetResults();
      $('email').focus();
    } catch (err) { showError(err.message); }
  });
}
$('email').addEventListener('input', () => { $('charCount').textContent = `${$('email').value.length.toLocaleString()} characters`; });
$('clear').addEventListener('click', () => {
  setEmail(''); $('fileName').textContent = 'Or drag a file onto the box'; $('fileInput').value = '';
  resetResults(); $('email').focus();
});
$('fileInput').addEventListener('change', (event) => loadFile(event.target.files[0]));
for (const name of ['dragenter', 'dragover']) {
  $('email').addEventListener(name, (e) => { e.preventDefault(); $('email').classList.add('dragging'); });
}
$('email').addEventListener('dragleave', (e) => { e.preventDefault(); $('email').classList.remove('dragging'); });
$('email').addEventListener('drop', (e) => {
  e.preventDefault(); $('email').classList.remove('dragging');
  if (e.dataTransfer.files.length) loadFile(e.dataTransfer.files[0]);
});

function renderFindings(result) {
  const container = $('findings'); container.replaceChildren();
  const items = result.findings.slice(0, 5);
  if (!items.length) {
    const row = element('div', '', 'finding low', container);
    element('span', '✓', 'finding-mark', row);
    const main = element('div', '', '', row);
    element('strong', 'No major indicators detected', '', main);
    element('p', result.explanation[0] || 'No strong warning signs were identified.', '', main);
    return;
  }
  for (const finding of items) {
    const row = element('div', '', `finding ${finding.severity}`, container);
    element('span', finding.severity === 'high' ? '!' : '•', 'finding-mark', row);
    const inner = element('div', '', '', row);
    element('strong', finding.title, '', inner);
    element('p', finding.detail, '', inner);
    if (finding.evidence) element('code', `Evidence: ${finding.evidence}`, '', inner);
  }
}
function renderAgents(result) {
  const container = $('agents'); container.replaceChildren();
  for (const name of ['content', 'url', 'header']) {
    const a = result.agents[name];
    const details = element('details', '', 'agent', container);
    const summary = element('summary', '', '', details);
    const title = element('div', '', 'agent-title', summary);
    element('strong', agentTitles[name], '', title);
    element('span', a.available ? `Checked · ${a.label}` : 'Unavailable · skipped', '', title);
    element('span', a.available ? `${a.risk} / 100` : 'N/A', 'agent-risk', summary);
    element('span', '›', 'agent-chevron', summary);
    const inner = element('div', '', 'agent-body', details);
    if (!a.available) {
      element('p', a.reasons[0], '', inner);
    } else {
      const list = element('ul', '', '', inner);
      for (const reason of a.reasons) element('li', reason, '', list);
    }
    if (name === 'content' && result.model) {
      element('p', `Model: ${result.model}`, '', inner);
      element('p', 'Text model scores are internal comparisons and are not verified probabilities.', '', inner);
    }
  }
}
function renderResult(result) {
  state.result = result;
  $('placeholder').classList.add('hidden'); $('result').classList.remove('hidden');
  $('verdictCard').className = `verdict-card ${result.label}`;
  $('classification').textContent = result.label;
  $('classificationNote').textContent = (result.label === 'legitimate' && result.manual_review_recommended)
    ? 'Tentative result — manual review recommended'
    : (descriptions[result.label] || 'Review the evidence');
  $('risk').textContent = String(result.risk_score);
  $('meter').style.width = `${result.risk_score}%`;
  $('meter').style.background = result.label === 'phishing' ? '#c1484b' : result.label === 'spam' ? '#c59632' : '#168261';
  $('coverage').textContent = `${result.coverage.checked} / ${result.coverage.total}`;
  $('linkCount').textContent = String(result.email_summary.links_found);
  $('elapsed').textContent = `${result.analysis_ms} ms`;
  $('threatWarning').classList.toggle('hidden', result.label !== 'phishing');
  const reasons = Array.isArray(result.manual_review_reasons) ? result.manual_review_reasons : [];
  $('reviewWarning').textContent = `Manual review recommended: ${reasons.join(' ') || 'The agents returned uncertain or conflicting evidence.'}`;
  $('reviewWarning').classList.toggle('hidden', !result.manual_review_recommended);
  renderFindings(result);
  renderAgents(result);
  $('notice').textContent = result.notice;
}
$('analyze').addEventListener('click', async () => {
  const email = $('email').value;
  hideError();
  if (!email.trim()) { showError('Paste a message or choose one of the example emails first.'); return; }
  const button = $('analyze'); button.disabled = true; button.textContent = 'Analyzing email…';
  try {
    const response = await fetch('/api/analyze', {
      method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ email })
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Analysis failed.');
    renderResult(data);
  } catch (err) { showError(err.message || 'Could not connect to the EmailShield server.'); }
  finally { button.disabled = false; button.textContent = 'Analyze email →'; }
});
$('copy').addEventListener('click', async () => {
  if (!state.result) return;
  const r = state.result;
  const text = `EmailShield result: ${r.label.toUpperCase()} | Risk ${r.risk_score}/100\n${r.explanation.map(s => '- '+s).join('\n')}\n${r.notice}`;
  try {
    await navigator.clipboard.writeText(text);
    $('copy').textContent = 'Copied!';
  } catch (_) {
    $('copy').textContent = 'Copy unavailable';
    showError('Clipboard access is blocked by this browser. Use Export JSON instead.');
  }
});
$('download').addEventListener('click', () => {
  if (!state.result) return;
  const report = { exported_at: new Date().toISOString(), ...state.result };
  const blob = new Blob([JSON.stringify(report, null, 2)], {type:'application/json'});
  const link = document.createElement('a');
  const url = URL.createObjectURL(blob);
  link.href = url; link.download = 'emailshield-report.json';
  document.body.appendChild(link); link.click(); link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});
