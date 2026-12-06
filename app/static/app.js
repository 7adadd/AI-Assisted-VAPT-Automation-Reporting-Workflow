/* ==================================================================
   CYVEX — Localhost-Only Controller
   Talks exclusively to the FastAPI backend on 127.0.0.1.
   Sections: utils → ui primitives → routing → analyzer → results →
             dashboard → graph → reports → palette/shortcuts → boot
   ================================================================== */
'use strict';

const state = {
  samples: [],
  challenges: [],
  srcMode: 'paste',
  template: 'W1',
  mode: 'local',
  providerReady: false,
  providerModel: '',
  uploadedFile: null,
  sampleId: '',
  lastRun: null,
  lastCross: false,
  running: false,
  view: 'analyzer',
  cy: null,
  resultCy: null,
  charts: {},
  challengesLoaded: false,
  reportsReady: false,
  reportDataLoaded: false,
  pocs: [],
  lightboxIndex: 0,
};

const VIEWS = {
  analyzer: 'Analyzer',
  engagements: 'Engagements',
  dashboard: 'Dashboard',
  graph: 'AD Attack Paths',
  reports: 'Reports & Export',
};
const SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Info'];

/* ================================================================
   1. Utilities
   ================================================================ */
const $  = (s, root = document) => root.querySelector(s);
const $$ = (s, root = document) => Array.from(root.querySelectorAll(s));
const reducedMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;
const cssVar = name => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
const icon = (name, cls = '') => `<svg class="i ${cls}" aria-hidden="true"><use href="#i-${name}"/></svg>`;
const array = value => (Array.isArray(value) ? value : []);
const plain = value => (value == null ? '—' : typeof value === 'object' ? JSON.stringify(value) : String(value));

function esc(s) {
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
function formatBytes(n) {
  if (!Number.isFinite(n)) return '—';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}
function sevKey(value) {
  const s = String(value || '').toLowerCase();
  return ['critical', 'high', 'medium', 'low'].includes(s) ? s : 'info';
}
function slug(value) {
  return String(value || 'artifact').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40) || 'artifact';
}

/* tiny markdown renderer (no external deps; everything is escaped first) */
function mdInline(s) {
  return esc(s)
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    .replace(/(^|\s)\*([^*\n]+)\*/g, '$1<em>$2</em>');
}
function renderMarkdown(src) {
  const lines = String(src || '').split('\n');
  let html = '', inCode = false, codeBuf = [], inList = false, inQuote = false, inTable = false;
  const closeList = () => { if (inList) { html += '</ul>'; inList = false; } };
  const closeQuote = () => { if (inQuote) { html += '</blockquote>'; inQuote = false; } };
  const closeTable = () => { if (inTable) { html += '</tbody></table>'; inTable = false; } };

  for (const raw of lines) {
    const line = raw.replace(/\s+$/, '');
    if (/^```/.test(line)) {
      if (inCode) { html += `<pre><code>${esc(codeBuf.join('\n'))}</code></pre>`; codeBuf = []; inCode = false; }
      else { closeList(); closeQuote(); closeTable(); inCode = true; }
      continue;
    }
    if (inCode) { codeBuf.push(raw); continue; }
    if (/^\s*\|/.test(line)) {
      const cells = line.trim().replace(/^\||\|$/g, '').split('|');
      if (cells.every(c => /^\s*:?-{3,}:?\s*$/.test(c))) continue;
      closeList(); closeQuote();
      if (!inTable) { html += '<table><tbody>'; inTable = true; }
      html += `<tr>${cells.map(c => `<td>${mdInline(c.trim())}</td>`).join('')}</tr>`;
      continue;
    }
    closeTable();
    if (/^\s*$/.test(line)) { closeList(); closeQuote(); continue; }
    const h = line.match(/^(#{1,4})\s+(.*)$/);
    if (h) {
      closeList(); closeQuote();
      const lvl = Math.min(h[1].length + 1, 4);
      html += `<h${lvl}>${mdInline(h[2])}</h${lvl}>`;
      continue;
    }
    if (/^>\s?/.test(line)) {
      closeList();
      if (!inQuote) { html += '<blockquote>'; inQuote = true; }
      html += mdInline(line.replace(/^>\s?/, '')) + '<br/>';
      continue;
    }
    closeQuote();
    const li = line.match(/^\s*[-*+]\s+(.*)$/);
    if (li) {
      if (!inList) { html += '<ul>'; inList = true; }
      html += `<li>${mdInline(li[1])}</li>`;
      continue;
    }
    closeList();
    html += `<p>${mdInline(line)}</p>`;
  }
  if (inCode && codeBuf.length) html += `<pre><code>${esc(codeBuf.join('\n'))}</code></pre>`;
  closeList(); closeQuote(); closeTable();
  return html;
}

async function api(path, opts = {}) {
  const method = (opts.method || 'GET').toUpperCase();
  const headers = new Headers(opts.headers || {});
  if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
    const session = document.querySelector('meta[name="vapt-session"]')?.content;
    if (session) headers.set('X-VAPT-Session', session);
  }
  if (!/^\/api\/[a-z0-9/-]+$/.test(path)) throw new Error('Unsupported local API path');
  const res = await fetch(path, { ...opts, headers, credentials: 'same-origin' });
  const txt = await res.text();
  let data; try { data = txt ? JSON.parse(txt) : {}; } catch { data = { raw: txt }; }
  if (!res.ok) {
    const detail = typeof data.detail === 'string' ? data.detail : data.detail ? JSON.stringify(data.detail) : '';
    throw new Error(detail || data.raw || `HTTP ${res.status}`);
  }
  return data;
}

/* ================================================================
   2. UI primitives: toasts, clipboard, downloads, count-up, buttons
   ================================================================ */
function toast(message, type = 'info', timeout = 3800) {
  const region = $('#toast-region');
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.setAttribute('role', type === 'error' ? 'alert' : 'status');
  el.innerHTML = `${icon(type === 'success' ? 'check' : type === 'error' ? 'alert' : 'info')}<span class="toast-msg"></span><button type="button" class="toast-close" aria-label="Dismiss notification">×</button>`;
  $('.toast-msg', el).textContent = message;
  region.append(el);
  while (region.children.length > 4) region.firstElementChild.remove();
  let timer;
  const dismiss = () => {
    clearTimeout(timer);
    if (reducedMotion()) { el.remove(); return; }
    el.classList.add('leaving');
    el.addEventListener('animationend', () => el.remove(), { once: true });
  };
  $('.toast-close', el).addEventListener('click', dismiss);
  el.addEventListener('mouseenter', () => clearTimeout(timer));
  el.addEventListener('mouseleave', () => { timer = setTimeout(dismiss, 1600); });
  timer = setTimeout(dismiss, timeout);
}

async function copyText(text, label = 'Copied to clipboard') {
  try {
    if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(text);
    else {
      const ta = Object.assign(document.createElement('textarea'), { value: text });
      ta.style.cssText = 'position:fixed;opacity:0;';
      document.body.append(ta); ta.select(); document.execCommand('copy'); ta.remove();
    }
    toast(label, 'success', 2200);
  } catch (e) { toast(`Copy failed: ${e.message}`, 'error'); }
}

function downloadBlob(filename, content, type = 'text/plain') {
  const url = content instanceof Blob ? URL.createObjectURL(content) : URL.createObjectURL(new Blob([content], { type }));
  const a = Object.assign(document.createElement('a'), { href: url, download: filename });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

function countUp(el, target, { suffix = '', decimals = 0 } = {}) {
  if (!el) return;
  const value = Number(target);
  if (!Number.isFinite(value)) { el.textContent = String(target ?? '—'); return; }
  const key = `${value}${suffix}`;
  if (el.dataset.value === key) return;
  const from = Number(el.dataset.raw) || 0;
  el.dataset.value = key; el.dataset.raw = String(value);
  const fmt = v => `${v.toFixed(decimals)}${suffix}`;
  if (reducedMotion()) { el.textContent = fmt(value); return; }
  const start = performance.now(), duration = 750;
  const tick = now => {
    const t = Math.min(1, (now - start) / duration), eased = 1 - Math.pow(1 - t, 3);
    el.textContent = fmt(from + (value - from) * eased);
    if (t < 1) requestAnimationFrame(tick);
  };
  requestAnimationFrame(tick);
}

function setLoading(button, loading) {
  if (!button) return;
  button.classList.toggle('is-loading', loading);
  button.disabled = loading;
  button.setAttribute('aria-busy', loading ? 'true' : 'false');
}

function setStatus(text, kind = '') {
  const el = $('#run-status');
  el.textContent = text;
  el.className = `run-status${kind ? ' ' + kind : ''}`;
}

/* Shared copy buttons ([data-copy] copies the closest .code-wrap <pre>). */
document.addEventListener('click', e => {
  const btn = e.target.closest('[data-copy]');
  if (!btn) return;
  const pre = btn.closest('.code-wrap')?.querySelector('pre');
  if (pre) copyText(pre.textContent, 'Snippet copied');
});
const codeBlock = (text, label = 'Copy snippet') =>
  `<div class="code-wrap"><pre>${esc(text)}</pre><button type="button" class="icon-btn sm copy-btn" data-copy aria-label="${esc(label)}" title="Copy">${icon('copy')}</button></div>`;

/* Dialog helpers: [data-close] buttons and clicks outside the box close <dialog>s. */
$$('dialog').forEach(dialog => {
  dialog.addEventListener('click', e => {
    if (e.target.closest('[data-close]')) { dialog.close(); return; }
    if (e.target !== dialog) return;
    const r = dialog.getBoundingClientRect();
    const inside = e.clientX >= r.left && e.clientX <= r.right && e.clientY >= r.top && e.clientY <= r.bottom;
    if (!inside) dialog.close();
  });
});

/* ================================================================
   3. Theme
   ================================================================ */
function applyTheme(theme, persist = true) {
  document.documentElement.dataset.theme = theme;
  if (persist) { try { localStorage.setItem('aegis-theme', theme); } catch { /* storage unavailable */ } }
  const btn = $('#btn-theme');
  btn.setAttribute('aria-label', theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme');
  refreshThemedWidgets();
}
function toggleTheme() {
  applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
}
function refreshThemedWidgets() {
  Object.values(state.charts).forEach(chart => { applyChartTheme(chart); chart.update('none'); });
  [state.cy, state.resultCy, typeof eng !== 'undefined' ? eng.cy : null].forEach(cy => { if (cy) cy.style(graphStyle()); });
  if (typeof eng !== 'undefined' && eng.current) renderOverviewCharts();
}
$('#btn-theme').addEventListener('click', toggleTheme);
applyTheme(document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light', false);

/* ================================================================
   4. Routing (hash-based, so refresh and back/forward keep the view)
   ================================================================ */
function switchView(viewName, { focus = false, updateHash = true } = {}) {
  if (!VIEWS[viewName]) viewName = 'analyzer';
  const changed = state.view !== viewName;
  state.view = viewName;
  $$('.nav-btn').forEach(b => {
    const isMatch = b.dataset.view === viewName;
    b.classList.toggle('active', isMatch);
    if (isMatch) b.setAttribute('aria-current', 'page');
    else b.removeAttribute('aria-current');
  });
  $$('.view').forEach(v => v.classList.toggle('active', v.id === 'view-' + viewName));
  $('#crumb-current').textContent = VIEWS[viewName];
  if (updateHash && location.hash !== '#' + viewName) history.replaceState(null, '', '#' + viewName);
  if (changed) $('.main').scrollTo({ top: 0, behavior: 'instant' });
  if (focus) $(`#view-${viewName} h2`)?.focus({ preventScroll: true });
  if (viewName === 'analyzer') requestAnimationFrame(positionSegIndicator);
  if (viewName === 'engagements') loadEngagementsView();
  if (viewName === 'dashboard') loadDashboard();
  if (viewName === 'graph') loadGraph();
  if (viewName === 'reports') loadReports();
}
$$('.nav-btn').forEach(btn => btn.addEventListener('click', () => switchView(btn.dataset.view)));
window.addEventListener('hashchange', () => switchView(location.hash.slice(1), { updateHash: false }));

/* Sticky top bar gains a border once content scrolls beneath it. */
$('.main').addEventListener('scroll', () => {
  $('.topbar').classList.toggle('scrolled', $('.main').scrollTop > 4);
}, { passive: true });

/* ================================================================
   5. Analyzer — step 1: evidence source
   ================================================================ */
const seg = $('#src-seg');
function positionSegIndicator() {
  const active = $('button.on', seg), ind = $('.seg-indicator', seg);
  if (!active || !active.offsetWidth) return;
  ind.style.width = `${active.offsetWidth}px`;
  ind.style.transform = `translateX(${active.offsetLeft}px)`;
  seg.classList.add('ready');
}
if ('ResizeObserver' in window) {
  const ro = new ResizeObserver(() => positionSegIndicator());
  [seg, ...$$('#src-seg button')].forEach(el => ro.observe(el));
}
document.fonts?.ready.then(positionSegIndicator);

function setSourceMode(mode, { focusTab = false } = {}) {
  state.srcMode = mode;
  $$('#src-seg button').forEach(x => {
    const on = x.dataset.src === mode;
    x.classList.toggle('on', on);
    x.setAttribute('aria-selected', on ? 'true' : 'false');
    x.tabIndex = on ? 0 : -1;
    if (on && focusTab) x.focus();
  });
  $('#src-paste').hidden  = mode !== 'paste';
  $('#src-upload').hidden = mode !== 'upload';
  $('#src-sample').hidden = mode !== 'sample';
  positionSegIndicator();
  updateProgress();
}
$$('#src-seg button').forEach(b => b.addEventListener('click', () => setSourceMode(b.dataset.src)));
seg.addEventListener('keydown', e => {
  const tabs = $$('#src-seg button'), i = tabs.findIndex(t => t.dataset.src === state.srcMode);
  let next = -1;
  if (e.key === 'ArrowRight') next = (i + 1) % tabs.length;
  else if (e.key === 'ArrowLeft') next = (i - 1 + tabs.length) % tabs.length;
  else if (e.key === 'Home') next = 0;
  else if (e.key === 'End') next = tabs.length - 1;
  if (next < 0) return;
  e.preventDefault();
  setSourceMode(tabs[next].dataset.src, { focusTab: true });
});

/* paste: live metadata + client-side type hint (the backend still auto-detects) */
function detectType(text) {
  const s = String(text || '').trimStart().slice(0, 6000);
  if (!s) return '';
  if (/<nmaprun|Nmap scan report|^# Nmap/im.test(s)) return 'Nmap scan';
  if (/^[[{]/.test(s) && /"(nodes|edges|data|meta)"/.test(s) && /(MemberOf|AdminTo|GenericAll|GetChanges|objectid|ObjectIdentifier|highvalue)/i.test(s)) return 'BloodHound JSON';
  if (/^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) \S+ HTTP\/\d/m.test(s) || /^HTTP\/\d(\.\d)? \d{3}/m.test(s)) return 'HTTP capture';
  if (/<manifest[\s>]/.test(s)) return 'Android manifest';
  if (/^[[{]/.test(s)) return 'JSON document';
  if (/^\s*(package|import)\s+[\w.]+;?\s*$/m.test(s) || /\b(public\s+class|fun\s+\w+\(|class\s+\w+\s*[:{(])/.test(s)) return 'Java / Kotlin source';
  if (/enum4linux|smbclient|rpcclient|ldapsearch|Sharename/i.test(s)) return 'Enumeration output';
  return 'Plain text';
}
function updateTextMeta() {
  const value = $('#in-text').value;
  const lines = value ? value.split('\n').length : 0;
  const bytes = new Blob([value]).size;
  $('#in-text-meta').textContent = `${lines.toLocaleString()} line${lines === 1 ? '' : 's'} · ${formatBytes(bytes)}`;
  $('#btn-clear-text').disabled = !value;
  const type = detectType(value), badge = $('#detect-badge');
  if (type) {
    const label = `Looks like: ${type}`;
    if (badge.textContent !== label) { badge.textContent = label; badge.hidden = false; badge.style.animation = 'none'; void badge.offsetWidth; badge.style.animation = ''; }
  } else badge.hidden = true;
  updateProgress();
}
$('#in-text').addEventListener('input', () => { state.sampleId = ''; updateTextMeta(); });
$('#btn-clear-text').addEventListener('click', () => {
  $('#in-text').value = ''; updateTextMeta(); $('#in-text').focus();
});

/* upload */
const dropZone = $('#drop-zone');
function setFile(f) {
  state.uploadedFile = f || null;
  $('#file-chip').hidden = !f;
  if (f) {
    $('#file-name').textContent = f.name;
    $('#file-size').textContent = `${formatBytes(f.size)} · ready to analyze`;
  } else $('#in-file').value = '';
  updateProgress();
}
dropZone.addEventListener('keydown', ev => {
  if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); $('#in-file').click(); }
});
['dragenter', 'dragover'].forEach(e => dropZone.addEventListener(e, ev => { ev.preventDefault(); dropZone.classList.add('over'); }));
['dragleave', 'drop'].forEach(e => dropZone.addEventListener(e, ev => { ev.preventDefault(); dropZone.classList.remove('over'); }));
dropZone.addEventListener('drop', ev => { const f = ev.dataTransfer.files[0]; if (f) { setFile(f); toast(`Attached ${f.name}`, 'success', 2200); } });
$('#in-file').addEventListener('change', ev => { const f = ev.target.files[0]; if (f) setFile(f); });
$('#btn-clear-file').addEventListener('click', () => { setFile(null); dropZone.focus(); });

/* bundled samples, resolved only by the local API */
function selectTemplate(tpl) { state.template = tpl || 'W1'; }
async function loadSamples() {
  try {
    const data = await api('/api/samples');
    state.samples = array(data.samples).filter(s => s.exists !== false);
    $('#in-sample').innerHTML = '<option value="">Select a sample…</option>' + state.samples.map(s =>
      `<option value="${esc(s.id)}">${esc(s.suite || s.artifact_type || 'Local')} · ${esc(s.name)}</option>`).join('');
    fillEngSamples();
  } catch (e) {
    $('#in-sample').innerHTML = '<option value="">Samples unavailable</option>';
  }
}
function describeSample(sample) {
  $('#sample-hint').textContent = sample
    ? `${sample.suite || sample.artifact_type || 'Local'} sample${sample.expected_vuln ? ` · expected class: ${sample.expected_vuln}` : ''}. Resolved locally; no remote fetch.`
    : 'Bundled samples are resolved by the local backend; no remote fetch.';
}
$('#in-sample').addEventListener('change', e => {
  state.sampleId = e.target.value;
  const sample = state.samples.find(s => s.id === state.sampleId);
  if (sample) selectTemplate(sample.recommended_template || 'W1');
  describeSample(sample);
  updateProgress();
});

/* Select a sample (bundled or a dashboard challenge) and show it in the analyzer. */
function useSample(item) {
  if (!item) return;
  switchView('analyzer');
  setSourceMode('sample');
  selectTemplate(item.recommended_template || 'W1');
  state.sampleId = item.id;
  if (!state.samples.some(s => s.id === item.id)) {
    state.samples.push(item);
    $('#in-sample').append(new Option(`${item.suite || 'Local'} · ${item.name}`, item.id));
  }
  $('#in-sample').value = item.id;
  describeSample(item);
  updateProgress();
}

function hasEvidence() {
  if (state.srcMode === 'upload') return !!state.uploadedFile;
  if (state.srcMode === 'sample') return !!state.sampleId && !!$('#in-sample').value;
  return !!$('#in-text').value.trim();
}
function updateProgress() {
  const evidence = hasEvidence(), reviewed = !!state.lastRun;
  $('#step-1').classList.toggle('done', evidence);
  $('#step-2').classList.toggle('done', reviewed);
  const steps = $$('#progress-steps li');
  const doneFlags = [evidence, reviewed, false];
  const current = doneFlags.findIndex(d => !d);
  steps.forEach((li, i) => {
    li.classList.toggle('done', doneFlags[i]);
    li.classList.toggle('current', i === current);
    if (i === current) li.setAttribute('aria-current', 'step'); else li.removeAttribute('aria-current');
  });
}

/* ================================================================
   6. Analyzer — step 2: run (preview is local; consent is per request)
   ================================================================ */
function runInput() {
  if (state.srcMode === 'upload') {
    if (!state.uploadedFile) return null;
    const form = new FormData();
    form.append('file', state.uploadedFile);
    form.append('template_id', state.template);
    form.append('model', $('#in-model').value);
    form.append('artifact_type', 'auto');
    return { body: form };
  }
  const sample = state.srcMode === 'sample' ? state.samples.find(s => s.id === state.sampleId) : null;
  if (state.srcMode === 'sample' && !sample) return null;
  const text = state.srcMode === 'paste' ? $('#in-text').value.trim() : '';
  if (!sample && !text) return null;
  return { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({
    ...(sample ? { sample_id: sample.id } : { raw_text: text }),
    filename: sample ? (sample.name || 'sample.txt') : 'pasted.txt',
    artifact_type: 'auto', template_id: state.template, model: $('#in-model').value,
  }) };
}

function approval(preview) {
  return new Promise(resolve => {
    const backdrop = $('#consent-backdrop'), panel = backdrop.querySelector('.consent-panel');
    const approve = $('#consent-approve'), cancel = $('#consent-cancel');
    const previous = document.activeElement;
    // Use only backend-provided sanitized fields; never display the raw input in this dialog.
    $('#consent-preview').textContent = JSON.stringify(preview.payload ?? {}, null, 2);
    $('#consent-disclosure').textContent = String(preview.disclosure || 'A cloud request may leave this machine if you approve.');
    backdrop.hidden = false;
    panel.focus();
    function finish(accepted) {
      backdrop.hidden = true;
      $('#consent-preview').textContent = '';
      approve.removeEventListener('click', accept);
      cancel.removeEventListener('click', decline);
      backdrop.removeEventListener('keydown', keys);
      backdrop.removeEventListener('click', outside);
      previous?.focus();
      resolve(accepted);
    }
    const accept = () => finish(true), decline = () => finish(false);
    const outside = e => { if (e.target === backdrop) decline(); };
    const keys = e => {
      if (e.key === 'Escape') { e.preventDefault(); decline(); }
      if (e.key === 'Tab') {
        const targets = [cancel, approve];
        const current = targets.indexOf(document.activeElement);
        e.preventDefault();
        const next = e.shiftKey ? (current <= 0 ? targets.length - 1 : current - 1) : (current + 1) % targets.length;
        targets[next].focus();
      }
    };
    approve.addEventListener('click', accept);
    cancel.addEventListener('click', decline);
    backdrop.addEventListener('keydown', keys);
    backdrop.addEventListener('click', outside);
  });
}

async function runAnalysis(cross) {
  if (state.running) return;
  const input = runInput();
  if (!input) {
    setStatus('Add evidence before running analysis.', 'err');
    (state.srcMode === 'upload' ? dropZone : state.srcMode === 'sample' ? $('#in-sample') : $('#in-text')).focus();
    return;
  }
  const primary = cross ? $('#btn-cross') : $('#btn-run');
  const buttons = [$('#btn-run'), $('#btn-cross')];
  state.running = true;
  buttons.forEach(button => { button.disabled = true; });
  setLoading(primary, true);
  $('#run-progress').classList.add('on');
  state.lastRun = null;
  updateProgress();
  $('#result-card').classList.remove('show');
  $('#verdict-row').hidden = true;
  setStatus('Preparing this run…', 'busy');
  const started = performance.now();
  try {
    // Refresh mode for every run, rather than trusting a cached health response.
    const health = await api('/api/health');
    updateProvider(health);
    let consent = false;
    let previewTicket = '';
    if (state.mode === 'openrouter-demo') {
      setStatus('Generating a local preview; no cloud request yet…', 'busy');
      const preview = await api('/api/analysis-preview', { method: 'POST', ...input });
      if (preview.mode !== 'openrouter-demo' || !preview.payload || typeof preview.payload !== 'object' || !preview.preview_ticket) throw new Error('Could not verify the cloud preview. No analysis request was sent.');
      previewTicket = preview.preview_ticket;
      setStatus('Review the outbound payload and approve or cancel this run.', 'busy');
      $('#run-progress').classList.remove('on');
      consent = await approval(preview);
      if (!consent) { setStatus('Cloud analysis cancelled. Nothing was submitted for this run.'); toast('Cloud run cancelled — nothing was sent.', 'info'); return; }
      $('#run-progress').classList.add('on');
    }
    const options = { ...input, method: 'POST' };
    if (input.body instanceof FormData) {
      const body = new FormData();
      for (const [key, value] of input.body.entries()) body.append(key, value);
      body.append('cloud_consent', String(consent));
      if (consent) body.append('preview_ticket', previewTicket);
      options.body = body;
    } else options.body = JSON.stringify({ ...JSON.parse(input.body), cloud_consent: consent, ...(consent ? { preview_ticket: previewTicket } : {}) });
    setStatus(consent ? 'Approved for this run; analyzing…' : 'Running local review…', 'busy');
    const result = await api(cross ? '/api/cross-check' : '/api/analyze', options);
    paintResult(result, cross);
    const secs = ((performance.now() - started) / 1000).toFixed(1);
    $('#result-card').focus({ preventScroll: true });
    $('#result-card').scrollIntoView({ behavior: reducedMotion() ? 'auto' : 'smooth', block: 'start' });
    setStatus(consent ? `Analysis complete in ${secs}s. Approval applied to this run only.` : `Local review complete in ${secs}s.`, 'ok');
    const n = array((result.result && typeof result.result === 'object' ? result.result : result).findings).length;
    toast(`Review complete — ${n} finding${n === 1 ? '' : 's'} to validate.`, 'success');
  } catch (e) {
    state.lastRun = null;
    $('#verdict-row').hidden = true;
    $('#result-tools').hidden = true;
    $('#result-card').classList.add('show');
    $('#result-hint').textContent = 'Could not analyze this input';
    $('#result-meta').textContent = '';
    $('#result-a').hidden = false;
    $('#result-a').innerHTML = `<p class="inline-error">${icon('alert')}<span>${esc(e.message)}</span></p>`;
    $('#result-b').textContent = '';
    $('#result-b').hidden = true;
    clearStructuredResult();
    setStatus(`Could not run: ${e.message}`, 'err');
    toast(`Analysis failed: ${e.message}`, 'error', 5200);
  } finally {
    state.running = false;
    setLoading(primary, false);
    buttons.forEach(button => { button.disabled = false; });
    $('#run-progress').classList.remove('on');
    updateProgress();
  }
}
$('#btn-run').addEventListener('click', () => runAnalysis(false));
$('#btn-cross').addEventListener('click', () => runAnalysis(true));

/* ================================================================
   7. Results
   ================================================================ */
function clearStructuredResult() {
  ['#result-overview', '#result-facts', '#result-graph', '#result-findings'].forEach(id => $(id).replaceChildren());
  if (state.resultCy) { state.resultCy.destroy(); state.resultCy = null; }
}

function factTable(title, rows, columns, sortKey) {
  if (!rows.length) return '';
  const sortIndex = columns.findIndex(([, key]) => key === sortKey);
  const sorted = [...rows].sort((a, b) => {
    const x = a?.[sortKey], y = b?.[sortKey];
    return Number.isFinite(Number(x)) && Number.isFinite(Number(y)) ? Number(x) - Number(y) : plain(x).localeCompare(plain(y));
  });
  return `<section class="fact-panel"><h4>${esc(title)} <span class="count-pill">${rows.length}</span></h4><div class="table-scroll"><table class="data"><thead><tr>${columns.map(([name], i) =>
    `<th scope="col" aria-sort="${i === sortIndex ? 'ascending' : 'none'}"><button class="sort-heading" type="button" data-sort-column="${i}" data-ascending="${i === sortIndex}" aria-label="Sort by ${esc(name)}">${esc(name)}</button></th>`).join('')}</tr></thead><tbody>${sorted.map(row =>
    `<tr>${columns.map(([, key]) => `<td>${esc(plain(row?.[key]))}</td>`).join('')}</tr>`).join('')}</tbody></table></div></section>`;
}

function paintFacts(track, facts) {
  if (!facts || typeof facts !== 'object') return;
  let html = `<div class="section-title"><h3>${icon('layers')}Extracted facts</h3></div>`;
  if (track === 'nmap') {
    html += factTable('Hosts', array(facts.hosts), [['Address', 'address'], ['State', 'state'], ['Hostnames', 'hostnames'], ['OS', 'os']], 'address');
    html += factTable('Ports · sorted numerically', array(facts.ports_table), [['Host', 'host'], ['Port', 'port'], ['Protocol', 'proto'], ['State', 'state'], ['Service', 'service'], ['Product', 'product'], ['Version', 'version']], 'port');
  } else if (track === 'bloodhound') {
    html += factTable('Nodes', array(facts.nodes), [['ID', 'id'], ['Name', 'name'], ['Type', 'type']], 'id');
    html += factTable('Edges', array(facts.edges), [['From', 'source'], ['Relationship', 'right'], ['To', 'target']], 'source');
    const paths = facts.paths_to_highvalue || {};
    const rows = Object.entries(paths).map(([principal, edges]) => {
      const hops = array(edges);
      const chain = hops.length
        ? `<span class="path-chain">${hops.map((e, i) => `${i === 0 ? `<code>${esc(e.source)}</code>` : ''}<span class="rel">→ ${esc(e.right || e.label || 'edge')} →</span><code>${esc(e.target)}</code>`).join('')}</span>`
        : '<span class="muted">No observed path</span>';
      return `<div class="path-row"><b>${esc(principal)}</b> ${chain}</div>`;
    }).join('');
    html += `<section class="fact-panel"><h4>Paths to high-value nodes</h4>${rows || '<p class="muted">No paths reported.</p>'}</section>`;
  } else if (track === 'http') {
    html += factTable('HTTP transactions', array(facts.transactions), [['Method', 'method'], ['Path', 'path'], ['Status', 'status'], ['Parameters', 'parameters'], ['Response headers', 'response_headers'], ['Source', 'source']], 'path');
  } else {
    for (const [key, value] of Object.entries(facts)) {
      const text = track === 'mobile' && typeof value === 'string' ? value : JSON.stringify(value, null, 2);
      html += `<section class="fact-panel"><h4>${esc(key.replace(/_/g, ' '))}</h4>${codeBlock(text)}</section>`;
    }
  }
  $('#result-facts').innerHTML = html;
  $$('.sort-heading', $('#result-facts')).forEach(button => button.addEventListener('click', () => {
    const table = button.closest('table'), index = Number(button.dataset.sortColumn);
    const ascending = button.dataset.ascending !== 'true';
    $$('.sort-heading', table).forEach(b => { b.dataset.ascending = ''; b.closest('th').setAttribute('aria-sort', 'none'); });
    button.dataset.ascending = String(ascending);
    button.closest('th').setAttribute('aria-sort', ascending ? 'ascending' : 'descending');
    const tbody = table.tBodies[0];
    const rows = Array.from(tbody.rows).sort((a, b) => {
      const x = a.cells[index]?.textContent || '', y = b.cells[index]?.textContent || '';
      const cmp = Number.isFinite(Number(x)) && Number.isFinite(Number(y)) ? Number(x) - Number(y) : x.localeCompare(y, undefined, { numeric: true });
      return ascending ? cmp : -cmp;
    });
    tbody.replaceChildren(...rows);
  }));
}

function paintFindingCards(findings, model) {
  const host = $('#result-findings');
  const present = SEVERITIES.filter(sev => findings.some(f => sevKey(f.severity) === sev.toLowerCase()));
  const filters = findings.length > 1
    ? `<div class="filter-bar" role="group" aria-label="Filter findings by severity"><button type="button" class="chip-btn" data-filter="all" aria-pressed="true">All ${findings.length}</button>${present.map(sev => {
        const n = findings.filter(f => sevKey(f.severity) === sev.toLowerCase()).length;
        return `<button type="button" class="chip-btn" data-filter="${sev.toLowerCase()}" aria-pressed="false">${sev} ${n}</button>`;
      }).join('')}<button type="button" class="btn ghost xs" data-expand="open">${icon('expand')}Expand all</button></div>`
    : '';
  host.innerHTML = `<div class="section-title"><h3>${icon('shield')}Findings <span class="count-pill">${findings.length}</span> <span class="hint">${findings.length} observations · verify each claim</span></h3>${filters}</div>` + (findings.length ? findings.map((f, index) => {
    const sev = sevKey(f.severity), evidence = array(f.evidence);
    return `
    <article class="finding-card" data-sev="${sev}" style="--i:${Math.min(index, 12)}">
      <div class="finding-head"><div><small class="muted">${esc(f.id || `Finding ${index + 1}`)} · ${esc(f.cwe_or_owasp || 'Unmapped')}</small><h4>${esc(f.title)}</h4></div><span class="sev-badge">${esc(f.severity || 'Info')}</span></div>
      <div class="finding-status"><span>${esc(f.verification_status || 'Unverified')}</span><span>${esc(f.grounding_status || 'Unknown grounding')}</span></div>
      <details class="finding-details"><summary>Inspect impact, remediation &amp; evidence (${evidence.length})</summary>
        <p><b>Impact</b> ${esc(f.impact)}</p><p><b>Remediation</b> ${esc(f.remediation)}</p>
        <div class="evidence-list"><b>Evidence</b>${evidence.map(e => `<div class="evidence-item"><code>${esc(e.file)}:${esc(e.line)}</code>${codeBlock(e.snippet, 'Copy evidence snippet')}</div>`).join('') || '<p class="muted">No citations supplied</p>'}</div>
      </details>
      <div class="actions finding-actions"><span class="muted">Human review:</span><button type="button" class="btn sm ok" data-finding="${index}" data-verdict="Verified" aria-pressed="false">${icon('check')}Verified</button><button type="button" class="btn sm warn" data-finding="${index}" data-verdict="Corrected" aria-pressed="false">Needs correction</button><button type="button" class="btn sm bad" data-finding="${index}" data-verdict="Hallucination" aria-pressed="false">Hallucination</button><span class="finding-feedback" role="status"></span></div>
    </article>`;
  }).join('') : `<div class="empty-state">${icon('shield')}<p class="muted">No findings. This does not establish safety.</p></div>`);

  $$('[data-filter]', host).forEach(chip => chip.addEventListener('click', () => {
    $$('[data-filter]', host).forEach(c => c.setAttribute('aria-pressed', String(c === chip)));
    $$('.finding-card', host).forEach(card => { card.hidden = chip.dataset.filter !== 'all' && card.dataset.sev !== chip.dataset.filter; });
  }));
  $('[data-expand]', host)?.addEventListener('click', e => {
    const btn = e.currentTarget, open = btn.dataset.expand === 'open';
    $$('.finding-details', host).forEach(d => { d.open = open; });
    btn.dataset.expand = open ? 'close' : 'open';
    btn.innerHTML = `${icon('expand')}${open ? 'Collapse all' : 'Expand all'}`;
  });
  $$('[data-finding]', host).forEach(button => button.addEventListener('click', async () => {
    const f = findings[Number(button.dataset.finding)], verdict = button.dataset.verdict;
    const card = button.closest('.finding-card'), feedback = $('.finding-feedback', card);
    const evidence = array(f.evidence).map(e => `${e.file}:${e.line} ${e.snippet}`).join(' | ');
    button.disabled = true;
    try {
      await api('/api/validation-log', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({
        phase: 'GUI Analyzer', claim: `${f.id || 'unassigned'}: ${f.title}`, model: model || 'offline', source: evidence || 'No citation',
        check: `${f.verification_status || 'Unverified'} / ${f.grounding_status || 'Unknown'}`, result: verdict, verdict,
      }) });
      $$('[data-verdict]', card).forEach(b => b.setAttribute('aria-pressed', String(b === button)));
      card.dataset.verdict = verdict;
      feedback.textContent = `Logged ${verdict} for ${f.id || f.title}`;
      toast(`Logged “${verdict}” to the validation log.`, 'success', 2600);
      loadHealthBadge();
    } catch (e) {
      feedback.textContent = `Log failed: ${e.message}`;
      toast(`Could not log verdict: ${e.message}`, 'error');
    } finally { button.disabled = false; }
  }));
}

function paintResult(response, cross) {
  state.lastRun = response;
  state.lastCross = cross;
  clearStructuredResult();
  const r = response.result && typeof response.result === 'object' ? response.result : response;
  const structured = Array.isArray(r.findings) && r.extracted_facts && typeof r.extracted_facts === 'object';
  const findings = array(r.findings), facts = r.extracted_facts || {};
  const warnings = [...array(r.warnings), ...array(response.warnings)];
  const counts = ['Critical', 'High', 'Medium', 'Low'].map(sev => [sev, findings.filter(f => String(f.severity).toLowerCase() === sev.toLowerCase()).length]);
  $('#result-overview').innerHTML = structured
    ? `<div class="result-summary"><p>${esc(r.summary || 'Grounded evidence review')}</p><div class="summary-counts">${counts.map(([label, n], i) =>
        `<div data-sev="${label.toLowerCase()}" class="${n ? '' : 'zero'}" style="--i:${i}"><strong data-count="${n}">0</strong><span>${label}</span></div>`).join('')}</div></div>`
    : '';
  $$('#result-overview [data-count]').forEach(el => countUp(el, Number(el.dataset.count)));
  if (warnings.length) $('#result-overview').insertAdjacentHTML('beforeend', `<details class="warnings" open><summary>Coverage notes (${warnings.length})</summary><ul>${warnings.map(w => `<li>${esc(w)}</li>`).join('')}</ul></details>`);
  const mode = response.mode || state.mode;
  $('#result-meta').innerHTML = `<span><b>Mode</b>${esc(mode)}</span><span><b>Track</b>${esc(r.artifact_type || 'Unknown')}</span><span><b>Model</b>${esc(r.model || response.model || 'deterministic')}</span><span><b>Provider</b>${esc(r.provider_status || response.provider_status || 'not reported')}</span><span><b>Artifact</b>${esc(r.filename || 'input')}</span>`;
  if (structured) { paintFacts(r.artifact_type, facts); paintFindingCards(findings, r.model); }
  const comparison = cross && response.model_comparison && typeof response.model_comparison === 'object' ? Object.entries(response.model_comparison) : [];
  const cells = [$('#result-a'), $('#result-b')];
  $('#result-split').classList.toggle('two-col', comparison.length > 1);
  cells.forEach((cell, index) => {
    const entry = comparison[index];
    cell.hidden = !(entry || (index === 0 && !comparison.length));
    if (!entry && index) { cell.textContent = ''; return; }
    const [label, value] = entry || ['Review', r];
    const item = value && typeof value === 'object' ? value : {};
    const detail = item.result && typeof item.result === 'object' ? item.result : item;
    const narrative = detail.markdown || detail.response || (index === 0 ? r.markdown || r.output : '') || '';
    const status = detail.provider_status || item.provider_status || response.provider_status || 'not reported';
    const summary = detail.summary && detail !== r ? `<p>${esc(detail.summary)}</p>` : '';
    cell.innerHTML = `<section class="comparison-panel"><h4>${esc(label)} <span class="tag mute">${esc(status)}</span></h4>${summary}${narrative ? `<details class="markdown-detail"><summary>View narrative</summary>${renderMarkdown(narrative)}</details>` : '<p class="muted">No narrative returned for this provider.</p>'}</section>`;
  });
  $('#result-hint').textContent = cross ? 'Comparison · inspect each provider status' : 'Analysis complete';
  $('#verdict-row').hidden = structured;
  $('#result-tools').hidden = false;
  $('#result-card').classList.add('show');
  if (r.artifact_type === 'bloodhound' && array(facts.nodes).length && array(facts.edges).length) {
    $('#result-graph').innerHTML = `<div class="section-title"><h3>${icon('target')}Attack graph</h3></div><div id="result-cy" class="result-cy" role="img" aria-label="BloodHound relationship graph"></div><div class="result-node-info muted" role="status">Select a node to inspect its relationships.</div><div class="graph-node-list"></div>`;
    state.resultCy = drawGraph(facts, $('#result-cy'));
    $('#result-graph').insertAdjacentHTML('beforeend', `<p class="muted">${array(facts.nodes).length} nodes · ${array(facts.edges).length} edges · ${Object.values(facts.paths_to_highvalue || {}).filter(p => array(p).length).length} paths to high-value nodes</p>`);
  }
  updateProgress();
}

/* result tools: copy JSON / export a Markdown review */
function runToMarkdown(response) {
  const r = response.result && typeof response.result === 'object' ? response.result : response;
  const lines = [
    `# CYVEX review — ${r.filename || 'input'}`, '',
    `- **Generated:** ${new Date().toISOString()}`,
    `- **Mode:** ${response.mode || state.mode}`,
    `- **Track:** ${r.artifact_type || 'Unknown'}`,
    `- **Model:** ${r.model || response.model || 'deterministic'}`, '',
    '> Findings below are machine-extracted and must be validated by a human analyst before reporting.', '',
    '## Summary', '', r.summary || '_No summary returned._', '',
  ];
  const warnings = [...array(r.warnings), ...array(response.warnings)];
  if (warnings.length) lines.push('## Coverage notes', '', ...warnings.map(w => `- ${w}`), '');
  const findings = array(r.findings);
  lines.push(`## Findings (${findings.length})`, '');
  findings.forEach((f, i) => {
    lines.push(`### ${f.id || `F-${i + 1}`} · ${f.title || 'Untitled'}`, '',
      `- **Severity:** ${f.severity || 'Info'}`,
      `- **Mapping:** ${f.cwe_or_owasp || 'Unmapped'}`,
      `- **Status:** ${f.verification_status || 'Unverified'} / ${f.grounding_status || 'Unknown'}`, '',
      `**Impact.** ${f.impact || '—'}`, '', `**Remediation.** ${f.remediation || '—'}`, '');
    array(f.evidence).forEach(e => lines.push(`- \`${e.file}:${e.line}\``, '', '```', String(e.snippet || ''), '```', ''));
  });
  const narrative = r.markdown || r.output;
  if (narrative) lines.push('## Narrative', '', narrative, '');
  return lines.join('\n');
}
$('#btn-copy-result').addEventListener('click', () => {
  if (state.lastRun) copyText(JSON.stringify(state.lastRun, null, 2), 'Result JSON copied');
});
$('#btn-download-md').addEventListener('click', () => {
  if (!state.lastRun) return;
  const r = state.lastRun.result || state.lastRun;
  downloadBlob(`aegis-review-${slug(r.filename || r.artifact_type)}-${new Date().toISOString().slice(0, 10)}.md`, runToMarkdown(state.lastRun), 'text/markdown');
  toast('Markdown review exported.', 'success', 2400);
});

/* legacy (unstructured) human verdict → validation log */
$$('#verdict-row .btn').forEach(b => b.addEventListener('click', async () => {
  if (!state.lastRun) return;
  const verdict = b.dataset.verdict;
  const review = state.lastRun.result || state.lastRun;
  const out = review.markdown || review.output || review.summary || '';
  b.disabled = true;
  try {
    await api('/api/validation-log', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        phase: 'GUI Arena',
        claim: (out || '').slice(0, 220).replace(/\s+/g, ' '),
        model: review.model || 'deterministic',
        source: 'CYVEX Analyzer',
        check: 'Human Analyst Review',
        result: verdict,
        verdict,
      }),
    });
    $$('#verdict-row .btn').forEach(x => x.setAttribute('aria-pressed', String(x === b)));
    b.closest('.actions').querySelector('.muted').textContent = `Logged as ${verdict}`;
    toast(`Logged “${verdict}” to the validation log.`, 'success', 2600);
    loadHealthBadge();
  } catch (e) { toast(`Could not log verdict: ${e.message}`, 'error'); }
  finally { b.disabled = false; }
}));

/* ================================================================
   8. Provider health and archived KPI summary
   ================================================================ */
function updateProvider(h) {
  state.mode = h.mode === 'openrouter-demo' ? 'openrouter-demo' : 'local';
  state.providerReady = typeof h.provider_ready === 'boolean' ? h.provider_ready : !!h.ollama_connected;
  state.providerModel = String(h.provider_model || '');
  const demo = state.mode === 'openrouter-demo';
  $('#dot-ollama').className = 'dot ' + (state.providerReady ? 'ok' : 'bad');
  $('#txt-ollama').textContent = demo ? (state.providerReady ? 'OpenRouter demo ready' : 'Demo provider unavailable') : (state.providerReady ? 'Local Ollama ready' : 'Local Ollama unavailable');
  $('#runtime-location').textContent = demo ? 'Cloud only after per-run approval' : '127.0.0.1 · Local inference';
  $('#privacy-note').textContent = demo ? 'Demo mode: a sanitized payload may be sent to OpenRouter only after you review the preview and approve this run.' : 'Local mode: only local artifacts and bundled samples are analyzed. No external targets are contacted.';
  if (!state.running && !state.lastRun) {
    setStatus(demo ? (state.providerReady ? 'Demo ready. Each run requires preview and explicit approval.' : 'Provider unavailable; deterministic review remains available after preview and approval.') : 'Local mode. Evidence stays on this machine.', state.providerReady ? 'ok' : '');
  }
  $('#cross-label').textContent = demo ? 'Compare baseline + OpenRouter' : 'Compare Qwen + Llama';
  const choices = Array.isArray(h.model_choices) ? h.model_choices : Array.isArray(h.models) ? h.models : null;
  const names = demo ? [state.providerModel || 'OpenRouter demo'] : (choices?.length ? choices.map(c => typeof c === 'string' ? c : c?.id || c?.name).filter(Boolean) : ['qwen2.5:3b', 'llama3.2:3b']);
  $('#model-chips').replaceChildren(...names.map(name => { const chip = document.createElement('span'); chip.className = 'chip'; chip.textContent = name; return chip; }));
  const select = $('#in-model');
  if (demo) {
    select.replaceChildren(new Option(state.providerModel || 'OpenRouter demo', state.providerModel || 'openrouter'));
    select.disabled = true;
  } else {
    select.disabled = false;
    const selected = select.value;
    select.replaceChildren(...names.map(name => new Option(name, name)));
    if (names.includes(selected)) select.value = selected;
  }
}
async function loadHealthBadge() {
  try {
    const h = await api('/api/health');
    updateProvider(h);
    const v = h.stats?.validation || {};
    countUp($('#kpi-prompts'), h.stats?.total_prompts ?? '—');
    countUp($('#kpi-challenges'), h.stats?.total_challenges ?? '—');
    countUp($('#kpi-accuracy'), v.accuracy_pct ?? 0, { suffix: '%', decimals: Number.isInteger(v.accuracy_pct ?? 0) ? 0 : 1 });
    countUp($('#kpi-hallucination'), v.hallucination_pct ?? 0, { suffix: '%', decimals: Number.isInteger(v.hallucination_pct ?? 0) ? 0 : 1 });
    $('#kpi-usable').textContent = 'usable: ' + (v.usable_pct ?? 0) + '%';
    $('#kpi-claims').textContent = 'claims: ' + (v.total ?? 0);
  } catch (e) {
    $('#dot-ollama').className = 'dot bad';
    $('#txt-ollama').textContent = 'Health check failed';
    setStatus('Provider status unavailable. Retry when the local API responds.', 'err');
    $('#kpi-prompts').textContent = '—';
    $('#kpi-challenges').textContent = '—';
  }
}

/* ================================================================
   9. Dashboard
   ================================================================ */
function chartOpts(label, maxVal) {
  return {
    responsive: true,
    maintainAspectRatio: false,
    animation: reducedMotion() ? false : { duration: 750, easing: 'easeOutQuart' },
    interaction: { mode: 'index', intersect: false },
    plugins: {
      legend: { labels: { boxWidth: 10, boxHeight: 10, useBorderRadius: true, borderRadius: 3, font: { weight: '600' } } },
      tooltip: { padding: 10, cornerRadius: 8, boxPadding: 4, titleFont: { weight: '700' } },
    },
    scales: {
      x: { ticks: { font: { size: 11, weight: '600' } }, grid: { display: false }, border: { display: false } },
      y: {
        beginAtZero: true,
        ...(maxVal ? { suggestedMax: maxVal } : {}),
        border: { display: false },
        title: { display: true, text: label, font: { size: 11 } },
      },
    },
  };
}
function applyChartTheme(chart) {
  const text = cssVar('--chart-text'), grid = cssVar('--chart-grid');
  const colors = [cssVar('--chart-a'), cssVar('--chart-b')];
  chart.data.datasets.forEach((ds, i) => { ds.backgroundColor = colors[i % 2]; ds.hoverBackgroundColor = colors[i % 2]; });
  const o = chart.options;
  o.plugins.legend.labels.color = text;
  o.plugins.tooltip.backgroundColor = cssVar('--surface');
  o.plugins.tooltip.titleColor = cssVar('--text');
  o.plugins.tooltip.bodyColor = cssVar('--text-2');
  o.plugins.tooltip.borderColor = cssVar('--border-strong');
  o.plugins.tooltip.borderWidth = 1;
  o.scales.x.ticks.color = text;
  o.scales.y.ticks.color = text;
  o.scales.y.grid.color = grid;
  o.scales.y.title.color = text;
}
function makeBarChart(canvas, labels, tasks, keys, label, maxVal) {
  const chart = new Chart(canvas, {
    type: 'bar',
    data: {
      labels,
      datasets: [
        { label: 'qwen2.5:3b', data: tasks.map(t => t[keys[0]]), borderRadius: 6, borderSkipped: false, maxBarThickness: 28 },
        { label: 'llama3.2:3b', data: tasks.map(t => t[keys[1]]), borderRadius: 6, borderSkipped: false, maxBarThickness: 28 },
      ],
    },
    options: chartOpts(label, maxVal),
  });
  applyChartTheme(chart);
  chart.update('none');
  return chart;
}
function chartState(canvasId, html) {
  const overlay = $(`#${canvasId}`).parentElement.querySelector('.chart-state');
  overlay.hidden = !html;
  overlay.innerHTML = html || '';
}

async function loadCharts() {
  try {
    const b = await api('/api/benchmarks');
    const tasks = array(b.tasks);
    const labels = tasks.map(t => t.task_id);
    chartState('chart-tps', ''); chartState('chart-score', '');
    if (!labels.length) { chartState('chart-tps', '<div class="empty">No benchmark data</div>'); chartState('chart-score', '<div class="empty">No benchmark data</div>'); return; }
    if (typeof Chart !== 'function') throw new Error('Chart renderer unavailable');
    if (!state.charts.tps) {
      state.charts.tps = makeBarChart($('#chart-tps'), labels, tasks, ['qwen_gen_tps', 'llama_gen_tps'], 'tokens / sec');
      state.charts.score = makeBarChart($('#chart-score'), labels, tasks, ['qwen_score', 'llama_score'], 'score / 5', 5);
    } else {
      Object.values(state.charts).forEach(chart => { chart.resize(); chart.update('none'); });
    }
  } catch (e) {
    chartState('chart-tps', `<div class="empty">Benchmark data unavailable: ${esc(e.message)}<br/><button type="button" class="btn sm" data-retry-dashboard>${icon('refresh')}Retry</button></div>`);
    chartState('chart-score', '<div class="empty">Benchmark data unavailable</div>');
    $('[data-retry-dashboard]')?.addEventListener('click', loadCharts, { once: true });
  }
}

async function loadChallenges() {
  const tb = $('#challenges-tbody');
  try {
    const c = await api('/api/challenges');
    state.challenges = array(c.challenges);
    state.challengesLoaded = true;
    if (!state.challenges.length) { tb.innerHTML = '<tr><td colspan="6" class="empty">No challenges</td></tr>'; return; }
    tb.innerHTML = state.challenges.map((ch, i) => {
      const ev = ch.evaluation;
      const ok = ev && (ev.passed === true || ev.correct === true || ev.status === 'correct');
      const tps = ev && ev.gen_tps ? ` &middot; ${Number(ev.gen_tps).toFixed(0)} t/s` : '';
      const badge = ev
        ? `<span class="tag ${ok ? 'ok' : 'warn'}">${ok ? 'archived pass' + tps : 'review'}</span>`
        : '<span class="tag mute">not run</span>';
      const ps = /portswigger/i.test(ch.suite || '') ? ' portswigger' : '';
      return `<tr style="animation-delay:${Math.min(i, 12) * 25}ms">
        <td><span class="suite-pill${ps}">${esc(ch.suite)}</span></td>
        <td>${esc(ch.name)}</td>
        <td><code>${esc(ch.target_param || '')}</code></td>
        <td>${esc(ch.expected_vuln || '')}</td>
        <td>${badge}</td>
        <td><button type="button" class="btn xs" data-load="${esc(ch.id)}" aria-label="Load ${esc(ch.name)} in the analyzer">Load ${icon('arrow-right')}</button></td>
      </tr>`;
    }).join('');
    $$('[data-load]', tb).forEach(btn => btn.addEventListener('click', () => loadChallenge(btn.dataset.load)));
  } catch (e) {
    tb.innerHTML = `<tr><td colspan="6" class="empty">Could not load challenges: ${esc(e.message)} <button type="button" class="btn xs" data-retry-challenges>${icon('refresh')}Retry</button></td></tr>`;
    $('[data-retry-challenges]', tb)?.addEventListener('click', loadChallenges, { once: true });
  }
}
function loadChallenge(id) {
  const ch = state.challenges.find(x => x.id === id);
  if (!ch) return;
  useSample(ch);
  state.lastRun = null;
  $('#result-card').classList.add('show');
  $('#result-hint').textContent = `Loaded challenge: ${ch.name}`;
  $('#result-meta').textContent = '';
  $('#result-tools').hidden = true;
  clearStructuredResult();
  $('#result-a').hidden = false;
  $('#result-a').innerHTML = `<div class="muted">Challenge <b>${esc(ch.name)}</b> selected as a bundled sample. Click <b>Run analysis</b> for offline review.</div>`;
  $('#result-b').hidden = true;
  $('#verdict-row').hidden = true;
  updateProgress();
  $('.main').scrollTo({ top: 0, behavior: reducedMotion() ? 'instant' : 'smooth' });
  toast(`Loaded “${ch.name}”. Press Ctrl + Enter to run.`, 'info', 3200);
}

async function loadDashboard() {
  const health = loadHealthBadge();
  if (state.view === 'dashboard') await loadCharts();
  if (!state.challengesLoaded) await loadChallenges();
  await health;
}

/* ================================================================
   10. AD attack graph (shared renderer for the fixture and results)
   ================================================================ */
const GRAPH_LAYOUT = { name: 'breadthfirst', directed: true, padding: 38, spacingFactor: 1.55, avoidOverlap: true };

function graphStyle() {
  const c = cssVar;
  return [
    { selector: 'node', style: {
      'background-color': c('--graph-node'), 'border-width': 2, 'border-color': c('--graph-node-bd'),
      label: 'data(label)', color: c('--graph-label'), 'font-size': 10, 'font-weight': 600,
      'text-wrap': 'wrap', 'text-max-width': 130, 'text-valign': 'bottom', 'text-margin-y': 6,
      'text-background-color': c('--graph-label-bg'), 'text-background-opacity': 0.88,
      'text-background-padding': '2px', 'text-background-shape': 'roundrectangle',
      width: 32, height: 32,
      'transition-property': 'opacity, border-width, width, height, underlay-opacity', 'transition-duration': '220ms',
    } },
    { selector: 'node[?path]', style: { 'background-color': c('--graph-path'), 'border-color': c('--graph-path-bd'), 'border-width': 3, width: 36, height: 36 } },
    { selector: 'node[?highvalue]', style: { 'background-color': c('--graph-hv'), 'border-color': c('--graph-hv-bd'), shape: 'round-diamond', width: 40, height: 40 } },
    { selector: 'edge', style: {
      width: 1.6, 'line-color': c('--graph-edge'), 'target-arrow-color': c('--graph-edge'),
      'target-arrow-shape': 'triangle', 'arrow-scale': 0.9, 'curve-style': 'bezier',
      label: 'data(label)', 'font-size': 9, color: c('--text-2'),
      'text-background-color': c('--graph-label-bg'), 'text-background-opacity': 0.92,
      'text-background-padding': '2px', 'text-rotation': 'autorotate',
      'transition-property': 'opacity', 'transition-duration': '220ms',
    } },
    { selector: 'edge[?path]', style: {
      width: 3.2, 'line-color': c('--graph-edge-path'), 'target-arrow-color': c('--graph-edge-path'),
      color: c('--graph-edge-path'), 'font-weight': 700, 'z-index': 10,
      'line-style': 'dashed', 'line-dash-pattern': [9, 4],
    } },
    { selector: '.dim', style: { opacity: 0.16 } },
    { selector: 'node.sel', style: { 'border-width': 4, 'border-color': c('--brand'), 'underlay-color': c('--brand'), 'underlay-opacity': 0.18, 'underlay-padding': 9, 'underlay-shape': 'ellipse' } },
  ];
}

/* Animated "marching ants" on attack-path edges; paused when hidden or reduced motion. */
function animatePathEdges(cy) {
  if (reducedMotion()) return;
  let offset = 0, last = 0;
  const step = now => {
    if (cy.destroyed()) return;
    if (now - last > 50 && cy.container()?.offsetParent) {
      offset = (offset + 1) % 130;
      cy.edges('[?path]').style('line-dash-offset', -offset);
      last = now;
    }
    requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

function renderNodeInfo(target, node) {
  const d = node.data();
  const outEdges = node.outgoers('edge').map(ed => `${ed.data('label')} → ${ed.target().data('label')}`);
  const inEdges = node.incomers('edge').map(ed => `${ed.source().data('label')} → ${ed.data('label')}`);
  const pathBadge = d.path ? '<span class="tag ok">On BFS shortest path</span>' : '<span class="tag mute">Not on shortest path</span>';
  target.classList.remove('muted');
  target.innerHTML =
    `<div class="node-info-head"><b>${esc(d.label)}</b><span class="tag warn">${esc(d.kind)}</span>${pathBadge}${d.highvalue ? '<span class="tag bad">High value</span>' : ''}</div>` +
    `<dl><dt>ID</dt><dd><code>${esc(d.id)}</code></dd>` +
    `<dt>Enabled</dt><dd>${d.enabled ? 'Yes' : 'No'}</dd>` +
    `<dt>SPN</dt><dd>${esc(d.spn || 'none')}</dd>` +
    (d.reason ? `<dt>Risk context</dt><dd>${esc(d.reason)}</dd>` : '') +
    `<dt>Inbound</dt><dd>${inEdges.length ? esc(inEdges.join(' · ')) : '—'}</dd>` +
    `<dt>Outbound</dt><dd>${outEdges.length ? esc(outEdges.join(' · ')) : '—'}</dd></dl>`;
  target.classList.remove('flash'); void target.offsetWidth; target.classList.add('flash');
}

function createGraph(container, elements, { infoTarget, listHost, nodes, padding = 36 }) {
  if (typeof cytoscape !== 'function') { container.innerHTML = '<div class="empty">Graph renderer unavailable.</div>'; return null; }
  // Plain wheel scrolls the page; Ctrl/⌘ + wheel zooms (avoids trapping page scroll).
  const cy = cytoscape({ container, elements, style: graphStyle(), layout: { ...GRAPH_LAYOUT, animate: false }, userZoomingEnabled: false, minZoom: 0.2, maxZoom: 3 });
  cy.fit(undefined, padding);
  container.addEventListener('wheel', e => {
    if (!(e.ctrlKey || e.metaKey)) return;
    e.preventDefault();
    const rect = container.getBoundingClientRect();
    const level = Math.min(cy.maxZoom(), Math.max(cy.minZoom(), cy.zoom() * (e.deltaY < 0 ? 1.12 : 1 / 1.12)));
    cy.zoom({ level, renderedPosition: { x: e.clientX - rect.left, y: e.clientY - rect.top } });
  }, { passive: false });
  container.title = 'Drag to pan · Ctrl + scroll to zoom';
  const selectNode = (id, { center = true } = {}) => {
    const node = cy.getElementById(id);
    if (!node.length) return;
    cy.elements().removeClass('sel dim');
    cy.elements().not(node.closedNeighborhood()).addClass('dim');
    node.addClass('sel');
    if (center) cy.animate({ center: { eles: node }, duration: reducedMotion() ? 0 : 320, easing: 'ease-out-cubic' });
    if (infoTarget) renderNodeInfo(infoTarget, node);
    if (listHost) $$('[data-node-id]', listHost).forEach(b => b.setAttribute('aria-pressed', String(b.dataset.nodeId === id)));
  };
  cy.on('tap', 'node', event => selectNode(event.target.id(), { center: false }));
  cy.on('tap', event => { if (event.target === cy) { cy.elements().removeClass('sel dim'); if (listHost) $$('[data-node-id]', listHost).forEach(b => b.setAttribute('aria-pressed', 'false')); } });
  if (listHost) renderNodeList(listHost, nodes, selectNode);
  animatePathEdges(cy);
  return cy;
}

function renderNodeList(host, nodes, selectNode) {
  host.innerHTML = `<details><summary>Keyboard-accessible node list (${nodes.length})</summary>` +
    `<input type="text" class="node-filter" placeholder="Filter nodes…" aria-label="Filter nodes" />` +
    `<div class="graph-node-buttons">${nodes.map(n => `<button class="btn sm" type="button" aria-pressed="false" data-node-id="${esc(n.id)}">${esc(n.name || n.label || n.id)} · ${esc(n.type || n.kind || 'Entity')}</button>`).join('')}</div></details>`;
  $$('[data-node-id]', host).forEach(button => button.addEventListener('click', () => selectNode(button.dataset.nodeId)));
  $('.node-filter', host).addEventListener('input', e => {
    const q = e.target.value.trim().toLowerCase();
    $$('[data-node-id]', host).forEach(b => { b.hidden = !!q && !b.textContent.toLowerCase().includes(q); });
  });
}

function drawGraph(facts, container) {
  const nodeIds = new Set(array(facts.nodes).map(n => String(n.id)));
  const highlightedNodes = new Set(), highlightedEdges = new Set();
  Object.entries(facts.paths_to_highvalue || {}).forEach(([principal, path]) => {
    if (!array(path).length) return;
    highlightedNodes.add(principal);
    array(path).forEach(hop => {
      highlightedNodes.add(String(hop.source)); highlightedNodes.add(String(hop.target));
      highlightedEdges.add(String(hop.id));
      array(hop.prerequisites).forEach(prerequisite => highlightedEdges.add(String(prerequisite.id)));
    });
  });
  const elements = array(facts.nodes).map(n => ({ data: {
    id: String(n.id), label: String(n.name || n.label || n.id), kind: String(n.type || 'Entity'),
    highvalue: !!n.highvalue, spn: String(n.spn || ''), enabled: n.enabled !== false,
    reason: String(n.risk_reason || n.description || ''), path: highlightedNodes.has(String(n.id)),
  } }));
  array(facts.edges).forEach((e, i) => {
    if (nodeIds.has(String(e.source)) && nodeIds.has(String(e.target))) elements.push({ data: {
      id: String(e.id || `edge-${i}`), source: String(e.source), target: String(e.target),
      label: String(e.right || e.label || e.type || ''), path: highlightedEdges.has(String(e.id)),
    } });
  });
  return createGraph(container, elements, {
    infoTarget: container.parentElement.querySelector('.result-node-info'),
    listHost: container.parentElement.querySelector('.graph-node-list'),
    nodes: array(facts.nodes), padding: 30,
  });
}

async function loadGraph() {
  if (state.cy) { state.cy.resize(); state.cy.fit(undefined, 36); return; }
  try {
    const g = await api('/api/ad-graph');
    const hl = new Set(g.highlighted_nodes || []);
    const hlEdges = new Set(g.highlighted_edges || []);
    const nodes = array(g.nodes).map(n => ({ data: {
      id: n.id, label: n.label || n.name || n.id, kind: n.kind || n.type || 'Entity',
      highvalue: !!n.highvalue, enabled: n.enabled !== false, spn: n.spn || '',
      reason: n.risk_reason || n.description || '', path: hl.has(n.id),
    } }));
    const edges = array(g.edges).map((e, i) => {
      const id = e.id || `e${i}`;
      return { data: { id, source: e.source, target: e.target, label: e.label || e.right || e.relationship || e.kind || e.type || '', path: hlEdges.has(id) } };
    });
    state.cy = createGraph($('#cy'), [...nodes, ...edges], { infoTarget: $('#node-info'), listHost: $('#ad-node-list'), nodes: array(g.nodes) });
    const pathCount = Object.values(g.ground_truth?.paths_to_highvalue || {}).filter(p => Array.isArray(p) && p.length).length;
    $('#graph-hint').textContent = `${nodes.length} nodes · ${edges.length} edges · ${pathCount} shortest paths`;
  } catch (e) {
    $('#graph-hint').textContent = 'unavailable';
    $('#cy').innerHTML = `<div class="empty">${esc(e.message)}</div>`;
  }
}

$$('[data-graph]').forEach(btn => btn.addEventListener('click', () => {
  const cy = state.cy;
  if (!cy) return;
  const duration = reducedMotion() ? 0 : 260;
  const center = { x: cy.width() / 2, y: cy.height() / 2 };
  switch (btn.dataset.graph) {
    case 'zoom-in':  cy.animate({ zoom: { level: Math.min(cy.zoom() * 1.3, cy.maxZoom()), renderedPosition: center }, duration }); break;
    case 'zoom-out': cy.animate({ zoom: { level: Math.max(cy.zoom() / 1.3, cy.minZoom()), renderedPosition: center }, duration }); break;
    case 'fit':      cy.animate({ fit: { padding: 36 }, duration }); break;
    case 'layout':   cy.layout({ ...GRAPH_LAYOUT, animate: !reducedMotion(), animationDuration: 550, animationEasing: 'ease-out-cubic' }).run(); break;
    case 'png': {
      const uri = cy.png({ full: true, scale: 2, bg: cssVar('--surface-2') });
      fetch(uri).then(r => r.blob()).then(blob => { downloadBlob('ad-attack-graph.png', blob); toast('Graph image downloaded.', 'success', 2200); });
      break;
    }
    default: break;
  }
}));

/* ================================================================
   11. Reports
   ================================================================ */
function initReports() {
  if (state.reportsReady) return;
  state.reportsReady = true;

  const input = $('#cvss-vector');
  $('#cvss-form').addEventListener('submit', async e => {
    e.preventDefault();
    const v = input.value.trim();
    const out = $('#cvss-out');
    if (!v) { input.classList.remove('invalid'); void input.offsetWidth; input.classList.add('invalid'); input.focus(); return; }
    setLoading($('#btn-cvss'), true);
    try {
      const r = await api('/api/cvss', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ vector: v }) });
      input.classList.remove('invalid');
      const score = Number(r.base_score) || 0;
      const sev = sevKey(r.severity);
      out.innerHTML = `<div class="cvss-result" data-sev="${sev}"><div class="cvss-score" data-count="${score}">0.0</div><div class="cvss-meter"><span class="sev-badge">${esc(r.severity)}</span><div class="cvss-meter-track"><div class="cvss-meter-fill"></div></div></div></div>`;
      countUp($('.cvss-score', out), score, { decimals: 1 });
      requestAnimationFrame(() => requestAnimationFrame(() => { $('.cvss-meter-fill', out).style.width = `${Math.min(score, 10) * 10}%`; }));
    } catch (err) {
      input.classList.remove('invalid'); void input.offsetWidth; input.classList.add('invalid');
      out.innerHTML = `<div class="cvss-error">Invalid vector: ${esc(err.message)}</div>`;
    } finally { setLoading($('#btn-cvss'), false); }
  });
  input.addEventListener('input', () => input.classList.remove('invalid'));
  $$('[data-cvss]').forEach(chip => chip.addEventListener('click', () => {
    input.value = chip.dataset.cvss;
    $('#cvss-form').requestSubmit();
  }));

  $$('[data-export]').forEach(b => b.addEventListener('click', async () => {
    $$('[data-export]').forEach(x => { x.disabled = true; });
    b.classList.add('is-loading');
    $('#export-out').innerHTML = '<span class="spinner"></span><span>Building deliverable…</span>';
    try {
      const target = b.dataset.export === 'report' ? 'human_report' : b.dataset.export;
      const r = await api('/api/report/export', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ target }) });
      const links = array(r.files).map(f => {
        const localUrl = String(f.url || '');
        if (!localUrl.startsWith('/deliverables/') && !localUrl.startsWith('/api/report/')) return document.createTextNode('Unavailable export');
        const a = document.createElement('a');
        a.className = 'dl-link'; a.href = localUrl; a.target = '_blank'; a.rel = 'noopener noreferrer';
        a.innerHTML = icon('download');
        a.append(String(f.label || 'Download'));
        return a;
      });
      $('#export-out').replaceChildren(...(links.length ? links : [document.createTextNode('No files returned.')]));
      toast(`${b.querySelector('b').textContent} ready to download.`, 'success');
    } catch (e) {
      $('#export-out').textContent = 'Export failed: ' + e.message;
      toast(`Export failed: ${e.message}`, 'error', 5200);
    } finally {
      b.classList.remove('is-loading');
      $$('[data-export]').forEach(x => { x.disabled = false; });
    }
  }));

  $('#poc-gallery').addEventListener('click', e => {
    const card = e.target.closest('[data-poc]');
    if (card) openLightbox(Number(card.dataset.poc));
  });
}

async function loadReportData() {
  if (state.reportDataLoaded) return;
  try {
    const d = await api('/api/report/diff');
    state.reportDataLoaded = true;
    const s = d.stats || {};
    const similarity = Number(s.word_similarity_pct ?? 0);
    $('#diff-hint').textContent = `${similarity}% word similarity`;
    const stats = [
      ['AI draft words', s.ai_words], ['Human-edited words', s.human_words],
      ['Words inserted (net)', s.added_words], ['Words deleted', s.removed_words],
      ['Replaced (AI → Human)', `${s.replaced_ai_words ?? '—'} → ${s.replaced_human_words ?? '—'}`],
      ['Line-level similarity', (s.line_similarity_pct ?? 0) + '%'],
    ];
    const diffLines = array(d.unified_diff_lines).slice(0, 80);
    const diffHtml = diffLines.map(line => {
      const cls = /^@@/.test(line) ? 'hunk' : /^\+(?!\+\+)/.test(line) ? 'add' : /^-(?!--)/.test(line) ? 'del' : '';
      return `<span class="${cls}">${esc(line) || ' '}</span>`;
    }).join('');
    $('#diff-out').classList.remove('muted');
    $('#diff-out').innerHTML =
      `<div class="stat-grid">${stats.map(([k, v], i) => `<div class="stat" style="--i:${i}"><div class="k">${esc(k)}</div><div class="v">${esc(v ?? '—')}</div></div>`).join('')}</div>` +
      `<div class="similarity"><div class="muted">Word similarity between AI draft and human-edited report</div><div class="similarity-track"><div class="similarity-fill" id="similarity-fill"></div></div></div>` +
      (diffHtml ? `<details class="diff-details"><summary>Show unified diff excerpt</summary><pre class="diff-view">${diffHtml}</pre></details>` : '');
    requestAnimationFrame(() => requestAnimationFrame(() => { $('#similarity-fill').style.width = `${Math.max(0, Math.min(similarity, 100))}%`; }));

    state.pocs = array(d.pocs).filter(p => String(p.url || '').startsWith('/deliverables/assets/'));
    const pretty = name => String(name || '').replace(/^poc-\d+-/, '').replace(/\.png$/i, '').replace(/-/g, ' ').toUpperCase();
    $('#poc-gallery').innerHTML = state.pocs.map((p, i) =>
      `<button type="button" class="poc-card" data-poc="${i}" style="--i:${i}" aria-label="Open ${esc(p.name)} preview">` +
      `<span class="poc-thumb"><img src="${esc(p.url)}" alt="${esc(p.name)}" /></span>` +
      `<span class="poc-cap"><span>${esc(pretty(p.name))}</span>${icon('fit')}</span></button>`
    ).join('') || '<div class="empty">No PoC images</div>';
  } catch (e) {
    $('#diff-out').innerHTML = `<div class="empty">${esc(e.message)}<br/><button type="button" class="btn sm" data-retry-reports>${icon('refresh')}Retry</button></div>`;
    $('[data-retry-reports]')?.addEventListener('click', loadReportData, { once: true });
    $('#poc-gallery').innerHTML = '';
  }
}

function loadReports() { initReports(); loadReportData(); }

/* lightbox */
function openLightbox(index) {
  if (!state.pocs.length) return;
  state.lightboxIndex = (index + state.pocs.length) % state.pocs.length;
  const p = state.pocs[state.lightboxIndex];
  $('#lightbox-img').src = p.url;
  $('#lightbox-img').alt = p.name;
  $('#lightbox-cap').textContent = `${p.name} · ${state.lightboxIndex + 1} / ${state.pocs.length}`;
  const multiple = state.pocs.length > 1;
  $('#lb-prev').hidden = !multiple; $('#lb-next').hidden = !multiple;
  if (!$('#lightbox').open) $('#lightbox').showModal();
}
$('#lb-prev').addEventListener('click', () => openLightbox(state.lightboxIndex - 1));
$('#lb-next').addEventListener('click', () => openLightbox(state.lightboxIndex + 1));
$('#lightbox').addEventListener('keydown', e => {
  if (e.key === 'ArrowLeft') { e.preventDefault(); openLightbox(state.lightboxIndex - 1); }
  if (e.key === 'ArrowRight') { e.preventDefault(); openLightbox(state.lightboxIndex + 1); }
});

/* ================================================================
   11b. Engagements — persistent SQLite workflow
        Stage 1 (saved instantly) → Stage 2 SSE enrichment → review → export
   ================================================================ */
const REVIEW_STATES = ['Pending', 'Verified', 'Needs Edit', 'Hallucination'];
const REVIEW_TONE = { Pending: 'mute', Verified: 'ok', 'Needs Edit': 'warn', Hallucination: 'bad' };
const TRACK_LABEL = { nmap: 'Nmap', enum: 'Enumeration', bloodhound: 'BloodHound / AD', mobile: 'Android', http: 'HTTP',
  ldap: 'LDAP domain dump', subfinder: 'subfinder', httpx: 'httpx', ffuf: 'ffuf', sqlmap: 'sqlmap', nuclei: 'nuclei',
  dalfox: 'Dalfox / XSS', katana: 'Katana', arjun: 'Arjun', gospider: 'Gospider', nikto: 'Nikto',
  whatweb: 'WhatWeb', wafw00f: 'WAFW00F', 'enum4linux-ng': 'enum4linux-ng', smbmap: 'SMBMap',
  certipy: 'Certipy / AD CS', dnsrecon: 'DNSRecon' };
var eng = {  // var: read by theme code that runs before this section initialises
  list: [], current: null, loaded: false, src: 'upload', abort: null, streaming: false, tab: 'overview',
  activeAbort: null, activeStreaming: false, activeToolsLoaded: false,
  queue: [], charts: {}, demo: false,
  filters: { sev: 'all', review: '', source: '', q: '', art: '' }, cy: null, graphs: [], graphIndex: 0,
};

const fmtDate = iso => { try { return new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }); } catch { return iso || '—'; } };
const shortHash = h => String(h || '').slice(0, 12);

function sessionHeaders(extra = {}) {
  const headers = new Headers(extra);
  const session = document.querySelector('meta[name="vapt-session"]')?.content;
  if (session) headers.set('X-VAPT-Session', session);
  return headers;
}

/* POST and consume a text/event-stream response (EventSource cannot POST or send headers). */
async function sseFetch(url, init, onEvent) {
  const res = await fetch(url, { ...init, credentials: 'same-origin' });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try { const j = await res.json(); detail = typeof j.detail === 'string' ? j.detail : detail; } catch { /* not JSON */ }
    throw new Error(detail);
  }
  if (!(res.headers.get('content-type') || '').includes('text/event-stream')) { onEvent('stage1', await res.json()); return; }
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let cut;
    while ((cut = buffer.indexOf('\n\n')) >= 0) {
      const block = buffer.slice(0, cut); buffer = buffer.slice(cut + 2);
      let event = 'message', data = '';
      block.split('\n').forEach(line => {
        if (line.startsWith('event: ')) event = line.slice(7);
        else if (line.startsWith('data: ')) data += line.slice(6);
      });
      if (data) { try { onEvent(event, JSON.parse(data)); } catch (e) { console.warn('Bad SSE payload', e); } }
    }
  }
}

/* ---------- list ---------- */
async function loadEngagements(selectId) {
  try {
    const data = await api('/api/engagements');
    eng.list = array(data.engagements);
    if (data.db_path) $('#eng-db-label').textContent = `SQLite · ${data.db_path}`;
    eng.demo = !!data.demo;
    if (!eng.createTouched) setCreateOpen(!eng.list.length);
    $('#eng-demo-pill').hidden = !eng.demo;
    eng.loaded = true;
    renderEngList();
    const remembered = Number(localStorage.getItem('aegis-engagement') || 0);
    const target = selectId || eng.current?.id || (eng.list.some(e => e.id === remembered) ? remembered : 0);
    if (target) await selectEngagement(target, { quiet: true });
    else showEngDetail(false);
  } catch (e) {
    $('#eng-list').innerHTML = `<li class="eng-list-empty">${esc(e.message)}</li>`;
  }
}

function renderEngList() {
  const q = $('#eng-search').value.trim().toLowerCase();
  const items = eng.list.filter(e => !q || `${e.name} ${e.client_or_lab}`.toLowerCase().includes(q));
  $('#eng-count').textContent = eng.list.length;
  $('#eng-list').innerHTML = items.length ? items.map((e, i) => {
    const sev = e.counts?.by_severity || {};
    const chips = SEVERITIES.filter(s => sev[s]).map(s => `<span data-sev="${sevKey(s)}">${sev[s]} ${s[0]}</span>`).join('');
    return `<li><button type="button" class="eng-item" style="--i:${i}" data-eng-id="${e.id}" aria-current="${eng.current?.id === e.id}">` +
      `<b>${esc(e.name)}</b><small>${esc(e.client_or_lab || 'Lab')} · ${e.counts?.artifacts || 0} artifacts · ${e.counts?.by_review_status?.Verified || 0}/${e.counts?.findings || 0} verified</small>` +
      `${chips ? `<span class="eng-mini-sev">${chips}</span>` : ''}</button></li>`;
  }).join('') : `<li class="eng-list-empty">${eng.list.length ? 'No match.' : 'No engagements yet — create the first one below.'}</li>`;
}

function showEngDetail(show) {
  $('#eng-detail').hidden = !show;
  $('#eng-empty').hidden = show;
}

async function selectEngagement(id, { quiet = false } = {}) {
  try {
    eng.current = await api(`/api/engagements/${Number(id)}`);
  } catch (e) {
    if (!quiet) toast(e.message, 'error');
    localStorage.removeItem('aegis-engagement');
    eng.current = null; showEngDetail(false); renderEngList();
    return;
  }
  try { localStorage.setItem('aegis-engagement', String(eng.current.id)); } catch { /* storage unavailable */ }
  if (eng.shownId !== eng.current.id) {
    eng.shownId = eng.current.id;
    eng.filters.art = '';
    eng.queue = []; renderQueue();
    fillActiveScopeForm();
    setEngTab(array(eng.current.artifacts).length ? 'overview' : 'evidence', { silent: true });
  }
  showEngDetail(true);
  renderEngList();
  renderEngAll();
  if (!quiet) $('#eng-title').focus({ preventScroll: true });
  loadEngGraph();
}

/* ---------- detail ---------- */
function engCounts() {
  const f = array(eng.current?.findings);
  const by = s => f.filter(x => x.review_status === s).length;
  return { total: f.length, verified: by('Verified'), pending: by('Pending'), edit: by('Needs Edit'),
           halluc: by('Hallucination'), ai: f.filter(x => x.source_type === 'AI-Enriched').length,
           active: f.filter(x => x.collection_type === 'Active').length };
}

function renderEngHeader() {
  const e = eng.current, c = engCounts();
  $('#eng-title').textContent = e.name;
  $('#eng-meta').textContent = `#${e.id} · ${e.client_or_lab || 'Lab'} · created ${fmtDate(e.created_at)} · updated ${fmtDate(e.updated_at)}`;
  $('#eng-notes-view').textContent = e.notes || '';
  const stats = [
    ['Artifacts', array(e.artifacts).length, ''], ['Findings', c.total, ''], ['Verified', c.verified, 'ok'],
    ['Pending', c.pending, c.pending ? 'warn' : ''], ['Needs edit', c.edit, c.edit ? 'warn' : ''],
    ['Hallucination', c.halluc, c.halluc ? 'bad' : ''], ['AI-enriched', c.ai, ''], ['Active', c.active, c.active ? 'ok' : ''],
  ];
  $('#eng-stats').innerHTML = stats.map(([k, v, tone], i) => `<div class="eng-stat ${tone}" style="--i:${i}"><div class="k">${k}</div><div class="v" data-count="${v}">0</div></div>`).join('');
  $$('#eng-stats .v').forEach(el => countUp(el, Number(el.dataset.count)));
  const f = array(e.findings);
  $('#eng-sevbar').innerHTML = SEVERITIES.map(s => {
    const n = f.filter(x => x.severity === s).length;
    return n ? `<span data-sev="${sevKey(s)}" data-w="${(n / f.length) * 100}" title="${s}: ${n}"></span>` : '';
  }).join('');
  $('#eng-sevbar').setAttribute('aria-label', 'Severity distribution: ' + SEVERITIES.map(s => `${s} ${f.filter(x => x.severity === s).length}`).join(', '));
  requestAnimationFrame(() => requestAnimationFrame(() => $$('#eng-sevbar span').forEach(sp => { sp.style.width = sp.dataset.w + '%'; })));
  const verified = c.verified;
  $('#eng-export').disabled = !verified;
  $('#eng-export-note').textContent = verified
    ? `${verified} Verified finding(s) will be exported. Pending (${c.pending}), Needs Edit (${c.edit}) and Hallucination (${c.halluc}) are excluded and counted in the appendix.`
    : 'Mark at least one finding as Verified to enable export.';
}

function renderEngArtifacts() {
  const arts = array(eng.current.artifacts), f = array(eng.current.findings);
  $('#eng-art-count').textContent = arts.length;
  $('#eng-art-body').innerHTML = arts.length ? arts.map(a => `<tr>
      <td><b>${esc(a.filename)}</b></td>
      <td><span class="tag brand">${esc(TRACK_LABEL[a.artifact_type] || a.artifact_type)}</span></td>
      <td><code title="${esc(a.sha256)}">${esc(shortHash(a.sha256))}…</code></td>
      <td>${a.stage1_ms != null ? `${Number(a.stage1_ms).toFixed(1)} ms` : '—'}</td>
      <td>${f.filter(x => x.artifact_id === a.id).length}</td>
      <td>${esc(fmtDate(a.uploaded_at))}</td>
      <td><button type="button" class="btn xs" data-enrich="${a.id}" title="Re-run Stage 2 for this artifact (Pending findings only)">${icon('refresh')}AI enrich</button></td>
    </tr>`).join('') : '<tr><td colspan="7" class="muted">No artifacts yet. Add one above.</td></tr>';
}

function findingMatches(f) {
  const { sev, review, source, q } = eng.filters;
  if (sev !== 'all' && sevKey(f.severity) !== sev) return false;
  if (review && f.review_status !== review) return false;
  if (source === 'Active' && f.collection_type !== 'Active') return false;
  if (source && source !== 'Active' && f.source_type !== source) return false;
  if (eng.filters.art && String(f.artifact_id) !== eng.filters.art) return false;
  if (q && !`${f.title} ${f.asset || ''} ${f.rule_id || ''} ${f.cwe_owasp || ''}`.toLowerCase().includes(q)) return false;
  return true;
}

function reviewCard(f, index) {
  const sev = sevKey(f.severity), ev = array(f.evidence);
  const ai = f.source_type === 'AI-Enriched';
  const active = f.collection_type === 'Active';
  const aiFields = array(f.ai_fields);
  const art = array(eng.current.artifacts).find(a => a.id === f.artifact_id);
  return `<article class="finding-card rv-card" tabindex="0" data-fid="${f.id}" data-sev="${sev}" data-review="${esc(f.review_status)}" style="--i:${Math.min(index, 12)}" aria-label="${esc(f.severity)} finding: ${esc(f.title)}. Review status ${esc(f.review_status)}. Press V, E or H to review.">
    <div class="finding-head"><div><small class="muted">${esc(f.rule_id || 'rule')} · ${esc(f.cwe_owasp || 'Unmapped')}</small><h4>${esc(f.title)}</h4></div><span class="sev-badge">${esc(f.severity)}</span></div>
    <div class="rv-meta">
      <span class="tag ${REVIEW_TONE[f.review_status] || 'mute'}">${esc(f.review_status)}</span>
      <span class="tag ${ai ? 'ai' : 'brand'}">${ai ? 'AI-Enriched' : 'Deterministic'}</span>
      ${active ? '<span class="tag active">Active</span>' : ''}
      <span class="tag mute">${esc(f.confidence || 'Firm')}</span>
      ${f.cvss_score != null ? `<span class="tag mute">CVSS ${esc(f.cvss_score)}</span>` : ''}
      ${f.asset ? `<span class="tag mute" title="Asset">${esc(String(f.asset).slice(0, 60))}</span>` : ''}
      ${art ? `<span class="tag mute" title="Artifact">${esc(art.filename)}</span>` : ''}
    </div>
    <details class="finding-details"><summary>Evidence, impact &amp; remediation (${ev.length} citation${ev.length === 1 ? '' : 's'})</summary>
      <div class="evidence-list">${ev.map(e => `<div class="evidence-item"><div class="ev-head"><code>${esc(e.file)}:${esc(e.line)}${e.line_end && e.line_end !== e.line ? `-${esc(e.line_end)}` : ''}</code><button type="button" class="btn xs ghost" data-src-view data-art="${Number(f.artifact_id)}" data-file="${esc(e.file)}" data-line="${Number(e.line) || 1}" data-end="${Number(e.line_end) || Number(e.line) || 1}" aria-expanded="false">${icon('expand')}Show in artifact</button></div>${codeBlock(e.snippet, 'Copy evidence snippet')}<div class="src-view" hidden></div></div>`).join('') || '<p class="muted">No citations</p>'}</div>
      ${ai ? `<p class="rv-ai-note">${icon('info')} Stage 2 rewrote: ${esc(aiFields.join(', ') || 'text')} — validated by the grounding guard; review before verifying.</p>` : ''}
      <div class="rv-grid">
        <div><label for="rv-sev-${f.id}">Severity</label><select id="rv-sev-${f.id}" data-field="severity">${SEVERITIES.map(s => `<option${s === f.severity ? ' selected' : ''}>${s}</option>`).join('')}</select></div>
        <div><label for="rv-cvss-${f.id}">CVSS 3.1 vector <span class="hint">score is recomputed</span></label><div class="rv-cvss"><input type="text" id="rv-cvss-${f.id}" data-field="cvss_vector" spellcheck="false" value="${esc(f.cvss_vector || '')}" placeholder="CVSS:3.1/AV:N/AC:L/…" /></div></div>
        <div><label for="rv-cwe-${f.id}">CWE / OWASP</label><input type="text" id="rv-cwe-${f.id}" data-field="cwe_owasp" value="${esc(f.cwe_owasp || '')}" /></div>
      </div>
      <div class="rv-field"><label for="rv-imp-${f.id}">Impact</label><textarea id="rv-imp-${f.id}" data-field="impact" rows="3">${esc(f.impact || '')}</textarea></div>
      <div class="rv-field"><label for="rv-rem-${f.id}">Remediation</label><textarea id="rv-rem-${f.id}" data-field="remediation" rows="3">${esc(f.remediation || '')}</textarea></div>
      <div class="rv-field"><label for="rv-note-${f.id}">Analyst notes <span class="hint">included in the report</span></label><textarea id="rv-note-${f.id}" data-field="analyst_notes" rows="2" placeholder="How was this confirmed? Retest notes…">${esc(f.analyst_notes || '')}</textarea></div>
      <div class="actions"><button type="button" class="btn sm primary" data-save="${f.id}">${icon('check')}Save edits</button><span class="muted rv-save-state" role="status"></span></div>
    </details>
    <div class="rv-actions" role="group" aria-label="Review decision">
      <span class="muted">Review:</span>
      ${REVIEW_STATES.slice(1).map(s => `<button type="button" class="btn sm ${REVIEW_TONE[s]}" data-review-set="${esc(s)}" aria-pressed="${f.review_status === s}">${s === 'Verified' ? icon('check') : ''}${esc(s)}</button>`).join('')}
      ${f.review_status !== 'Pending' ? `<button type="button" class="btn sm ghost" data-review-set="Pending">Reset</button>` : ''}
      <span class="spacer"></span><kbd class="hint" aria-hidden="true">V · E · H</kbd>
    </div>
  </article>`;
}

function renderEngFindings({ keepOpen = true } = {}) {
  const all = array(eng.current.findings);
  const open = keepOpen ? new Set($$('#eng-findings .rv-card').filter(c => $('details', c)?.open).map(c => c.dataset.fid)) : new Set();
  const shown = all.filter(findingMatches);
  $('#eng-find-count').textContent = all.length;
  const present = SEVERITIES.filter(s => all.some(f => f.severity === s));
  $('#eng-sev-filter').innerHTML = all.length ? [`<button type="button" class="chip-btn" data-eng-sev="all" aria-pressed="${eng.filters.sev === 'all'}">All ${all.length}</button>`,
    ...present.map(s => `<button type="button" class="chip-btn" data-eng-sev="${sevKey(s)}" aria-pressed="${eng.filters.sev === sevKey(s)}">${s} ${all.filter(f => f.severity === s).length}</button>`)].join('') : '';
  const confirmedPending = all.filter(f => f.review_status === 'Pending' && f.confidence === 'Confirmed').length;
  $('#eng-bulk').hidden = !confirmedPending;
  $('#eng-bulk-txt').textContent = `${confirmedPending} pending finding(s) carry “Confirmed” evidence (payload + proof in the artifact).`;
  $('#eng-findings').innerHTML = shown.length ? shown.map(reviewCard).join('')
    : `<div class="empty-state">${icon('shield')}<p class="muted">${all.length ? 'No findings match the filters.' : 'No findings yet. Analyze an artifact to populate this list. An empty result does not establish safety.'}</p></div>`;
  $$('#eng-findings .rv-card').forEach(c => { if (open.has(c.dataset.fid)) $('details', c).open = true; });
}

function renderEngAll() { renderEngHeader(); renderEngArtifacts(); renderEngFindings(); renderEngExtras(); renderActiveAuthorizationStatus(); renderActiveAudit(); }

/* ---------- finding updates ---------- */
async function patchFinding(id, changes, { quiet = false } = {}) {
  const updated = await api(`/api/findings/${Number(id)}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(changes) });
  const list = eng.current.findings;
  const i = list.findIndex(f => f.id === updated.id);
  if (i >= 0) list[i] = updated;
  const card = $(`#eng-findings .rv-card[data-fid="${updated.id}"]`);
  if (card) {
    const wasOpen = $('details', card)?.open, hadFocus = card.contains(document.activeElement);
    const tmp = document.createElement('div');
    tmp.innerHTML = reviewCard(updated, 0);
    const fresh = tmp.firstElementChild;
    fresh.style.animation = 'none';
    card.replaceWith(fresh);
    if (wasOpen) $('details', fresh).open = true;
    fresh.classList.add('saved');
    if (hadFocus) fresh.focus({ preventScroll: true });
    if (!findingMatches(updated)) fresh.hidden = true;
  }
  renderEngHeader();
  renderEngExtras();
  const summary = eng.list.find(e => e.id === eng.current.id);
  if (summary) { summary.counts = summary.counts || {}; summary.counts.by_review_status = { ...summary.counts.by_review_status, Verified: engCounts().verified }; renderEngList(); }
  if (!quiet) toast(`Saved · ${updated.review_status}`, 'success', 1800);
  return updated;
}

function collectEdits(card) {
  const f = eng.current.findings.find(x => String(x.id) === card.dataset.fid);
  const changes = {};
  $$('[data-field]', card).forEach(el => {
    const key = el.dataset.field, value = el.value;
    const original = key === 'cwe_owasp' ? f.cwe_owasp : f[key];
    if ((original ?? '') !== value) changes[key] = value;
  });
  // A new vector derives severity server-side unless the analyst also chose one explicitly.
  if ('cvss_vector' in changes && !('severity' in changes)) delete changes.severity;
  return changes;
}

$('#eng-findings').addEventListener('click', async e => {
  const card = e.target.closest('.rv-card');
  if (!card) return;
  const set = e.target.closest('[data-review-set]');
  const save = e.target.closest('[data-save]');
  try {
    if (set) {
      set.disabled = true;
      const edits = collectEdits(card);
      await patchFinding(card.dataset.fid, { ...edits, review_status: set.dataset.reviewSet });
    } else if (save) {
      const edits = collectEdits(card);
      if (!Object.keys(edits).length) { $('.rv-save-state', card).textContent = 'No changes.'; return; }
      save.disabled = true;
      await patchFinding(card.dataset.fid, edits);
    }
  } catch (err) {
    toast(`Update failed: ${err.message}`, 'error', 5000);
    const saveState = $('.rv-save-state', card); if (saveState) saveState.textContent = err.message;
    if (set) set.disabled = false;
    if (save) save.disabled = false;
  }
});

/* Keyboard review: focus a card, press V / E / H (P resets). */
$('#eng-findings').addEventListener('keydown', e => {
  const card = e.target.closest('.rv-card');
  if (!card || e.target !== card || e.ctrlKey || e.metaKey || e.altKey) return;
  const map = { v: 'Verified', e: 'Needs Edit', h: 'Hallucination', p: 'Pending' };
  const status = map[e.key.toLowerCase()];
  if (status) { e.preventDefault(); e.stopPropagation(); patchFinding(card.dataset.fid, { review_status: status }).catch(err => toast(err.message, 'error')); }
  else if (e.key === 'Enter') { e.preventDefault(); const d = $('details', card); d.open = !d.open; }
  else if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'j' || e.key === 'k') {
    e.preventDefault();
    const cards = $$('#eng-findings .rv-card:not([hidden])');
    const next = cards[cards.indexOf(card) + (e.key === 'ArrowDown' || e.key === 'j' ? 1 : -1)];
    next?.focus();
  }
});

$('#eng-verify-confirmed').addEventListener('click', async e => {
  const targets = eng.current.findings.filter(f => f.review_status === 'Pending' && f.confidence === 'Confirmed');
  if (!targets.length) return;
  setLoading(e.currentTarget, true);
  try {
    for (const f of targets) await patchFinding(f.id, { review_status: 'Verified', analyst_notes: f.analyst_notes || 'Bulk-verified: confirmed payload and proof present in the artifact.' }, { quiet: true });
    toast(`Verified ${targets.length} confirmed finding(s).`, 'success');
    renderEngFindings();
  } catch (err) { toast(err.message, 'error'); }
  finally { setLoading(e.currentTarget, false); }
});

/* ---------- filters ---------- */
$('#eng-sev-filter').addEventListener('click', e => {
  const chip = e.target.closest('[data-eng-sev]');
  if (!chip) return;
  eng.filters.sev = chip.dataset.engSev;
  renderEngFindings();
});
$('#eng-f-review').addEventListener('change', e => { eng.filters.review = e.target.value; renderEngFindings(); });
$('#eng-f-source').addEventListener('change', e => { eng.filters.source = e.target.value; renderEngFindings(); });
$('#eng-f-q').addEventListener('input', e => { eng.filters.q = e.target.value.trim().toLowerCase(); renderEngFindings(); });
$('#eng-search').addEventListener('input', renderEngList);
$('#eng-refresh').addEventListener('click', () => loadEngagements());
$('#eng-list').addEventListener('click', e => {
  const item = e.target.closest('[data-eng-id]');
  if (!item) return;
  if (eng.activeStreaming) { toast('Stop the active scan before switching engagements.', 'info'); return; }
  selectEngagement(Number(item.dataset.engId));
});

/* ---------- create / delete ---------- */
$('#eng-create').addEventListener('submit', async e => {
  e.preventDefault();
  const name = $('#eng-name').value.trim();
  if (!name) { const i = $('#eng-name'); i.classList.remove('invalid'); void i.offsetWidth; i.classList.add('invalid'); i.focus(); return; }
  setLoading($('#eng-create-btn'), true);
  try {
    const created = await api('/api/engagements', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, client_or_lab: $('#eng-client').value.trim(), notes: $('#eng-notes').value }) });
    $('#eng-create').reset();
    toast(`Engagement “${created.name}” created.`, 'success');
    await loadEngagements(created.id);
  } catch (err) { toast(err.message, 'error'); }
  finally { setLoading($('#eng-create-btn'), false); }
});

$('#eng-delete').addEventListener('click', async () => {
  const e = eng.current;
  if (!e) return;
  if (eng.activeStreaming) { toast('Stop the active scan before deleting this engagement.', 'info'); return; }
  const n = array(e.findings).length;
  if (!window.confirm(`Delete engagement “${e.name}” with ${array(e.artifacts).length} artifact(s) and ${n} finding(s)?\nThis permanently removes it from the local database and cannot be undone.`)) return;
  try {
    await api(`/api/engagements/${e.id}`, { method: 'DELETE' });
    localStorage.removeItem('aegis-engagement');
    eng.current = null;
    if (eng.cy) { eng.cy.destroy(); eng.cy = null; }
    toast('Engagement deleted.', 'success');
    await loadEngagements();
  } catch (err) { toast(err.message, 'error'); }
});

/* ---------- add artifact + live Stage 2 ---------- */
$$('[data-eng-src]').forEach(btn => btn.addEventListener('click', () => {
  eng.src = btn.dataset.engSrc;
  $$('[data-eng-src]').forEach(b => b.setAttribute('aria-pressed', String(b === btn)));
  $$('[data-eng-panel]').forEach(p => { p.hidden = p.dataset.engPanel !== eng.src; });
}));

function fillEngSamples() {
  if (!state.samples.length) return;
  $('#eng-sample').innerHTML = '<option value="">Select a sample…</option>' + state.samples.map(s =>
    `<option value="${esc(s.id)}">${esc(s.suite || s.artifact_type || 'Local')} · ${esc(s.name)}</option>`).join('');
}

function streamLog(cls, iconName, html, meta = '') {
  const li = document.createElement('li');
  li.className = cls;
  li.innerHTML = `${icon(iconName)}<span>${html}</span><small>${esc(meta)}</small>`;
  $('#eng-stream-log').append(li);
  li.scrollIntoView({ block: 'nearest' });
  return li;
}

function setStreamProgress(done, total) {
  $('#eng-stream-bar').style.width = total ? `${Math.round((done / total) * 100)}%` : '100%';
}

function buildAnalyzeRequest() {
  const model = $('#eng-model').value, maxAi = Number($('#eng-maxai').value);
  const headers = sessionHeaders();
  let body;
  if (eng.src === 'sample') {
    const id = $('#eng-sample').value;
    if (!id) throw new Error('Select a bundled sample first.');
    headers.set('Content-Type', 'application/json');
    body = JSON.stringify({ sample_id: id, model });
  } else if (eng.src === 'upload') {
    const file = $('#eng-file').files[0];
    if (!file) throw new Error('Choose a file to upload.');
    const apk = /\.apk$/i.test(file.name);
    if (file.size > (apk ? 40 : 2) * 1024 * 1024) throw new Error(`File exceeds the ${apk ? 40 : 2} MiB limit.`);
    body = new FormData();
    body.append('file', file); body.append('filename', file.name); body.append('model', model);
  } else {
    const text = $('#eng-text').value;
    if (!text.trim()) throw new Error('Paste some evidence text first.');
    headers.set('Content-Type', 'application/json');
    body = JSON.stringify({ raw_text: text, filename: $('#eng-filename').value.trim() || 'pasted.txt', model });
  }
  const query = maxAi > 0 ? `?stream=true&max_ai=${maxAi}` : '';
  return { url: `/api/engagements/${eng.current.id}/analyze${query}`, init: { method: 'POST', headers, body }, maxAi, model };
}

async function runEngStream(url, init, label) {
  const panel = $('#eng-stream');
  panel.hidden = false; panel.classList.add('running');
  $('#eng-stream-log').innerHTML = ''; $('#eng-token').textContent = '';
  $('#eng-stream-title').textContent = label; $('#eng-stream-meta').textContent = '';
  setStreamProgress(0, 1);
  eng.abort = new AbortController();
  eng.streaming = true;
  $('#eng-cancel').hidden = false;
  let total = 0, done = 0, running = null, accepted = 0, stage1 = null, failed = false;
  const started = performance.now();
  setPipe({ parse: 'run' });
  try {
    await sseFetch(url, { ...init, signal: eng.abort.signal }, (event, data) => {
      if (event === 'stage1') {
        const n = array(data.findings).length;
        streamLog('ok', 'check', `<b>Stage 1</b> · ${n} finding(s) saved from <b>${esc(data.artifact?.filename || '')}</b> [${esc(TRACK_LABEL[data.artifact_type] || data.artifact_type)}]${data.duplicate ? ' · identical artifact already stored (re-used)' : ''}`, `${Number(data.stage1_ms || 0).toFixed(1)} ms`);
        array(data.warnings).slice(0, 3).forEach(w => streamLog('warn', 'alert', esc(w)));
        stage1 = data;
        setPipe({ parse: 'done', stage1: 'done', save: 'done', stage2: 'wait', guard: 'wait' });
        mergeStage1(data);
      } else if (event === 'stage2_start') {
        total = data.total;
        $('#eng-stream-meta').textContent = `${data.model} · ${total} finding(s), highest severity first${data.skipped ? ` · ${data.skipped} left deterministic` : ''}`;
        if (!total) setStreamProgress(1, 1);
        setPipe({ stage2: total ? 'run' : 'skip', guard: total ? 'wait' : 'skip' });
      } else if (event === 'start') {
        $('#eng-token').textContent = '';
        running = streamLog('run', 'pulse', `Enriching <b>${esc(data.title)}</b>…`, `${data.index}/${data.total}`);
      } else if (event === 'token') {
        const t = $('#eng-token'); t.textContent = (t.textContent + data.text).slice(-400);
      } else if (event === 'result') {
        done += 1; setStreamProgress(done, total);
        const ok = array(data.accepted_fields).length > 0;
        if (ok) accepted += 1;
        const li = streamLog(ok ? 'ok' : 'bad', ok ? 'check' : 'x',
          `${ok ? 'Accepted' : 'Rejected'} · <b>${esc(data.finding?.title || running?.querySelector('b')?.textContent || data.finding_id)}</b>${ok ? ` · ${esc(data.accepted_fields.join(', '))}` : ''}`,
          `${(data.latency_ms / 1000).toFixed(1)} s${data.eval_tok_s ? ` · ${data.eval_tok_s} tok/s` : ''}`);
        array(data.rejections).slice(0, 3).forEach(note => { const g = document.createElement('span'); g.className = 'guard'; g.textContent = `Guard: ${note}`; li.append(g); });
        running?.remove(); running = null;
        if (ok && data.finding) applyFindingUpdate(data.finding);
        setPipe({ guard: 'run' });
      } else if (event === 'error') {
        done += 1; setStreamProgress(done, total);
        running?.remove(); running = null;
        streamLog('warn', 'alert', `Kept deterministic text: ${esc(data.reason || 'model unavailable')}`, `${((data.latency_ms || 0) / 1000).toFixed(1)} s`);
      } else if (event === 'done') {
        setStreamProgress(1, 1);
        $('#eng-token').textContent = '';
        setPipe({ stage2: 'done', guard: 'done' });
        streamLog('ok', 'check', `<b>Stage 2 complete</b> · accepted ${data.accepted} · rejected ${data.rejected} · failed ${data.failed}${data.aborted ? ` · ${esc(data.aborted)}` : ''}`, `${(data.latency_ms / 1000).toFixed(1)} s`);
      }
    });
    toast(total ? `Analysis saved · ${accepted}/${total} AI enrichments accepted.` : 'Analysis saved.', 'success');
  } catch (err) {
    if (err.name === 'AbortError') streamLog('warn', 'alert', 'Stage 2 stopped by analyst; deterministic results are already saved.', `${((performance.now() - started) / 1000).toFixed(1)} s`);
    else { streamLog('bad', 'x', esc(err.message)); toast(err.message, 'error', 5200); }
    failed = true;
    setPipe({ parse: stage1 ? 'done' : 'bad' });
  } finally {
    if (stage1) setPipe(Object.fromEntries(['stage2', 'guard'].map(k => [k, $(`#eng-pipeline [data-step="${k}"]`)?.dataset.state === 'wait' ? 'skip' : $(`#eng-pipeline [data-step="${k}"]`)?.dataset.state || 'skip'])));
    panel.classList.remove('running');
    eng.streaming = false; eng.abort = null;
    $('#eng-cancel').hidden = true;
    $('#eng-token').textContent = '';
    await refreshCurrent();
  }
  return { ok: !failed && !!stage1, stage1, accepted, total };
}

function mergeStage1(data) {
  if (!eng.current) return;
  const arts = eng.current.artifacts;
  if (data.artifact && !arts.some(a => a.id === data.artifact.id)) arts.push(data.artifact);
  const byId = new Map(eng.current.findings.map(f => [f.id, f]));
  array(data.findings).forEach(f => byId.set(f.id, f));
  eng.current.findings = Array.from(byId.values());
  renderEngAll();
  if (data.artifact_type === 'bloodhound') loadEngGraph();
}

function applyFindingUpdate(finding) {
  const list = eng.current?.findings;
  if (!list) return;
  const i = list.findIndex(f => f.id === finding.id);
  if (i >= 0) list[i] = finding; else list.push(finding);
  const card = $(`#eng-findings .rv-card[data-fid="${finding.id}"]`);
  if (card) {
    const tmp = document.createElement('div');
    tmp.innerHTML = reviewCard(finding, 0);
    tmp.firstElementChild.classList.add('saved');
    card.replaceWith(tmp.firstElementChild);
  }
  renderEngHeader();
  renderEngExtras();
}

async function refreshCurrent() {
  if (!eng.current) return;
  const id = eng.current.id;
  try {
    eng.current = await api(`/api/engagements/${id}`);
    const summary = await api('/api/engagements');
    eng.list = array(summary.engagements);
    renderEngList(); renderEngAll();
  } catch { /* keep the optimistic view */ }
}

$('#eng-analyze').addEventListener('click', async () => {
  if (!eng.current || eng.streaming || eng.activeStreaming) return;
  if (eng.src === 'upload') { runQueue(); return; }
  let req;
  try { req = buildAnalyzeRequest(); } catch (err) { toast(err.message, 'info'); return; }
  const btn = $('#eng-analyze');
  setLoading(btn, true);
  try {
    await runEngStream(req.url, req.init, req.maxAi ? `Stage 1 + Stage 2 (${req.model}, top ${req.maxAi})` : 'Stage 1 only (deterministic)');
  } finally { setLoading(btn, false); }
});
$('#eng-cancel').addEventListener('click', () => eng.abort?.abort());

$('#eng-art-body').addEventListener('click', async e => {
  const btn = e.target.closest('[data-enrich]');
  if (!btn || eng.streaming || eng.activeStreaming) return;
  const maxAi = Number($('#eng-maxai').value) || 6;
  const model = encodeURIComponent($('#eng-model').value);
  setLoading(btn, true);
  try {
    await runEngStream(`/api/artifacts/${Number(btn.dataset.enrich)}/enrich?model=${model}&max_ai=${maxAi}`,
      { method: 'POST', headers: sessionHeaders() }, `Stage 2 re-run (${$('#eng-model').value}, top ${maxAi})`);
  } finally { setLoading(btn, false); }
});

/* ---------- Active Mode: authorization, WSL execution, Hexstrike import ---------- */
function fillActiveScopeForm() {
  if (!eng.current) return;
  const platform = eng.current.scope_platform || 'Private lab';
  const select = $('#active-platform');
  if (!Array.from(select.options).some(o => o.value === platform)) select.add(new Option(platform, platform));
  select.value = platform;
  $('#active-scope-text').value = eng.current.scope_text || '';
  $('#active-authorized').checked = !!eng.current.active_authorized;
  renderActiveAuthorizationStatus();
}

function renderActiveAuthorizationStatus() {
  const ready = !!eng.current?.active_ready;
  const badge = $('#active-auth-badge');
  badge.textContent = ready ? 'Scope authorized' : 'Authorization required';
  badge.className = `tag ${ready ? 'active' : 'warn'}`;
  $('#active-scope-status').textContent = ready
    ? `${eng.current.scope_platform || 'Lab'} · confirmed ${fmtDate(eng.current.authorization_at)}`
    : 'No active authorization saved.';
  $('#active-run').disabled = !ready || eng.activeStreaming;
}

function renderActiveAudit() {
  const commands = array(eng.current?.active_commands);
  $('#active-command-count').textContent = commands.length;
  $('#active-command-body').innerHTML = commands.length ? commands.map(c => `<tr>
    <td>${esc(fmtDate(c.created_at))}</td><td><span class="tag mute">${esc(c.tool)}</span></td>
    <td>${esc(c.target)}</td><td><span class="tag ${c.status === 'Completed' || c.status === 'Imported' ? 'active' : c.status === 'Running' ? 'warn' : 'bad'}">${esc(c.status)}</span></td>
    <td><code class="audit-command">${esc(c.command_text)}</code>${c.error ? `<small class="audit-error">${esc(c.error)}</small>` : ''}</td>
  </tr>`).join('') : '<tr><td colspan="5" class="muted">No active commands recorded.</td></tr>';
}

async function loadActiveTools(force = false) {
  if ((eng.activeToolsLoaded && !force) || eng.activeToolsLoading) return;
  eng.activeToolsLoading = true;
  try {
    const data = await api('/api/active/tools');
    Object.entries(data.tools || {}).forEach(([tool, info]) => {
      const status = $(`[data-tool-status="${tool}"]`), input = $(`[data-active-tool][value="${tool}"]`);
      const installed = !!info.installed;
      if (status) { status.textContent = installed ? 'WSL ready' : 'missing'; status.className = installed ? 'tool-ready' : 'tool-missing'; }
      if (input) { input.disabled = !installed; if (!installed) input.checked = false; }
    });
    eng.activeToolsLoaded = true;
    const missing = Object.entries(data.tools || {}).filter(([, v]) => !v.installed).map(([k]) => k);
    $('#active-tools-status').textContent = missing.length ? `missing: ${missing.join(', ')}` : 'all selected tools available';
  } catch (err) {
    $('#active-tools-status').textContent = `WSL check failed: ${err.message}`;
  } finally { eng.activeToolsLoading = false; }
}

const TOOL_PROFILES = {
  network: ['subfinder', 'httpx', 'nmap', 'enum4linux', 'ffuf'],
  web: ['nmap', 'whatweb', 'wafw00f', 'katana', 'ffuf', 'arjun', 'dalfox', 'sqlmap', 'nikto', 'nuclei'],
  ad: ['nmap', 'enum4linux-ng', 'smbmap', 'ldapdomaindump', 'bloodhound', 'certipy', 'dnsrecon'],
};
$$('[data-tool-profile]').forEach(btn => btn.addEventListener('click', () => {
  const selected = new Set(TOOL_PROFILES[btn.dataset.toolProfile] || []);
  $$('[data-active-tool]').forEach(input => { input.checked = !input.disabled && selected.has(input.value); });
  if (btn.dataset.toolProfile === 'ad') $('#active-ad-domain').focus();
  else if (btn.dataset.toolProfile === 'web') $('#active-web-url').focus();
  else $('#active-target').focus();
}));

function activeLog(cls, iconName, html, meta = '') {
  const li = document.createElement('li');
  li.className = cls;
  li.innerHTML = `${icon(iconName)}<span>${html}</span><small>${esc(meta)}</small>`;
  $('#active-stream-log').append(li);
  li.scrollIntoView({ block: 'nearest' });
  return li;
}

function setActivePipe(states) {
  Object.entries(states).forEach(([step, state]) => {
    const item = $(`#active-pipeline [data-step="${step}"]`);
    if (item) item.dataset.state = state;
  });
}

function resetActivePipe() { $$('#active-pipeline li').forEach(li => { delete li.dataset.state; }); }

$('#active-scope-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (!eng.current) return;
  if (!$('#active-authorized').checked) { toast('Explicit authorization confirmation is required.', 'error'); $('#active-authorized').focus(); return; }
  const btn = $('#active-save-scope');
  setLoading(btn, true);
  try {
    const updated = await api(`/api/engagements/${eng.current.id}/active/scope`, {
      method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scope_text: $('#active-scope-text').value, platform: $('#active-platform').value, authorized: true }),
    });
    eng.current = updated;
    fillActiveScopeForm(); renderEngAll();
    toast('Authorization and Scope Guard saved.', 'success');
  } catch (err) { toast(err.message, 'error', 6000); $('#active-scope-status').textContent = err.message; }
  finally { setLoading(btn, false); }
});

$('#active-run').addEventListener('click', async () => {
  if (!eng.current || eng.activeStreaming || eng.streaming) return;
  if (!eng.current.active_ready) { toast('Save authorization and scope first.', 'error'); return; }
  const tools = $$('[data-active-tool]:checked').map(input => input.value);
  if (!tools.length) { toast('Select at least one available tool.', 'info'); return; }
  const target = $('#active-target').value.trim();
  if (!target) { toast('Enter the authorized network target.', 'info'); $('#active-target').focus(); return; }
  const body = {
    target, web_url: $('#active-web-url').value.trim() || null, tools,
    model: $('#eng-model').value, max_ai: Number($('#eng-maxai').value),
    ad_domain: $('#active-ad-domain').value.trim() || null,
    ad_username: $('#active-ad-username').value.trim() || null,
    ad_password: $('#active-ad-password').value || null,
  };
  eng.activeStreaming = true;
  eng.activeAbort = new AbortController();
  $('#active-run').disabled = true; $('#active-cancel').hidden = false;
  $('#active-stream').hidden = false; $('#active-stream').classList.add('running');
  $('#active-stream-log').innerHTML = ''; $('#active-output').textContent = '';
  $('#active-stream-meta').textContent = `${tools.length} selected tool(s) · ${body.max_ai ? `AI top ${body.max_ai}` : 'deterministic only'}`;
  resetActivePipe(); setActivePipe({ scope: 'run' });
  const outputLines = [];
  let final = null;
  try {
    await sseFetch(`/api/engagements/${eng.current.id}/active/scan`, {
      method: 'POST', headers: sessionHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(body), signal: eng.activeAbort.signal,
    }, (event, data) => {
      if (event === 'scan_start') {
        setActivePipe({ scope: 'done', command: 'wait', output: 'wait', stage1: 'wait', guard: 'wait' });
        activeLog('ok', 'shield', `<b>Scope Guard passed</b> · ${esc(data.target)}<br><code>${esc(data.scope).replace(/\n/g, '<br>')}</code>`);
      } else if (event === 'command') {
        setActivePipe({ command: 'run', output: 'wait' });
        activeLog('run', 'terminal', `<b>${esc(data.tool)}</b><br><code>${esc(data.command)}</code>`, `timeout ${data.timeout}s`);
        $('#active-output').textContent = '';
        outputLines.length = 0;
      } else if (event === 'output') {
        setActivePipe({ command: 'done', output: 'run' });
        outputLines.push(data.line);
        if (outputLines.length > 200) outputLines.shift();
        const consoleEl = $('#active-output');
        consoleEl.textContent = outputLines.join('\n');
        consoleEl.scrollTop = consoleEl.scrollHeight;
      } else if (event === 'command_done') {
        const ok = data.status === 'Completed';
        setActivePipe({ command: ok ? 'done' : 'bad', output: ok ? 'done' : 'bad' });
        activeLog(ok ? 'ok' : 'warn', ok ? 'check' : 'alert', `<b>${esc(data.tool)}</b> · ${esc(data.status)}${data.reason ? ` · ${esc(data.reason)}` : ''}`, data.exit_code == null ? '' : `exit ${data.exit_code}`);
      } else if (event === 'stage1') {
        setActivePipe({ command: 'done', output: 'done', stage1: 'done' });
        mergeStage1(data);
        activeLog('ok', 'check', `<b>Stage 1 · ${esc(data.tool)}</b> · ${array(data.findings).length} Active finding(s) saved with file:line evidence`, `${Number(data.stage1_ms || 0).toFixed(1)} ms`);
      } else if (event === 'stage2_start') {
        setActivePipe({ guard: data.total ? 'run' : 'skip' });
        activeLog('run', 'pulse', `Grounding Guard · local AI enrichment for ${data.total} finding(s)`);
      } else if (event === 'result') {
        const accepted = array(data.accepted_fields).length > 0;
        if (data.finding) applyFindingUpdate(data.finding);
        activeLog(accepted ? 'ok' : 'warn', accepted ? 'check' : 'alert', `${accepted ? 'AI accepted' : 'AI rejected / unchanged'} · <b>${esc(data.finding?.title || data.finding_id)}</b>`);
        array(data.rejections).slice(0, 2).forEach(note => activeLog('warn', 'shield', `Guard: ${esc(note)}`));
      } else if (event === 'done' && !data.run_id) {
        setActivePipe({ guard: 'done' });
      } else if (event === 'done' && data.run_id) {
        final = data;
        setActivePipe({ scope: 'done', command: 'done', output: 'done', stage1: 'done', guard: body.max_ai ? 'done' : 'skip' });
        activeLog('ok', 'check', `<b>Scan complete</b> · ${data.artifacts} artifact(s) · ${data.findings} finding(s) · ${data.failed} failed step(s)`);
      } else if (['tool_error', 'tool_skipped', 'artifact_skipped', 'artifact_error', 'artifact_warning', 'scope_filter'].includes(event)) {
        activeLog('warn', event === 'scope_filter' ? 'shield' : 'alert', `<b>${esc(data.tool || 'Scope Guard')}</b> · ${esc(data.reason || '')}${data.blocked ? ` · ${data.blocked} blocked` : ''}`);
      } else if (event === 'scan_error') {
        setActivePipe({ command: 'bad' });
        activeLog('bad', 'x', `<b>${esc(data.guard || 'Active scan')}</b> · ${esc(data.reason)}`);
      } else if (event === 'error') {
        activeLog('warn', 'alert', `Kept deterministic finding: ${esc(data.reason || 'model unavailable')}`);
      }
    });
    if (final) toast(`Active scan complete · ${final.artifacts} artifacts · ${final.findings} findings.`, final.failed ? 'info' : 'success', 5000);
  } catch (err) {
    if (err.name === 'AbortError') activeLog('warn', 'alert', 'Live view stopped. The WSL timeout remains the execution backstop; completed artifacts are already saved.');
    else { activeLog('bad', 'x', esc(err.message)); toast(err.message, 'error', 6500); }
  } finally {
    eng.activeStreaming = false; eng.activeAbort = null;
    $('#active-ad-password').value = '';
    $('#active-stream').classList.remove('running'); $('#active-cancel').hidden = true;
    await refreshCurrent();
    renderActiveAuthorizationStatus();
  }
});
$('#active-cancel').addEventListener('click', () => eng.activeAbort?.abort());

$('#active-import').addEventListener('click', async () => {
  if (!eng.current?.active_ready) { toast('Save authorization and scope before importing Active output.', 'error'); return; }
  const file = $('#active-import-file').files[0];
  if (!file) { toast('Choose a saved Active or Hexstrike output file.', 'info'); return; }
  if (file.size > 2 * 1024 * 1024) { toast('Active output is limited to 2 MiB.', 'error'); return; }
  const btn = $('#active-import'); setLoading(btn, true);
  const body = new FormData();
  body.append('file', file); body.append('filename', file.name); body.append('artifact_type', $('#active-import-type').value);
  try {
    const result = await api(`/api/engagements/${eng.current.id}/active/import`, { method: 'POST', body });
    mergeStage1(result);
    await refreshCurrent();
    $('#active-import-file').value = '';
    toast(`Imported ${file.name} · ${array(result.findings).length} Active finding(s) saved.`, 'success');
  } catch (err) { toast(err.message, 'error', 6000); }
  finally { setLoading(btn, false); }
});

/* ---------- AD graph (scoped to this engagement) ---------- */
async function loadEngGraph() {
  const card = $('#eng-graph-card');
  if (!eng.current) { setGraphTab(false); return; }
  const hasAd = array(eng.current.artifacts).some(a => a.artifact_type === 'bloodhound');
  if (!hasAd) { setGraphTab(false); if (eng.cy) { eng.cy.destroy(); eng.cy = null; } return; }
  try {
    const data = await api(`/api/engagements/${eng.current.id}/ad-graph`);
    eng.graphs = array(data.graphs);
    if (!eng.graphs.length) { setGraphTab(false); return; }
    setGraphTab(true);
    eng.graphIndex = Math.min(eng.graphIndex, eng.graphs.length - 1);
    $('#eng-graph-artifact').innerHTML = eng.graphs.map((g, i) => `<option value="${i}"${i === eng.graphIndex ? ' selected' : ''}>${esc(g.filename)} · ${esc(g.domain || '')}</option>`).join('');
    $('#eng-graph-artifact').hidden = eng.graphs.length < 2;
    drawEngGraph();
  } catch (e) {
    setGraphTab(true);
    $('#eng-cy').innerHTML = `<div class="empty">${esc(e.message)}</div>`;
  }
}

function drawEngGraph(pathIndex = -1) {
  const g = eng.graphs[eng.graphIndex];
  if (!g) return;
  const paths = array(g.paths);
  const selected = pathIndex >= 0 ? [paths[pathIndex]] : paths;
  const hlNodes = new Set(), hlEdges = new Set(), synthetic = [];
  selected.forEach(p => {
    hlNodes.add(p.principal);
    array(p.hops).forEach(h => {
      hlNodes.add(h.source); hlNodes.add(h.target); hlEdges.add(h.id);
      array(h.prerequisites).forEach(pr => hlEdges.add(pr.id));
      if (h.right === 'DCSync') synthetic.push({ data: { id: h.id, source: h.source, target: h.target, label: 'DCSync (joined rights)', path: true } });
    });
  });
  const ids = new Set(array(g.nodes).map(n => n.id));
  const flags = n => [n.tier0 && 'Tier-0', n.kerberoastable && 'Kerberoastable', n.asrep_roastable && 'AS-REP roastable', n.unconstrained_delegation && 'Unconstrained delegation'].filter(Boolean).join(' · ');
  const elements = array(g.nodes).map(n => ({ data: { id: n.id, label: n.id, kind: n.type || 'Entity', highvalue: !!n.tier0, enabled: n.enabled !== false, spn: '', reason: flags(n), path: hlNodes.has(n.id) } }));
  array(g.edges).forEach(e => { if (ids.has(e.source) && ids.has(e.target)) elements.push({ data: { id: e.id, source: e.source, target: e.target, label: e.right, path: hlEdges.has(e.id) } }); });
  synthetic.forEach(s => { if (ids.has(s.data.source) && ids.has(s.data.target) && !elements.some(x => x.data.id === s.data.id)) elements.push(s); });
  if (eng.cy) { eng.cy.destroy(); eng.cy = null; }
  $('#eng-cy').innerHTML = '';
  eng.cy = createGraph($('#eng-cy'), elements, { infoTarget: $('#eng-node-info'), listHost: $('#eng-node-list'), nodes: array(g.nodes), padding: 30 });
  $('#eng-graph-hint').textContent = `${array(g.nodes).length} nodes · ${array(g.edges).length} edges · ${paths.length} path(s) to Tier-0`;
  $('#eng-paths').innerHTML = paths.length ? paths.map((p, i) => `<button type="button" class="path-item" data-path="${i}" aria-pressed="${i === pathIndex}">` +
    `<b>${esc(p.principal)} → ${esc(p.target)}</b> <span class="hint">${array(p.hops).length} hop(s)</span><ol>${array(p.justification).map(j => `<li>${esc(j)}</li>`).join('')}</ol></button>`).join('')
    : '<p class="muted">No principal reaches a Tier-0 object in this collection.</p>';
}

$('#eng-paths').addEventListener('click', e => {
  const item = e.target.closest('[data-path]');
  if (!item) return;
  const idx = Number(item.dataset.path);
  drawEngGraph(item.getAttribute('aria-pressed') === 'true' ? -1 : idx);
});
$('#eng-graph-artifact').addEventListener('change', e => { eng.graphIndex = Number(e.target.value); drawEngGraph(); });

/* ---------- export ---------- */
$('#eng-export').addEventListener('click', async () => {
  if (!eng.current) return;
  const btn = $('#eng-export');
  setLoading(btn, true);
  $('#eng-export-out').innerHTML = '<span class="spinner"></span> <span>Rendering PDF (Chromium) and DOCX from Verified findings…</span>';
  try {
    const body = { analyst: $('#eng-analyst').value.trim() || null, title: $('#eng-report-title').value.trim() || null };
    const r = await api(`/api/engagements/${eng.current.id}/export`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    const links = array(r.files).map(f => {
      const url = String(f.url || '');
      if (!url.startsWith(`/api/engagements/${eng.current.id}/exports/`)) return document.createTextNode('');
      const a = document.createElement('a');
      a.className = 'dl-link'; a.href = url; a.target = '_blank'; a.rel = 'noopener noreferrer';
      a.innerHTML = icon('download');
      a.append(`${f.label} · ${formatBytes(f.bytes)}`);
      return a;
    });
    $('#eng-export-out').replaceChildren(...links);
    toast(`Report built from ${r.verified_findings} Verified finding(s).`, 'success');
  } catch (e) {
    $('#eng-export-out').textContent = `Export failed: ${e.message}`;
    toast(`Export failed: ${e.message}`, 'error', 6000);
  } finally {
    setLoading(btn, false);
    renderEngHeader();
  }
});

function loadEngagementsView() {
  fillEngSamples();
  loadActiveTools();
  if (!eng.loaded) loadEngagements();
  else if (eng.cy) { eng.cy.resize(); eng.cy.fit(undefined, 30); }
}

/* ================================================================
   11c. Engagement workspace v1.5: tabs, overview, multi-file queue,
        pipeline stepper and in-artifact evidence viewer
   ================================================================ */
const ENG_TABS = ['overview', 'evidence', 'active', 'findings', 'artifacts', 'graph', 'report'];
const SEV_WEIGHT = { Critical: 10, High: 6, Medium: 3, Low: 1, Info: 0 };

function setEngTab(name, { focus = false, silent = false } = {}) {
  if (!ENG_TABS.includes(name) || $(`#tab-${name}`)?.hidden) name = 'overview';
  eng.tab = name;
  $$('#eng-tabs [role="tab"]').forEach(t => {
    const on = t.dataset.engTab === name;
    t.setAttribute('aria-selected', String(on));
    t.tabIndex = on ? 0 : -1;
  });
  $$('#eng-detail .eng-panel').forEach(p => { p.hidden = p.dataset.panel !== name; });
  moveTabInk();
  if (focus) $(`#tab-${name}`)?.focus();
  if (name === 'graph' && eng.graphs.length) requestAnimationFrame(() => drawEngGraph());
  if (name === 'overview') requestAnimationFrame(() => {
    if (eng.chartsStale) { eng.chartsStale = false; renderOverviewCharts(); } else Object.values(eng.charts).forEach(c => c?.resize());
  });
  if (!silent && name === 'findings') requestAnimationFrame(() => $('#eng-findings .rv-card')?.focus({ preventScroll: true }));
}

function moveTabInk() {
  const tab = $(`#tab-${eng.tab}`), ink = $('#eng-tabs .eng-tab-ink');
  if (!tab || !ink || tab.hidden) return;
  ink.style.width = `${tab.offsetWidth}px`;
  ink.style.transform = `translateX(${tab.offsetLeft}px)`;
}
window.addEventListener('resize', () => requestAnimationFrame(moveTabInk));

$('#eng-tabs').addEventListener('click', e => {
  const tab = e.target.closest('[role="tab"]');
  if (tab) setEngTab(tab.dataset.engTab);
});
$('#eng-tabs').addEventListener('keydown', e => {
  if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(e.key)) return;
  e.preventDefault();
  const tabs = $$('#eng-tabs [role="tab"]').filter(t => !t.hidden);
  const i = tabs.findIndex(t => t.dataset.engTab === eng.tab);
  const next = e.key === 'Home' ? 0 : e.key === 'End' ? tabs.length - 1 : (i + (e.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length;
  setEngTab(tabs[next].dataset.engTab, { focus: true, silent: true });
});
document.addEventListener('click', e => {
  const go = e.target.closest('[data-goto-tab]');
  if (go) setEngTab(go.dataset.gotoTab);
});
$('#eng-quick-add').addEventListener('click', () => setEngTab('evidence'));
$('#eng-quick-scan').addEventListener('click', () => setEngTab('active'));

function setGraphTab(visible) {
  $('#eng-graph-card').hidden = !visible;
  $('#tab-graph').hidden = !visible;
  if (!visible && eng.tab === 'graph') setEngTab('overview', { silent: true });
  moveTabInk();
}

/* ---------- pipeline stepper ---------- */
function setPipe(states) {
  Object.entries(states).forEach(([step, st]) => {
    const li = $(`#eng-pipeline [data-step="${step}"]`);
    if (li) li.dataset.state = st;
  });
}
function resetPipe() { $$('#eng-pipeline li').forEach(li => { delete li.dataset.state; }); }

/* ---------- overview ---------- */
function exposureIndex(findings) {
  const live = findings.filter(f => f.review_status !== 'Hallucination');
  const sum = live.reduce((a, f) => a + (SEV_WEIGHT[f.severity] || 0), 0);
  const score = Math.round(100 * (1 - Math.exp(-sum / 45)));
  const band = score >= 75 ? ['Critical', 'critical'] : score >= 50 ? ['High', 'high'] : score >= 25 ? ['Moderate', 'medium'] : score > 0 ? ['Low', 'low'] : ['None found', 'info'];
  return { score, band, sum, live: live.length };
}

function renderEngExtras() {
  if (!eng.current) return;
  const f = array(eng.current.findings), arts = array(eng.current.artifacts);
  $('#eng-tab-find').textContent = f.length;
  $('#eng-tab-art').textContent = arts.length;
  const sel = $('#eng-f-art');
  const prev = eng.filters.art;
  sel.innerHTML = '<option value="">All artifacts</option>' + arts.map(a => `<option value="${a.id}">${esc(a.filename)}</option>`).join('');
  sel.value = arts.some(a => String(a.id) === prev) ? prev : '';
  eng.filters.art = sel.value;
  renderOverview();
  renderReadiness();
  requestAnimationFrame(moveTabInk);
}

function renderOverview() {
  const f = array(eng.current.findings), arts = array(eng.current.artifacts);
  $('#ov-empty').hidden = arts.length > 0;
  $('#ov-grid').hidden = arts.length === 0;
  if (!arts.length) return;
  const x = exposureIndex(f);
  const fill = $('#ov-gauge-fill');
  fill.style.strokeDashoffset = String(100 - x.score);
  $('#ov-gauge').dataset.sev = x.band[1];
  $('#ov-gauge-num').textContent = x.score;
  $('#ov-gauge-label').textContent = x.band[0];
  $('#ov-gauge').setAttribute('aria-label', `Exposure index ${x.score} of 100, ${x.band[0]}`);
  const crit = f.filter(z => z.severity === 'Critical' && z.review_status !== 'Hallucination').length;
  const high = f.filter(z => z.severity === 'High' && z.review_status !== 'Hallucination').length;
  $('#ov-risk-note').textContent = `${crit} critical · ${high} high across ${arts.length} artifact(s). Heuristic for prioritisation, not a CVSS score.`;

  const c = engCounts();
  const reviewed = c.total - c.pending;
  $('#ov-review-pct').textContent = c.total ? `${Math.round((reviewed / c.total) * 100)}% reviewed` : '';
  const parts = [['Verified', c.verified, 'ok'], ['Needs Edit', c.edit, 'warn'], ['Hallucination', c.halluc, 'bad'], ['Pending', c.pending, 'mute']];
  $('#ov-review-bar').innerHTML = parts.map(([k, v, t]) => v ? `<span class="${t}" style="flex:${v}" title="${k}: ${v}"></span>` : '').join('');
  $('#ov-review-bar').setAttribute('aria-label', parts.map(([k, v]) => `${k} ${v}`).join(', '));
  $('#ov-review-legend').innerHTML = parts.map(([k, v, t]) => `<li><i class="${t}"></i>${k}<b>${v}</b></li>`).join('');
  $('#ov-det').textContent = f.filter(z => z.source_type === 'Deterministic').length;
  $('#ov-ai').textContent = c.ai;
  $('#ov-active').textContent = c.active;
  $('#ov-conf').textContent = f.filter(z => z.confidence === 'Confirmed').length;

  const top = f.filter(z => z.review_status !== 'Hallucination')
    .sort((a, b) => (SEV_WEIGHT[b.severity] - SEV_WEIGHT[a.severity]) || ((b.cvss_score || 0) - (a.cvss_score || 0))).slice(0, 6);
  $('#ov-top').innerHTML = top.map(z => {
    const art = arts.find(a => a.id === z.artifact_id);
    return `<li><button type="button" class="ov-top-item" data-open-finding="${z.id}" data-sev="${sevKey(z.severity)}">` +
      `<span class="sev-badge">${esc(z.severity)}</span><span class="t"><b>${esc(z.title)}</b><small>${esc(art?.filename || '')}${z.cvss_score != null ? ` · CVSS ${esc(z.cvss_score)}` : ''} · ${esc(z.review_status)}</small></span>${icon('arrow-right')}</button></li>`;
  }).join('') || '<li class="muted">No findings — an empty result does not establish safety.</li>';

  const next = [];
  if (c.pending) next.push(['shield', `Review ${c.pending} pending finding(s) — press <kbd>V</kbd>/<kbd>E</kbd>/<kbd>H</kbd> on a focused card.`, 'findings']);
  const confirmedPending = f.filter(z => z.review_status === 'Pending' && z.confidence === 'Confirmed').length;
  if (confirmedPending) next.push(['check', `${confirmedPending} pending finding(s) carry “Confirmed” proof — bulk-verify them.`, 'findings']);
  if (!c.ai && f.length) next.push(['pulse', 'Run Stage 2 (local AI) on an artifact to enrich impact and remediation.', 'artifacts']);
  if (arts.some(a => a.artifact_type === 'bloodhound')) next.push(['target', 'Walk the AD attack paths hop by hop.', 'graph']);
  next.push(c.verified ? ['download', `Export the report — ${c.verified} Verified finding(s) ready.`, 'report'] : ['download', 'Verify at least one finding to unlock the report.', 'findings']);
  $('#ov-next').innerHTML = next.map(([ic, html, tab]) => `<li><button type="button" class="ov-next-item" data-goto-tab="${tab}">${icon(ic)}<span>${html}</span></button></li>`).join('');
  if (eng.tab === 'overview') renderOverviewCharts(); else eng.chartsStale = true;
}

function renderOverviewCharts() {
  if (typeof Chart === 'undefined' || !eng.current || $('#ov-grid').hidden) return;
  const f = array(eng.current.findings).filter(z => z.review_status !== 'Hallucination');
  const text = cssVar('--chart-text'), grid = cssVar('--chart-grid');
  const sevColors = SEVERITIES.map(s => cssVar(`--sev-${sevKey(s)}`));
  const sevData = SEVERITIES.map(s => f.filter(z => z.severity === s).length);
  const tooltip = { backgroundColor: cssVar('--surface'), titleColor: cssVar('--text'), bodyColor: cssVar('--text-2'), borderColor: cssVar('--border-strong'), borderWidth: 1 };
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (eng.charts.sev) eng.charts.sev.destroy();
  eng.charts.sev = new Chart($('#ov-sev-chart'), {
    type: 'doughnut',
    data: { labels: SEVERITIES, datasets: [{ data: sevData, backgroundColor: sevColors, borderColor: cssVar('--surface'), borderWidth: 2, hoverOffset: 6 }] },
    options: { responsive: true, maintainAspectRatio: false, cutout: '64%', animation: reduce ? false : { duration: 700 },
      plugins: { legend: { position: 'right', labels: { color: text, boxWidth: 10, boxHeight: 10, usePointStyle: true } }, tooltip } },
  });
  const tracks = Object.keys(TRACK_LABEL);
  const byTrack = tracks.map(t => f.filter(z => array(eng.current.artifacts).find(a => a.id === z.artifact_id)?.artifact_type === t));
  const used = tracks.map((t, i) => [t, byTrack[i]]).filter(([, list]) => list.length);
  if (eng.charts.track) eng.charts.track.destroy();
  eng.charts.track = new Chart($('#ov-track-chart'), {
    type: 'bar',
    data: {
      labels: used.map(([t]) => TRACK_LABEL[t]),
      datasets: ['Critical', 'High', 'Medium', 'Low'].map(s => ({ label: s, data: used.map(([, list]) => list.filter(z => z.severity === s).length),
        backgroundColor: cssVar(`--sev-${sevKey(s)}`), borderRadius: 4, maxBarThickness: 26 })),
    },
    options: { responsive: true, maintainAspectRatio: false, indexAxis: 'y', animation: reduce ? false : { duration: 700 },
      scales: { x: { stacked: true, ticks: { color: text, precision: 0 }, grid: { color: grid } }, y: { stacked: true, ticks: { color: text }, grid: { display: false } } },
      plugins: { legend: { display: false }, tooltip } },
  });
}

$('#ov-top').addEventListener('click', e => {
  const b = e.target.closest('[data-open-finding]');
  if (b) openFinding(Number(b.dataset.openFinding));
});

function openFinding(id) {
  Object.assign(eng.filters, { sev: 'all', review: '', source: '', q: '', art: '' });
  $('#eng-f-review').value = ''; $('#eng-f-source').value = ''; $('#eng-f-q').value = ''; $('#eng-f-art').value = '';
  renderEngFindings();
  setEngTab('findings', { silent: true });
  const card = $(`#eng-findings .rv-card[data-fid="${id}"]`);
  if (!card) return;
  $('details', card).open = true;
  card.scrollIntoView({ block: 'start', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
  card.focus({ preventScroll: true });
  card.classList.remove('saved'); void card.offsetWidth; card.classList.add('saved');
  const firstViewer = $('[data-src-view]', card);
  if (firstViewer && firstViewer.getAttribute('aria-expanded') !== 'true') firstViewer.click();
}

function renderReadiness() {
  const c = engCounts();
  const items = [
    [c.verified > 0, `${c.verified} Verified finding(s) will be exported`],
    [c.pending === 0, c.pending ? `${c.pending} finding(s) still Pending (excluded)` : 'Every finding has a review decision'],
    [c.edit === 0, c.edit ? `${c.edit} finding(s) marked Needs Edit (excluded)` : 'No findings waiting for edits'],
    [true, `${c.halluc} Hallucination(s) recorded in the appendix, never in the body`],
  ];
  $('#eng-readiness').innerHTML = items.map(([ok, t]) => `<div class="ready-item ${ok ? 'ok' : 'warn'}">${icon(ok ? 'check' : 'alert')}<span>${esc(t)}</span></div>`).join('');
}

$('#eng-f-art').addEventListener('change', e => { eng.filters.art = e.target.value; renderEngFindings(); });

/* ---------- evidence viewer: the cited lines inside the stored artifact ---------- */
$('#eng-findings').addEventListener('click', async e => {
  const btn = e.target.closest('[data-src-view]');
  if (!btn) return;
  const host = btn.closest('.evidence-item').querySelector('.src-view');
  const open = btn.getAttribute('aria-expanded') === 'true';
  if (open) { host.hidden = true; btn.setAttribute('aria-expanded', 'false'); return; }
  btn.setAttribute('aria-expanded', 'true');
  host.hidden = false;
  if (host.dataset.loaded) return;
  host.innerHTML = '<span class="spinner"></span>';
  try {
    const d = await api(`/api/artifacts/${Number(btn.dataset.art)}/source`, { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ file: btn.dataset.file, line: Number(btn.dataset.line), line_end: Number(btn.dataset.end), context: 6 }) });
    host.innerHTML = `<div class="src-meta">${icon('file')}<span>${esc(d.file)}</span><small>lines ${d.lines[0]?.n || 0}–${d.lines.at(-1)?.n || 0} of ${d.total_lines}</small></div>` +
      `<pre class="src-code" tabindex="0">${d.lines.map(l => `<span class="src-line${l.n >= d.line && l.n <= d.line_end ? ' hl' : ''}"><span class="ln">${l.n}</span>${esc(l.text) || ' '}</span>`).join('')}</pre>`;
    host.dataset.loaded = '1';
    host.querySelector('.hl')?.scrollIntoView({ block: 'nearest' });
  } catch (err) {
    host.innerHTML = `<p class="muted">${esc(err.message)}</p>`;
  }
});

/* ---------- multi-file drop queue ---------- */
const TYPE_HINT = [[/\.apk$/i, 'Android APK'], [/\.zip$/i, 'Source ZIP'], [/\.(nmap|gnmap)$/i, 'Nmap'], [/\.xml$/i, 'XML (Nmap / Burp / manifest)'],
  [/\.jsonl?$/i, 'JSON / JSONL (BloodHound / active tools)'], [/\.(http|req)$/i, 'HTTP capture'], [/\.(java|kt)$/i, 'Android source'], [/./, 'Text evidence']];
const typeHint = name => TYPE_HINT.find(([re]) => re.test(name))[1];

function addToQueue(files) {
  const list = Array.from(files || []);
  let rejected = 0;
  list.forEach(file => {
    const apk = /\.apk$/i.test(file.name), limit = (apk ? 40 : 2) * 1024 * 1024;
    if (file.size > limit) { rejected += 1; toast(`${file.name}: exceeds the ${apk ? 40 : 2} MiB limit.`, 'error'); return; }
    if (eng.queue.some(q => q.file.name === file.name && q.file.size === file.size && q.status === 'queued')) return;
    eng.queue.push({ id: `${Date.now()}-${Math.random().toString(16).slice(2)}`, file, status: 'queued', note: '' });
  });
  renderQueue();
  if (list.length - rejected > 0) toast(`${list.length - rejected} file(s) queued — press Analyze & save.`, 'info', 2200);
}

function renderQueue() {
  const q = $('#eng-queue');
  q.innerHTML = eng.queue.map(item => `<li class="q-item" data-state="${item.status}">` +
    `<span class="q-ico">${icon(item.status === 'done' ? 'check' : item.status === 'error' ? 'x' : item.status === 'running' ? 'pulse' : 'file')}</span>` +
    `<span class="q-main"><b>${esc(item.file.name)}</b><small>${esc(typeHint(item.file.name))} · ${formatBytes(item.file.size)}${item.note ? ` · ${item.note}` : ''}</small></span>` +
    (item.status === 'queued' ? `<button type="button" class="icon-btn sm" data-q-remove="${item.id}" aria-label="Remove ${esc(item.file.name)} from queue">${icon('x')}</button>` : '') + '</li>').join('');
  const pending = eng.queue.filter(i => i.status === 'queued').length;
  $('#eng-analyze .btn-label').textContent = eng.src === 'upload' && pending > 1 ? `Analyze ${pending} files` : 'Analyze & save';
}

$('#eng-queue').addEventListener('click', e => {
  const b = e.target.closest('[data-q-remove]');
  if (!b) return;
  eng.queue = eng.queue.filter(i => i.id !== b.dataset.qRemove);
  renderQueue();
});

const engDrop = $('#eng-drop');
engDrop.addEventListener('click', () => $('#eng-file').click());
engDrop.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); $('#eng-file').click(); } });
$('#eng-file').addEventListener('change', e => { addToQueue(e.target.files); e.target.value = ''; });
['dragenter', 'dragover'].forEach(ev => engDrop.addEventListener(ev, e => { e.preventDefault(); engDrop.classList.add('over'); }));
['dragleave', 'drop'].forEach(ev => engDrop.addEventListener(ev, e => { e.preventDefault(); if (ev === 'drop' || !engDrop.contains(e.relatedTarget)) engDrop.classList.remove('over'); }));
engDrop.addEventListener('drop', e => addToQueue(e.dataTransfer?.files));
/* Dropping a file anywhere on an open engagement jumps to the evidence tab. */
$('#eng-detail').addEventListener('dragover', e => { if (e.dataTransfer?.types?.includes('Files')) { e.preventDefault(); if (eng.tab !== 'evidence') setEngTab('evidence', { silent: true }); } });
$('#eng-detail').addEventListener('drop', e => { if (!engDrop.contains(e.target) && e.dataTransfer?.files?.length) { e.preventDefault(); addToQueue(e.dataTransfer.files); } });

async function runQueue() {
  const items = eng.queue.filter(i => i.status === 'queued');
  if (!items.length) { toast('Drop or choose at least one evidence file first.', 'info'); engDrop.focus(); return; }
  const btn = $('#eng-analyze');
  const model = $('#eng-model').value, maxAi = Number($('#eng-maxai').value);
  setLoading(btn, true);
  resetPipe();
  let okCount = 0;
  try {
    for (const [n, item] of items.entries()) {
      item.status = 'running'; item.note = 'analyzing…'; renderQueue();
      const body = new FormData();
      body.append('file', item.file); body.append('filename', item.file.name); body.append('model', model);
      const query = maxAi > 0 ? `?stream=true&max_ai=${maxAi}` : '';
      const label = `${items.length > 1 ? `[${n + 1}/${items.length}] ` : ''}${item.file.name} · ${maxAi ? `Stage 1 + Stage 2 (${model}, top ${maxAi})` : 'Stage 1 only'}`;
      const res = await runEngStream(`/api/engagements/${eng.current.id}/analyze${query}`, { method: 'POST', headers: sessionHeaders(), body }, label);
      if (res.ok) {
        okCount += 1;
        item.status = 'done';
        const nf = array(res.stage1.findings).length;
        item.note = `${esc(TRACK_LABEL[res.stage1.artifact_type] || res.stage1.artifact_type)} · ${nf} finding(s) · ${Number(res.stage1.stage1_ms || 0).toFixed(1)} ms${res.stage1.duplicate ? ' · already stored' : ''}${res.total ? ` · AI ${res.accepted}/${res.total}` : ''}`;
      } else {
        item.status = 'error'; item.note = 'failed — see log';
        if (!eng.abort && $('#eng-stream-log li.bad')) { /* keep going with the next file */ }
      }
      renderQueue();
    }
  } finally {
    setLoading(btn, false);
    renderQueue();
  }
  if (okCount) {
    toast(`${okCount} artifact(s) analyzed — opening the overview.`, 'success');
    setTimeout(() => { if (eng.tab === 'evidence' && !eng.streaming) setEngTab('overview'); }, 1400);
  }
}

$$('[data-eng-src]').forEach(btn => btn.addEventListener('click', () => renderQueue()));
renderQueue();

/* The create form folds away once engagements exist, giving the workspace more room. */
function setCreateOpen(open) {
  $('#eng-create').classList.toggle('collapsed', !open);
  $('#eng-new-toggle').setAttribute('aria-expanded', String(open));
  if (open) setTimeout(() => $('#eng-name').focus(), 30);
}
$('#eng-new-toggle').addEventListener('click', () => setCreateOpen($('#eng-create').classList.contains('collapsed')));

/* ================================================================
   12. Command palette and keyboard shortcuts
   ================================================================ */
const palette = { items: [], filtered: [], active: 0 };

function paletteCommands() {
  const nav = Object.entries(VIEWS).map(([id, label], i) => ({ group: 'Navigate', label: `Go to ${label}`, hint: String(i + 1), icon: 'arrow-right', run: () => switchView(id, { focus: true }) }));
  const actions = [
    { group: 'Actions', label: 'Run analysis', hint: 'Ctrl ↵', icon: 'play', run: () => { switchView('analyzer'); runAnalysis(false); } },
    { group: 'Actions', label: $('#cross-label').textContent, icon: 'compare', run: () => { switchView('analyzer'); runAnalysis(true); } },
    { group: 'Actions', label: 'Paste evidence', hint: '/', icon: 'terminal', run: () => focusEvidence() },
    { group: 'Actions', label: 'Upload an evidence file', icon: 'upload', run: () => { switchView('analyzer'); setSourceMode('upload'); $('#in-file').click(); } },
    { group: 'Actions', label: 'Toggle light / dark theme', hint: 'T', icon: 'moon', run: toggleTheme },
    { group: 'Actions', label: 'New engagement', icon: 'layers', run: () => { switchView('engagements'); setTimeout(() => setCreateOpen(true), 60); } },
    { group: 'Actions', label: 'Export engagement report (Verified findings)', icon: 'download', run: () => { switchView('engagements'); setTimeout(() => $('#eng-export').scrollIntoView({ block: 'center' }), 120); } },
    { group: 'Actions', label: 'Open CVSS calculator', icon: 'calc', run: () => { switchView('reports'); setTimeout(() => $('#cvss-vector').focus(), 60); } },
    { group: 'Actions', label: 'Keyboard shortcuts', hint: '?', icon: 'keyboard', run: () => $('#shortcuts').showModal() },
  ];
  if (state.lastRun) actions.push({ group: 'Actions', label: 'Export current review as Markdown', icon: 'download', run: () => $('#btn-download-md').click() });
  const engagements = (typeof eng !== 'undefined' ? eng.list : []).map(e => ({ group: 'Engagements', label: `Open ${e.name}`, icon: 'layers', run: () => { switchView('engagements'); selectEngagement(e.id); } }));
  const samples = state.samples.map(s => ({ group: 'Bundled samples', label: `${s.suite || s.artifact_type || 'Local'} · ${s.name}`, icon: 'database', run: () => { useSample(s); toast(`Loaded “${s.name}”. Press Ctrl + Enter to run.`, 'info', 3000); } }));
  return [...nav, ...actions, ...engagements, ...samples];
}
function renderPalette() {
  const list = $('#palette-list');
  if (!palette.filtered.length) { list.innerHTML = '<li class="palette-empty">No matching commands</li>'; $('#palette-input').removeAttribute('aria-activedescendant'); return; }
  let html = '', group = '';
  palette.filtered.forEach((item, i) => {
    if (item.group !== group) { group = item.group; html += `<li class="palette-group" role="presentation">${esc(group)}</li>`; }
    html += `<li class="palette-item" role="option" id="pi-${i}" data-index="${i}" aria-selected="${i === palette.active}">${icon(item.icon)}<span class="pi-label">${esc(item.label)}</span>${item.hint ? `<kbd>${esc(item.hint)}</kbd>` : ''}</li>`;
  });
  list.innerHTML = html;
  $('#palette-input').setAttribute('aria-activedescendant', `pi-${palette.active}`);
  $(`#pi-${palette.active}`)?.scrollIntoView({ block: 'nearest' });
}
function filterPalette() {
  const words = $('#palette-input').value.toLowerCase().split(/\s+/).filter(Boolean);
  palette.filtered = palette.items.filter(item => words.every(w => `${item.group} ${item.label}`.toLowerCase().includes(w)));
  palette.active = 0;
  renderPalette();
}
function openPalette() {
  const dlg = $('#palette');
  if (dlg.open) return;
  palette.items = paletteCommands();
  $('#palette-input').value = '';
  filterPalette();
  dlg.showModal();
  $('#palette-input').focus();
}
function runPaletteItem(index) {
  const item = palette.filtered[index];
  if (!item) return;
  $('#palette').close();
  item.run();
}
$('#btn-palette').addEventListener('click', openPalette);
$('#palette-input').addEventListener('input', filterPalette);
$('#palette-input').addEventListener('keydown', e => {
  const n = palette.filtered.length;
  if (e.key === 'ArrowDown' && n) { e.preventDefault(); palette.active = (palette.active + 1) % n; renderPalette(); }
  else if (e.key === 'ArrowUp' && n) { e.preventDefault(); palette.active = (palette.active - 1 + n) % n; renderPalette(); }
  else if (e.key === 'Enter') { e.preventDefault(); runPaletteItem(palette.active); }
});
$('#palette-list').addEventListener('click', e => {
  const item = e.target.closest('.palette-item');
  if (item) runPaletteItem(Number(item.dataset.index));
});
$('#palette-list').addEventListener('mousemove', e => {
  const item = e.target.closest('.palette-item');
  if (!item || Number(item.dataset.index) === palette.active) return;
  palette.active = Number(item.dataset.index);
  $$('.palette-item').forEach(el => el.setAttribute('aria-selected', String(Number(el.dataset.index) === palette.active)));
  $('#palette-input').setAttribute('aria-activedescendant', `pi-${palette.active}`);
});
$('#btn-shortcuts').addEventListener('click', () => $('#shortcuts').showModal());

function focusEvidence() {
  switchView('analyzer');
  setSourceMode('paste');
  setTimeout(() => $('#in-text').focus(), 30);
}

document.addEventListener('keydown', e => {
  const mod = e.ctrlKey || e.metaKey;
  if (mod && e.key.toLowerCase() === 'k') { e.preventDefault(); openPalette(); return; }
  if (document.querySelector('dialog[open]') || !$('#consent-backdrop').hidden) return;
  if (mod && e.key === 'Enter') {
    if (state.view === 'analyzer') { e.preventDefault(); runAnalysis(e.shiftKey); }
    return;
  }
  if (mod || e.altKey) return;
  const t = e.target;
  if (t.closest('input, textarea, select, [contenteditable="true"]')) return;
  const views = Object.keys(VIEWS);
  if (/^[1-5]$/.test(e.key)) { e.preventDefault(); switchView(views[Number(e.key) - 1], { focus: true }); }
  else if (e.key === '/') { e.preventDefault(); focusEvidence(); }
  else if (e.key === '?') { e.preventDefault(); $('#shortcuts').showModal(); }
  else if (e.key.toLowerCase() === 't') { e.preventDefault(); toggleTheme(); }
});

/* ================================================================
   13. Boot
   ================================================================ */
updateTextMeta();
switchView(VIEWS[location.hash.slice(1)] ? location.hash.slice(1) : 'analyzer', { updateHash: !!location.hash });
loadHealthBadge();
loadSamples();
