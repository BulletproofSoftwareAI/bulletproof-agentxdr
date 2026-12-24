// AgentXDR console: token-gated, built on the node's APIs (/health, /v1/stats,
// /v1/alerts, /v1/feed, /v1/catalog, /v1/ledger/verify, /v1/holds, /v1/verdicts,
// /v1/responses, /v1/playbooks). Its writes are POST /v1/console/signin and
// /v1/console/signout (who used the console and why it ended), alert triage
// (POST /v1/alerts/{id}/triage, POST /v1/alerts/triage; analyst or operator) and
// release (POST /v1/release; operator, with step-up), memory rollback undo (C2.4: POST
// /v1/memory/rollbacks/{id}/undo; operator, with step-up; read from GET
// /v1/memory/rollbacks) and cases (C2.6: POST /v1/cases,
// /v1/cases/{id}/notes and /v1/cases/{id}/status; analyst or operator; GET
// /v1/cases/{id}/export for any reader). Controls a role cannot use
// are hidden or disabled; the node checks every request regardless. Every value
// shown is caller- or ledger-supplied, so the DOM is built with textContent only,
// never an HTML-parsing sink (the tests enforce this).
//
// Step-up: a release or an undo asks for the token again and a typed reason in one dialog; both
// go in that one request's body (step_up) and the inputs are cleared at once. The
// re-entered token is never kept.
//
// The token, idle sign-out and sending requests come from the shared console
// kit (kit.js, loaded first): the token lives in one variable in the kit's
// closure, never in sessionStorage, localStorage or a cookie, so reloading the
// page signs you out. Sign-in, sign-out and its cause are recorded on the node.
'use strict';

const KIT = window.BulletproofConsoleKit;
const SESSION = KIT.createSession({ onIdle: idleSignOut });
const FEED_LIMIT = 500;
const ALERT_LIMIT = 200;
const REFRESH_MS = 15000;
const LIST_LIMIT = 200;
// Memory rollback is not available in this version: its panel stays hidden and its routes are not called.
const MEMORY_ROLLBACK = false;
const SEVERITIES = ['high', 'medium', 'low'];
const RANK = { low: 0, medium: 1, high: 2 };
const TRIAGE = ['new', 'acknowledged', 'false_positive', 'escalated'];
const TRIAGE_LABEL = { new: 'new', acknowledged: 'acknowledged', false_positive: 'false positive', escalated: 'escalated' };
const TRIAGE_KIND = { new: 'accent', acknowledged: '', false_positive: 'ok', escalated: 'sev-high' };
const BULK_MAX = 200;
const NOTE_MAX = 1000;
const REASON_MIN = 8;
const REASON_MAX = 500;
const TABS = ['alerts', 'cases', 'sessions', 'holds', 'responses', 'playbooks', 'catalog', 'health'];
const CASE_FILTERS = ['open', 'closed', 'all'];
const CASE_TITLE_MAX = 200;
const CASE_NOTE_MAX = 4000;
const CASE_TIMELINE_LIMIT = 500;
// The page opens on the Cases view when loaded from .../console/cases.
const CASES_PATH = /\/cases\/?$/;

const state = { sevFilter: 'all', statusFilter: 'all', trace: null, tab: 'alerts', data: null, timer: null, gen: 0,
                me: null, selected: new Set(), triageIds: null, releaseClass: null, undoId: null,
                signinSeq: 0, session: 0, caseFilter: 'open', caseId: null, caseShown: null, caseShownStatus: null, caseFrom: null, caseNoteMode: null, caseNoteFor: null,
                traceWanted: null };

const $ = (id) => document.getElementById(id);

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = String(text);
  return e;
}

function sev(s) { return SEVERITIES.includes(s) ? s : 'low'; }

function pill(text, kind) { return el('span', 'pill' + (kind ? ' ' + kind : ''), text); }

function sevPill(s) { return pill(s == null ? 'unknown' : String(s), 'sev-' + sev(s)); }

function shortTime(ts) {
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts || '');
  return d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

class AuthError extends Error {}
// An answer to a request made before the last sign-out: dropped unseen (it may be another
// tenant's, and its 401 must not sign out whoever is signed in now).
class StaleSession extends Error {}
// A request the node refused (4xx/5xx) while signed in; its detail is shown, the session stays.
class ActionError extends Error {}

// What the signed-in token's roles allow in the console. The node is the real check.
function can(what) {
  const roles = (state.me && state.me.roles) || [];
  if (what === 'triage' || what === 'case') return roles.includes('analyst') || roles.includes('operator');
  if (what === 'release') return roles.includes('operator');
  return false;
}

function detailText(j) {
  if (!j || j.detail == null) return '';
  if (typeof j.detail === 'string') return j.detail;
  if (Array.isArray(j.detail)) return j.detail.map((e) => `${(e.loc || []).join('.')}: ${e.msg}`).join('; ');
  return String(j.detail);
}

// A write the console makes on a person's behalf (triage, release). Only a 401
// ends the session; any other refusal is shown where the person acted.
async function act(path, body) {
  const sess = state.session;
  let resp;
  try {
    resp = await KIT.send('POST', path, { token: SESSION.token(), body });
  } catch (err) {
    if (sess !== state.session) throw new StaleSession();
    if (err instanceof KIT.NetworkError) throw new ActionError('the node did not answer');
    throw err;
  }
  if (sess !== state.session) throw new StaleSession();
  if (resp.status === 401) throw new AuthError('Token rejected.');
  const j = await resp.json().catch(() => null);
  if (sess !== state.session) throw new StaleSession();
  if (!resp.ok) throw new ActionError(detailText(j) || `HTTP ${resp.status}`);
  return j;
}

async function api(path, method = 'GET', body) {
  let resp;
  try {
    resp = await KIT.send(method, path, { token: SESSION.token(), body });
  } catch (err) {
    if (err instanceof KIT.NetworkError) throw new Error('the node did not answer');
    throw err;
  }
  if (resp.status === 401) throw new AuthError('Token rejected.');
  if (resp.status === 403) {
    const detail = await resp.json().then((j) => String(j.detail || ''), () => '');
    if (detail.startsWith('cross-site request refused')) {
      throw new AuthError('The node refused this page\'s request as cross-site. If the console is behind a proxy, set AGENTXDR_CONSOLE_ORIGINS to this page\'s origin.');
    }
    throw new AuthError('This token lacks a console role (auditor, analyst or operator).');
  }
  if (!resp.ok) throw new Error(`${path.split('?')[0]} returned HTTP ${resp.status}`);
  return resp.json();
}

// Record the sign-out on the node (best effort: the page is leaving either way).
function recordSignout(tok, cause) {
  if (!tok) return;
  KIT.send('POST', '/v1/console/signout', { token: tok, body: { cause }, keepalive: true }).catch(() => {});
}

function signOut(message, cause) {
  state.gen += 1;
  if (cause) recordSignout(SESSION.token(), cause);
  SESSION.end();
  resetSession();
  showSignin(message);
}

function idleSignOut(tok) {
  recordSignout(tok, 'idle');
  state.gen += 1;
  resetSession();
  showSignin('Signed out after a period without activity. Sign in again.');
}

async function signIn(tok) {
  // A new token starts from nothing: whatever an earlier token loaded or still has in
  // flight is dropped (it may be another tenant's).
  state.gen += 1;
  resetSession();
  // Only the newest sign-in may finish: an older one answering late must not label or load
  // the session of a token entered after it.
  const attempt = ++state.signinSeq;
  SESSION.hold(tok);
  try {
    const me = await api('/v1/console/signin', 'POST');
    if (attempt !== state.signinSeq) return;
    SESSION.start(me.idle_timeout_s);
    state.me = { name: String(me.name || ''), roles: Array.isArray(me.roles) ? me.roles.map(String) : [],
                 // A business unit's token (C3.3): every view below is that tenant's.
                 tenant: me.tenant ? String(me.tenant) : '' };
  } catch (err) {
    if (attempt !== state.signinSeq) return;
    SESSION.end();
    showSignin(err instanceof AuthError ? err.message : 'Could not reach the node: ' + err.message);
    return;
  }
  load();
}

function parseBody(rec) {
  try { return JSON.parse(rec.body).payload || {}; } catch { return {}; }
}

// Join agent-events with their detections records into sessions keyed by trace.
function buildSessions(feed) {
  const detByRecord = new Map();
  const steps = [];
  for (const rec of feed) {
    const p = parseBody(rec);
    if (rec.kind === 'detections' && p.record_id) {
      detByRecord.set(p.record_id, Array.isArray(p.detections) ? p.detections : []);
    } else if (rec.kind === 'agent_event') {
      steps.push({ seq: rec.seq, record_id: rec.record_id, ts: p.ts || rec.ts, trace: p.trace_id || '(no trace)',
                   agent: (p.identity && p.identity.agent_id) || null, delegatedBy: p.identity && p.identity.delegated_by,
                   kind: p.kind, tool: p.tool, origin: p.origin, consequence: p.consequence,
                   sink: p.sink_trust, sensitivity: p.data_sensitivity, emitter: p.emitter });
    }
  }
  const sessions = new Map();
  for (const s of steps) {
    s.detections = detByRecord.get(s.record_id) || [];
    let sess = sessions.get(s.trace);
    if (!sess) { sess = { trace: s.trace, steps: [], agents: new Set(), maxRank: -1, lastSeq: 0, lastTs: s.ts }; sessions.set(s.trace, sess); }
    sess.steps.push(s);
    if (s.agent) sess.agents.add(s.agent);
    for (const d of s.detections) sess.maxRank = Math.max(sess.maxRank, RANK[d.severity] ?? 0);
    if (s.seq > sess.lastSeq) { sess.lastSeq = s.seq; sess.lastTs = s.ts; }
  }
  for (const sess of sessions.values()) sess.steps.sort((a, b) => a.seq - b.seq);
  return [...sessions.values()].sort((a, b) => b.lastSeq - a.lastSeq);
}

function tile(title, big, rows, sub) {
  const t = el('div', 'tile');
  t.append(el('h3', null, title), el('div', 'big', big));
  if (rows && rows.length) { const r = el('div', 'row'); r.append(...rows); t.append(r); }
  if (sub) t.append(el('div', 'sub', sub));
  return t;
}

function renderHeader(d) {
  const meta = $('meta');
  meta.replaceChildren(
    pill(state.me ? `${state.me.name} · ${state.me.roles.join(', ')}` : 'signed in', 'accent'),
    ...(state.me && state.me.tenant ? [pill(`tenant: ${state.me.tenant}`, 'accent')] : []),
    pill(`v${d.health.version}`),
    pill(`mode: ${d.stats.mode}`, 'accent'),
    pill(`catalog v${d.stats.catalog_version}`),
    d.verify.intact ? pill('ledger intact', 'ok') : pill(`ledger broken at seq ${d.verify.first_broken_seq}`, 'bad'),
  );
  $('updated').textContent = 'updated ' + new Date().toLocaleTimeString();
}

function renderTiles(d) {
  const c = d.stats.counters || {};
  const bySev = { high: 0, medium: 0, low: 0 };
  for (const a of d.alerts) bySev[sev(a.severity)] += 1;
  const flagged = d.sessions.filter((s) => s.maxRank >= 0).length;
  const judge = d.stats.judge || {};
  $('tiles').replaceChildren(
    tile('Alerts', d.alerts.length,
         SEVERITIES.filter((s) => bySev[s]).map((s) => pill(`${bySev[s]} ${s}`, 'sev-' + s)),
         `threshold: ${d.stats.alert_threshold} and above`),
    tile('Sessions', d.sessions.length, flagged ? [pill(`${flagged} with detections`, 'sev-medium')] : [],
         `from the last ${FEED_LIMIT} ledger records`),
    tile('Judge', judge.enabled ? 'on' : 'off',
         judge.enabled ? [pill(`${c.judged || 0} judged`), pill(`${c.judge_unavailable || 0} unavailable`, c.judge_unavailable ? 'sev-medium' : ''),
                          pill(`${c.judge_unparseable || 0} unparseable`, c.judge_unparseable ? 'sev-medium' : ''),
                          pill(`${c.judge_partly || 0} partly`, c.judge_partly ? 'sev-medium' : ''),
                          pill(`${c.judge_not_judged || 0} not judged`, c.judge_not_judged ? 'sev-medium' : '')] : [],
         judge.enabled ? `model: ${judge.model}` : 'tier 3 disabled (no AGENTXDR_JUDGE_URL)'),
    tile('Alert delivery', c.alerts_delivered || 0,
         [pill(`${c.alerts_failed || 0} failed`, c.alerts_failed ? 'bad' : ''), pill(`${c.alerts_dropped || 0} dropped`, c.alerts_dropped ? 'bad' : '')],
         'webhook deliveries (0 when no webhook is set)'),
    tile('Graph', d.stats.graph === 'MemgraphGraph' ? 'Memgraph' : 'in-memory', [], 'session and delegation correlation'),
  );
}

function triageOf(a) { return (a.triage && TRIAGE.includes(a.triage.status)) ? a.triage.status : 'new'; }

function chipBar(bar, label, values, current, count, pick, labelOf) {
  bar.append(el('span', 'label', label));
  for (const v of values) {
    const b = el('button', 'chip', `${labelOf ? labelOf(v) : v} (${count(v)})`);
    b.type = 'button';
    b.setAttribute('aria-pressed', String(current === v));
    b.addEventListener('click', () => pick(v));
    bar.append(b);
  }
}

function renderAlerts(d) {
  const bar = $('sev-filter');
  bar.replaceChildren();
  chipBar(bar, 'Severity', ['all', ...SEVERITIES], state.sevFilter,
          (s) => (s === 'all' ? d.alerts.length : d.alerts.filter((a) => sev(a.severity) === s).length),
          (s) => { state.sevFilter = s; renderAlerts(state.data); });
  const sbar = $('status-filter');
  sbar.replaceChildren();
  chipBar(sbar, 'Triage', ['all', ...TRIAGE], state.statusFilter,
          (s) => (s === 'all' ? d.alerts.length : d.alerts.filter((a) => triageOf(a) === s).length),
          (s) => { state.statusFilter = s; renderAlerts(state.data); },
          (s) => (s === 'all' ? 'all' : TRIAGE_LABEL[s]));
  const triage = can('triage');
  $('alert-select-head').hidden = !triage;
  $('alert-triage-head').hidden = !triage;
  const rows = $('alert-rows');
  rows.replaceChildren();
  const known = new Set(d.alerts.map((a) => a.alert_id));
  for (const id of [...state.selected]) if (!known.has(id)) state.selected.delete(id);
  const shown = d.alerts.filter((a) => (state.sevFilter === 'all' || sev(a.severity) === state.sevFilter)
                                      && (state.statusFilter === 'all' || triageOf(a) === state.statusFilter))
    .sort((a, b) => (RANK[b.severity] ?? 0) - (RANK[a.severity] ?? 0) || b.seq - a.seq);
  renderBulk(shown);
  if (!shown.length) {
    const td = el('td', 'empty', d.alerts.length ? 'No alerts match these filters.' : 'No alerts yet. Detections at or above the threshold appear here.');
    td.colSpan = triage ? 9 : 7;
    const tr = el('tr');
    tr.append(td);
    rows.append(tr);
    return;
  }
  for (const a of shown) {
    const tr = el('tr', 'clickable');
    tr.tabIndex = 0;
    tr.title = 'Open this session';
    if (triage) {
      const td = el('td', 'pick');
      const box = el('input');
      box.type = 'checkbox';
      box.checked = state.selected.has(a.alert_id);
      box.setAttribute('aria-label', `Select alert ${a.alert_id}`);
      box.addEventListener('click', (ev) => ev.stopPropagation());
      box.addEventListener('change', () => {
        if (box.checked) state.selected.add(a.alert_id); else state.selected.delete(a.alert_id);
        renderBulk(shown);
      });
      td.append(box);
      tr.append(td);
    }
    const sig = el('td');
    for (const s of a.signals || []) sig.append(el('code', null, s), document.createTextNode(' '));
    const sevTd = el('td');
    sevTd.append(sevPill(a.severity));
    const st = triageOf(a);
    const stTd = el('td');
    stTd.append(pill(TRIAGE_LABEL[st], TRIAGE_KIND[st]));
    if (a.triage && a.triage.actor) stTd.append(el('div', 'muted small', `by ${a.triage.actor}`));
    if (a.triage && a.triage.note) stTd.append(el('div', 'muted small', a.triage.note));
    tr.append(el('td', null, shortTime(a.ts)), sevTd, sig, el('td', null, a.agent_id || '—'),
              el('td', 'mono', a.trace_id || '—'), el('td', 'muted', a.mode), stTd);
    if (triage) {
      const td = el('td');
      const b = el('button', null, 'Triage');
      b.type = 'button';
      b.addEventListener('click', (ev) => { ev.stopPropagation(); openTriage([a.alert_id], st); });
      b.addEventListener('keydown', (ev) => ev.stopPropagation());
      td.append(b);
      tr.append(td);
    }
    const open = () => openSession(a.trace_id);
    tr.addEventListener('click', open);
    tr.addEventListener('keydown', (ev) => { if (ev.key === 'Enter' && ev.target === tr) open(); });
    rows.append(tr);
  }
}

function renderBulk(shown) {
  const bar = $('bulk-bar');
  bar.replaceChildren();
  bar.hidden = !can('triage');
  if (bar.hidden) return;
  const n = state.selected.size;
  const all = el('button', null, 'Select shown');
  all.type = 'button';
  all.addEventListener('click', () => {
    for (const a of shown.slice(0, BULK_MAX)) state.selected.add(a.alert_id);
    renderAlerts(state.data);
  });
  const none = el('button', null, 'Clear');
  none.type = 'button';
  none.disabled = n === 0;
  none.addEventListener('click', () => { state.selected.clear(); renderAlerts(state.data); });
  const ack = el('button', 'primary', `Acknowledge selected (${n})`);
  ack.type = 'button';
  ack.disabled = n === 0 || n > BULK_MAX;
  ack.addEventListener('click', () => bulkAcknowledge());
  const other = el('button', null, 'Set status…');
  other.type = 'button';
  other.disabled = n === 0 || n > BULK_MAX;
  other.addEventListener('click', () => openTriage([...state.selected], 'acknowledged'));
  const kase = el('button', null, 'Open case…');
  kase.type = 'button';
  kase.id = 'bulk-case';
  kase.disabled = n === 0 || n > BULK_MAX;
  kase.addEventListener('click', () => openCaseDialog({ alert_ids: [...state.selected] }));
  bar.append(el('span', 'label', `${n} selected`), all, none, ack, other, kase);
  if (n > BULK_MAX) bar.append(el('span', 'err', `At most ${BULK_MAX} at once.`));
  const msg = el('span', 'muted', '');
  msg.id = 'bulk-msg';
  bar.append(msg);
}

async function bulkAcknowledge() {
  const ids = [...state.selected];
  if (!ids.length || ids.length > BULK_MAX) return;
  const sess = state.session;
  try {
    const r = await act('/v1/alerts/triage', { alert_ids: ids, status: 'acknowledged' });
    state.selected.clear();
    const n = (r.triaged || []).filter((x) => x.recorded).length;
    await load();
    if (sess !== state.session) return;
    const m = $('bulk-msg');
    if (m) m.textContent = `Acknowledged ${ids.length} (${n} recorded).`;
  } catch (err) {
    if (err instanceof StaleSession) return;
    if (err instanceof AuthError) { signOut(err.message); return; }
    const m = $('bulk-msg');
    if (m) m.textContent = 'Not recorded: ' + err.message;
  }
}

function openTriage(ids, current) {
  state.triageIds = ids;
  $('triage-title').textContent = ids.length === 1 ? 'Triage alert' : `Triage ${ids.length} alerts`;
  $('triage-target').textContent = ids.length === 1 ? ids[0] : `${ids.length} selected alerts`;
  const sel = $('triage-status');
  sel.replaceChildren(...TRIAGE.map((s) => { const o = el('option', null, TRIAGE_LABEL[s]); o.value = s; return o; }));
  sel.value = TRIAGE.includes(current) ? current : 'acknowledged';
  $('triage-note').value = '';
  $('triage-err').textContent = '';
  $('triage-dialog').showModal();
}

async function submitTriage() {
  const ids = state.triageIds || [];
  const status = $('triage-status').value;
  const note = $('triage-note').value.trim();
  if (!ids.length || !TRIAGE.includes(status)) return;
  if (note.length > NOTE_MAX) { $('triage-err').textContent = `The note is at most ${NOTE_MAX} characters.`; return; }
  const body = { status, ...(note ? { note } : {}) };
  $('triage-save').disabled = true;
  const sess = state.session;
  try {
    if (ids.length === 1) await act(`/v1/alerts/${encodeURIComponent(ids[0])}/triage`, body);
    else await act('/v1/alerts/triage', { alert_ids: ids, ...body });
    if (ids.length > 1) state.selected.clear();
    $('triage-dialog').close();
    load();
  } catch (err) {
    if (err instanceof StaleSession) return;
    if (err instanceof AuthError) { $('triage-dialog').close(); signOut(err.message); return; }
    $('triage-err').textContent = 'Not recorded: ' + err.message;
  } finally {
    if (sess === state.session) $('triage-save').disabled = false;
  }
}

function confidence(n) {
  const wrap = el('span', 'conf');
  const bar = el('span', 'bar');
  const fill = el('i');
  fill.style.width = `${Math.max(0, Math.min(100, Number(n) || 0))}%`;
  bar.append(fill);
  wrap.append(bar, el('span', null, `${n}% confidence`));
  return wrap;
}

function detectionCard(det, catalog) {
  const card = el('div', 'det');
  const head = el('div', 't');
  const entry = catalog.get(det.signal);
  const tiers = Array.isArray(det.tiers) && det.tiers.length ? det.tiers : [det.tier];
  head.append(el('span', 'sig', det.signal), sevPill(det.severity), pill(`tier ${tiers.join(' + ')}`, 'accent'));
  if (det.confidence != null) head.append(confidence(det.confidence));
  if (det.maps_to) head.append(el('span', 'muted', det.maps_to));
  card.append(head);
  const note = [entry && entry.behavior, det.note].filter(Boolean).join(' · ');
  if (note) card.append(el('div', 'note', note));
  return card;
}

function renderSessions(d) {
  const list = $('session-list');
  list.replaceChildren();
  $('session-count').textContent = `${d.sessions.length} session${d.sessions.length === 1 ? '' : 's'}`;
  if (!d.sessions.length) { list.append(el('div', 'empty', 'No agent events in the recent ledger.')); }
  const missing = state.traceWanted !== null && state.trace === state.traceWanted && !d.sessions.some((s) => s.trace === state.trace);
  if (!missing && (!state.trace || !d.sessions.some((s) => s.trace === state.trace))) state.trace = d.sessions.length ? d.sessions[0].trace : null;
  for (const s of d.sessions) {
    const item = el('div', 'sitem');
    item.tabIndex = 0;
    item.setAttribute('aria-current', String(s.trace === state.trace));
    const t = el('div', 't');
    t.append(el('span', 'mono', s.trace), s.maxRank >= 0 ? sevPill(SEVERITIES[2 - s.maxRank]) : pill('clean', 'ok'));
    item.append(t, el('div', 's', `${s.steps.length} step${s.steps.length === 1 ? '' : 's'} · ${[...s.agents].join(', ') || 'unknown agent'} · ${shortTime(s.lastTs)}`));
    const pick = () => { state.trace = s.trace; state.traceWanted = null; renderSessions(state.data); };
    item.addEventListener('click', pick);
    item.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') pick(); });
    list.append(item);
  }
  const head = $('session-head');
  const tl = $('timeline');
  tl.replaceChildren();
  const sess = d.sessions.find((s) => s.trace === state.trace);
  if (!sess && missing) {
    head.replaceChildren(el('span', 'label', 'Session'), el('code', null, state.trace),
                         el('span', 'muted', state.trace.startsWith('feed:') ? 'is a notice about this feed, not a session.' : `is not in the last ${FEED_LIMIT} ledger records; a case's timeline still has its records.`));
    return;
  }
  if (!sess) { head.replaceChildren(el('span', 'label', 'Timeline')); return; }
  const nDet = sess.steps.reduce((n, s) => n + s.detections.length, 0);
  head.replaceChildren(el('span', 'label', 'Session'), el('code', null, sess.trace),
                       pill(`${sess.steps.length} step${sess.steps.length === 1 ? '' : 's'}`), nDet ? pill(`${nDet} detection${nDet === 1 ? '' : 's'}`, 'sev-medium') : pill('no detections', 'ok'));
  if (can('case')) {
    const b = el('button', null, 'Open case…');
    b.type = 'button';
    b.addEventListener('click', () => openCaseDialog({ trace_ids: [sess.trace] }));
    head.append(b);
  }
  for (const s of sess.steps) {
    const top = s.detections.reduce((m, x) => Math.max(m, RANK[x.severity] ?? 0), -1);
    const li = el('li', 'step' + (top >= 0 ? ' sev-' + SEVERITIES[2 - top] : ''));
    const h = el('div', 'head');
    h.append(el('span', 'muted', shortTime(s.ts)), el('span', 'what', [s.kind, s.tool].filter(Boolean).join(' · ')),
             el('span', 'muted', s.agent ? `by ${s.agent}` : ''));
    if (s.delegatedBy) h.append(el('span', 'muted', `delegated by ${s.delegatedBy}`));
    const facts = el('div', 'facts');
    if (s.origin) facts.append(pill(`origin: ${s.origin}`, s.origin === 'tool_content' ? 'sev-medium' : ''));
    // An unlabeled step is not read-only (DEC-07): show it, do not hide it.
    if (s.kind === 'tool_call' || s.consequence) facts.append(pill(`consequence: ${s.consequence || 'unlabeled'}`,
                                                                    s.consequence ? '' : 'sev-medium'));
    if (s.sink) facts.append(pill(`sink: ${s.sink}`));
    if (s.sensitivity) facts.append(pill(`data: ${s.sensitivity}`));
    facts.append(el('span', 'muted mono', `seq ${s.seq}`));
    li.append(h, facts);
    for (const det of s.detections) li.append(detectionCard(det, d.catalog));
    tl.append(li);
  }
}

function renderCatalog(d) {
  $('catalog-head').textContent = `Catalog version ${d.catalogVersion} · ${d.catalog.size} behaviors`;
  const rows = $('catalog-rows');
  rows.replaceChildren();
  for (const e of d.catalog.values()) {
    const tr = el('tr');
    const b = el('td');
    b.append(el('div', null, e.behavior), el('code', 'muted', e.id));
    if (e.description) b.append(el('div', 'muted', e.description));
    const sv = el('td');
    sv.append(sevPill(e.severity));
    tr.append(b, el('td', null, `tier ${e.tier}`), sv, el('td', null, e.maps_to), el('td', null, e.response_hint || ''));
    rows.append(tr);
  }
}

function emptyRow(tbody, cols, text) {
  const td = el('td', 'empty', text);
  td.colSpan = cols;
  const tr = el('tr');
  tr.append(td);
  tbody.append(tr);
}

// The verdict a person gave on a held step: linked by the hold's own id, or by the
// check record it held (a verdict's check_record_id is a hold's record_id).
function verdictFor(h, verdicts) {
  return verdicts.find((v) => v.hold_record_id && v.hold_record_id === h.hold_id)
      || verdicts.find((v) => v.check_record_id && v.check_record_id === h.record_id) || null;
}

function renderHolds(d) {
  const rows = $('hold-rows');
  rows.replaceChildren();
  const held = d.holds.filter((h) => h.action === 'hold').length;
  $('holds-head').textContent = `${d.holds.length} hold${d.holds.length === 1 ? '' : 's'} (${held} held in enforce, ${d.holds.length - held} would hold in shadow) · ${d.verdicts.length} verdict${d.verdicts.length === 1 ? '' : 's'} from the broker`;
  if (!d.holds.length) { emptyRow(rows, 6, 'No held steps. Unlabeled, irreversible, financial or exfiltration steps appear here.'); return; }
  for (const h of [...d.holds].sort((a, b) => b.seq - a.seq)) {
    const tr = el('tr');
    const what = el('td');
    what.append(pill(h.action === 'hold' ? 'held' : 'would hold', h.action === 'hold' ? 'sev-high' : 'sev-medium'));
    const reasons = el('td');
    for (const r of h.reasons || []) reasons.append(el('code', null, r), document.createTextNode(' '));
    const vtd = el('td');
    const v = verdictFor(h, d.verdicts);
    if (v) {
      vtd.append(pill(String(v.verdict), String(v.verdict).startsWith('approv') ? 'ok' : 'bad'));
      vtd.append(el('div', 'muted small', `by ${v.human_actor || 'unknown'} · ${shortTime(v.broker_ts || v.ts)}`));
      if (v.note) vtd.append(el('div', 'muted small', v.note));
    } else {
      vtd.append(el('span', 'muted', 'no verdict'));
    }
    tr.append(el('td', null, shortTime(h.ts)), what, el('td', null, h.agent_id || '—'), el('td', 'mono', h.trace_id || '—'),
              reasons, vtd);
    rows.append(tr);
  }
}

// What an undo left retired; empty for a complete one, and for anything else.
function stillRetired(o) {
  return o.outcome === 'undone' && Array.isArray(o.incomplete) && o.incomplete.length
    ? `, ${plural(o.incomplete.length, 'memory id')} still retired (undo again to finish)` : '';
}

// The ids a rollback did not send, because the memory server does not take them.
function leftOut(s) {
  return Array.isArray(s.unsupported_ids) && s.unsupported_ids.length
    ? `, ${plural(s.unsupported_ids.length, 'memory id')} left out (not a decimal number or a UUID)` : '';
}

function stepText(s) {
  const t = s.target || {};
  const target = t.agent_class ? ` ${t.agent_class}`
    : t.rollback_id ? ` ${t.rollback_id}`
      : Array.isArray(t.ids) ? ` ${plural(t.ids.length, 'memory id')}` : '';
  return `${s.action}${target}: ${s.outcome}${Array.isArray(s.why) && s.why.length ? ` (${s.why.join(', ')})` : ''}${leftOut(s)}${stillRetired(s)}`;
}

function renderResponses(d) {
  const r = d.responses;
  const box = $('contained');
  box.replaceChildren();
  if (!r.containment_link) {
    box.append(el('p', 'muted', 'No containment link (AGENTXDR_BROKER_URL and AGENTXDR_BROKER_CONTAIN_TOKEN): playbooks are alert-only and nothing is contained.'));
  }
  const classes = [...r.contained.map((c) => ({ c, owed: false })), ...r.owed.filter((c) => !r.contained.includes(c)).map((c) => ({ c, owed: true }))];
  if (r.containment_link && !classes.length) box.append(el('p', 'muted', 'No agent class is contained by this node.'));
  for (const { c, owed } of classes) {
    const row = el('div', 'crow');
    row.append(el('code', null, c), pill(owed ? 'freeze owed' : 'contained', owed ? 'sev-medium' : 'sev-high'));
    const b = el('button', 'danger', owed ? 'Cancel freeze…' : 'Release…');
    b.type = 'button';
    if (can('release')) {
      b.addEventListener('click', () => openRelease(c, owed));
    } else {
      b.disabled = true;
      b.title = 'Release needs the operator role';
    }
    row.append(b);
    box.append(row);
  }
  if (classes.length && !can('release')) box.append(el('p', 'muted small', 'Release needs an operator token, with step-up.'));
  if (MEMORY_ROLLBACK) renderRollbacks(d.rollbacks);
  const rows = $('response-rows');
  rows.replaceChildren();
  if (!r.responses.length) { emptyRow(rows, 5, 'No responses yet. A detection a playbook covers, or a release, appears here.'); return; }
  for (const x of [...r.responses].sort((a, b) => b.seq - a.seq)) {
    const tr = el('tr');
    const steps = el('td');
    for (const s of x.steps || []) steps.append(el('div', null, stepText(s)));
    const who = el('td');
    if (x.playbook) who.append(el('code', null, x.playbook));
    else who.append(el('span', null, `by ${x.actor || 'unknown'}`));
    if (x.retry) who.append(el('div', 'muted small', 'retry of an owed freeze'));
    const why = el('td', 'muted', x.reason || (x.signals ? x.signals.join(', ') : ''));
    if (x.step_up) why.append(el('div', 'small', 'step-up'));
    tr.append(el('td', null, shortTime(x.ts)), who, el('td', null, x.agent_id || '—'), steps, why);
    rows.append(tr);
  }
}

function heldText(h) {
  return h.partial ? 'part-way' : `${plural(h.retired_count, 'memory id')} ${h.undo_incomplete ? 'still ' : ''}retired`;
}

// Memory rollbacks this node made and holds (C2.4); Undo restores what one retired.
function renderRollbacks(m) {
  const box = $('rollbacks');
  box.replaceChildren();
  if (!m.memory_link) {
    box.append(el('p', 'muted', 'No memory link (AGENTXDR_MEMORY_URL and AGENTXDR_MEMORY_KEY): the rollback action does not act and nothing is rolled back.'));
  }
  if (m.memory_link && !m.held.length && !m.owed.length) box.append(el('p', 'muted', 'No memory rollback is held by this node.'));
  for (const h of m.held) {
    const row = el('div', 'crow');
    row.append(el('code', null, h.rollback_id), pill(heldText(h), h.partial ? 'sev-medium' : 'sev-high'),
               el('span', 'muted small', h.playbook || ''));
    const b = el('button', 'danger', 'Undo…');
    b.type = 'button';
    if (can('release')) {
      b.addEventListener('click', () => openUndo(h.rollback_id));
    } else {
      b.disabled = true;
      b.title = 'Undo needs the operator role';
    }
    row.append(b);
    box.append(row);
  }
  for (const o of m.owed) {
    const row = el('div', 'crow');
    row.append(el('code', null, o.request_id), pill('rollback owed', 'sev-medium'), el('span', 'muted small', plural(o.id_count, 'memory id')));
    box.append(row);
  }
  if (m.held.length && !can('release')) box.append(el('p', 'muted small', 'Undo needs an operator token, with step-up.'));
}

function renderPlaybooks(d) {
  const p = d.playbooks;
  $('playbooks-head').textContent = `Playbooks version ${p.version} · containment link ${p.containment_link ? 'configured' : 'not configured (alert-only)'} · read-only`;
  const rows = $('playbook-rows');
  rows.replaceChildren();
  if (!p.playbooks.length) { emptyRow(rows, 4, 'No playbooks loaded.'); return; }
  for (const pb of p.playbooks) {
    const sig = el('td');
    for (const s of pb.signals || []) sig.append(el('code', null, s), document.createTextNode(' '));
    const acts = el('td');
    for (const a of pb.actions || []) acts.append(pill(a, a === 'contain' ? 'sev-high' : a === 'rollback' ? 'sev-medium' : ''), document.createTextNode(' '));
    const tr = el('tr');
    tr.append(el('td', 'mono', pb.id), sig, acts, el('td', 'muted', pb.description || ''));
    rows.append(tr);
  }
}

const HEALTH_KIND = { ok: 'ok', off: '', degraded: 'sev-medium', down: 'bad' };
const HEALTH_LABEL = { ledger: 'Ledger', judge: 'Judge (tier 3)', broker_feed: 'Broker feed', router_feed: 'Event-router feed',
                       containment: 'Containment link', memory_rollback: 'Memory rollback', alert_webhook: 'Alert webhook',
                       tenant_ledgers: 'Tenant ledgers' };

function renderHealth(d) {
  const h = d.health;
  $('health-head').replaceChildren(el('span', 'label', 'Node health'), pill(String(h.status), HEALTH_KIND[h.status] ?? ''),
                                   pill(`mode: ${h.mode}`, 'accent'), pill(`${h.name} v${h.version}`), el('span', 'muted', h.contract));
  const rows = $('health-rows');
  rows.replaceChildren();
  for (const c of h.checks || []) {
    const st = el('td');
    st.append(pill(String(c.status), HEALTH_KIND[c.status] ?? ''));
    const tr = el('tr');
    tr.append(el('td', null, HEALTH_LABEL[c.name] || c.name), st, el('td', 'muted', c.detail));
    rows.append(tr);
  }
}

function openStepUp(title, what, target, go) {
  $('release-title').textContent = title;
  $('release-what').textContent = what;
  $('release-target').textContent = target;
  $('release-go').textContent = go;
  $('release-token').value = '';
  $('release-reason').value = '';
  $('release-err').textContent = '';
  $('release-dialog').showModal();
  $('release-token').focus();
}

function openRelease(agentClass, owed) {
  state.releaseClass = agentClass;
  state.undoId = null;
  openStepUp('Release, with step-up', owed ? 'Cancel the freeze this node still owes for' : 'Unfreeze, at the broker,',
             agentClass, 'Release');
}

function openUndo(rollbackId) {
  state.undoId = rollbackId;
  state.releaseClass = null;
  openStepUp('Undo a memory rollback, with step-up', 'Restore, at the memory bridge, the memories retired by rollback',
             rollbackId, 'Undo');
}

function clearStepUp() {
  $('release-token').value = '';
  $('release-reason').value = '';
}

async function submitRelease() {
  const agentClass = state.releaseClass;
  const rollbackId = state.undoId;
  // Read the step-up and clear the inputs at once: the token is never kept.
  const stepUp = { token: $('release-token').value, reason: $('release-reason').value.trim() };
  $('release-token').value = '';
  if (!agentClass && !rollbackId) return;
  if (!stepUp.token) { $('release-err').textContent = 'Re-enter your token.'; return; }
  if (stepUp.reason.length < REASON_MIN || stepUp.reason.length > REASON_MAX) {
    $('release-err').textContent = `Type a reason of ${REASON_MIN} to ${REASON_MAX} characters, and re-enter your token.`;
    return;
  }
  $('release-go').disabled = true;
  const sess = state.session;
  try {
    const r = rollbackId
      ? await act(`/v1/memory/rollbacks/${encodeURIComponent(rollbackId)}/undo`, { step_up: stepUp })
      : await act('/v1/release', { agent_class: agentClass, step_up: stepUp });
    clearStepUp();
    $('release-dialog').close();
    $(rollbackId ? 'rollbacks-msg' : 'responses-msg').textContent = `${rollbackId || r.agent_class}: ${r.outcome}${stillRetired(r)}.`;
    load();
  } catch (err) {
    if (err instanceof StaleSession) return;
    if (err instanceof AuthError) { clearStepUp(); $('release-dialog').close(); signOut(err.message); return; }
    $('release-err').textContent = (rollbackId ? 'Not undone: ' : 'Not released: ') + err.message;
  } finally {
    stepUp.token = '';
    if (sess === state.session) $('release-go').disabled = false;
  }
}


// --- cases (C2.6) -------------------------------------------------------------------

function plural(n, word) { return `${n} ${word}${n === 1 ? '' : 's'}`; }

function renderCases(d) {
  const bar = $('case-filter');
  bar.replaceChildren();
  chipBar(bar, 'Cases', CASE_FILTERS, state.caseFilter,
          (s) => (s === 'all' ? d.cases.length : d.cases.filter((c) => c.status === s).length),
          (s) => { state.caseFilter = s; renderCases(state.data); loadCase(); });
  $('case-new-bar').hidden = !can('case');
  const list = $('case-list');
  list.replaceChildren();
  const shown = d.cases.filter((c) => state.caseFilter === 'all' || c.status === state.caseFilter)
    .sort((a, b) => String(b.updated_at).localeCompare(String(a.updated_at)));
  // The selection is always one of the cases shown, so a hidden case is never the one acted on.
  if (!shown.some((c) => c.case_id === state.caseId)) state.caseId = shown.length ? shown[0].case_id : null;
  if (!shown.length) {
    list.append(el('div', 'empty', d.cases.length ? 'No cases match this filter.'
      : 'No cases yet. Open one from selected alerts, from a session, or with New case.'));
  }
  for (const c of shown) {
    const item = el('div', 'sitem');
    item.tabIndex = 0;
    item.setAttribute('aria-current', String(c.case_id === state.caseId));
    const t = el('div', 't');
    t.append(el('span', null, c.title), pill(c.status, c.status === 'open' ? 'accent' : 'ok'));
    item.append(t, el('div', 's', `${plural(c.alert_ids.length, 'alert')} · ${plural(c.trace_ids.length, 'session')} · `
                                  + `${plural(c.notes, 'note')} · ${shortTime(c.updated_at)}`));
    const pick = () => selectCase(c.case_id);
    item.addEventListener('click', pick);
    item.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') pick(); });
    list.append(item);
  }
}

function selectCase(id) {
  state.caseId = id;
  $('case-msg').textContent = '';
  renderCases(state.data);
  loadCase();
}

// Load the selected case's detail. Until it arrives, the panel shows no case and offers no
// action, so an action never applies to a case other than the one on screen.
async function loadCase() {
  const id = state.caseId;
  const gen = state.gen;
  if (id !== state.caseShown) renderCaseDetail(null, id ? 'Loading the case…' : 'Select a case.');
  if (!id) return;
  try {
    const d = await api(`/v1/cases/${encodeURIComponent(id)}?limit=${CASE_TIMELINE_LIMIT}`);
    if (gen !== state.gen || id !== state.caseId) return;
    renderCaseDetail(d);
  } catch (err) {
    if (gen !== state.gen || id !== state.caseId) return;
    if (err instanceof AuthError) { signOut(err.message); return; }
    renderCaseDetail(null, 'Could not load the case: ' + err.message);
  }
}

function fact(dl, label, ...values) {
  const dd = el('dd');
  dd.append(...(values.length ? values : [el('span', 'muted', 'none')]));
  dl.append(el('dt', null, label), dd);
}

const KIND_LABEL = { agent_event: 'step', check: 'check', detections: 'detection', alert: 'alert', hold: 'hold',
                     response: 'response', verdict: 'verdict', triage: 'triage', case: 'case' };

function caseEventText(p) {
  const by = p.actor ? ` by ${p.actor}` : '';
  if (p.event === 'open') return `opened “${p.title || ''}”${by}`;
  if (p.event === 'link') return `linked ${plural((p.alert_ids || []).length, 'alert')} and ${plural((p.trace_ids || []).length, 'session')}${by}`;
  if (p.event === 'note') return `note${by}`;
  if (p.event === 'status') return `${p.status === 'closed' ? 'closed' : 'reopened'}${by}`;
  if (p.event === 'export') return `exported ${plural(Number(p.record_count) || 0, 'record')}${by}`;
  return String(p.event || 'case record');
}

// One timeline entry: a signed ledger record of the case, shown by kind.
function caseStep(e, catalog) {
  const p = e.payload || {};
  let top = -1;
  let what = '';
  const facts = el('div', 'facts');
  const extra = [];
  if (e.kind === 'agent_event') {
    what = [p.kind, p.tool].filter(Boolean).join(' · ');
    const agent = p.identity && p.identity.agent_id;
    if (agent) what += ` by ${agent}`;
    if (p.kind === 'tool_call' || p.consequence) facts.append(pill(`consequence: ${p.consequence || 'unlabeled'}`, p.consequence ? '' : 'sev-medium'));
    if (p.sink_trust) facts.append(pill(`sink: ${p.sink_trust}`));
    if (p.data_sensitivity) facts.append(pill(`data: ${p.data_sensitivity}`));
  } else if (e.kind === 'check') {
    what = `hold check · ${[p.kind, p.tool].filter(Boolean).join(' · ')}`;
    if (p.disposition && p.disposition.action) facts.append(pill(String(p.disposition.action)));
  } else if (e.kind === 'detections') {
    const dets = Array.isArray(p.detections) ? p.detections : [];
    what = dets.map((x) => x.signal).join(', ');
    for (const det of dets) { top = Math.max(top, RANK[det.severity] ?? 0); extra.push(detectionCard(det, catalog)); }
  } else if (e.kind === 'alert') {
    what = (p.signals || []).join(', ');
    top = RANK[p.severity] ?? 0;
    facts.append(sevPill(p.severity));
  } else if (e.kind === 'hold') {
    what = p.action === 'hold' ? 'held' : 'would hold';
    for (const r of p.reasons || []) facts.append(el('code', null, r));
  } else if (e.kind === 'response') {
    what = p.playbook ? `playbook ${p.playbook}` : `by ${p.actor || 'unknown'}`;
    for (const st of p.steps || []) extra.push(el('div', 'small', stepText(st)));
  } else if (e.kind === 'verdict') {
    what = `${p.verdict} by ${p.human_actor || 'unknown'}`;
    if (p.note) extra.push(el('div', 'muted small', p.note));
  } else if (e.kind === 'triage') {
    what = `${TRIAGE_LABEL[p.status] || p.status} by ${p.actor || 'unknown'}`;
    if (p.note) extra.push(el('div', 'muted small', p.note));
  } else if (e.kind === 'case') {
    what = caseEventText(p);
    const text = p.event === 'note' ? p.text : p.note;
    if (text) extra.push(el('div', 'small', text));
  }
  const li = el('li', 'step' + (top >= 0 ? ' sev-' + SEVERITIES[2 - top] : ''));
  const h = el('div', 'head');
  h.append(el('span', 'muted', shortTime(e.ts)), pill(KIND_LABEL[e.kind] || e.kind, e.kind === 'case' ? 'accent' : ''),
           el('span', 'what', what));
  facts.append(el('span', 'muted mono', `seq ${e.seq} · ${String(e.hash || '').slice(7, 19)}`));
  li.append(h, facts, ...extra);
  return li;
}

function renderCaseDetail(d, message) {
  const head = $('case-head');
  const facts = $('case-facts');
  const notes = $('case-notes');
  const tl = $('case-timeline');
  facts.replaceChildren();
  notes.replaceChildren();
  tl.replaceChildren();
  if (!d) {
    state.caseShown = null;
    state.caseShownStatus = null;
    head.replaceChildren(el('span', 'label', 'Case'));
    $('case-actions').hidden = true;
    $('case-timeline-head').textContent = 'Timeline';
    notes.append(el('li', 'muted', message || 'Select a case.'));
    return;
  }
  const c = d.case;
  state.caseShown = c.case_id;
  head.replaceChildren(el('span', 'label', 'Case'), el('strong', null, c.title),
                       pill(c.status, c.status === 'open' ? 'accent' : 'ok'), el('code', 'muted', c.case_id));
  $('case-actions').hidden = false;
  const write = can('case');
  $('case-note').hidden = !write;
  $('case-status').hidden = !write;
  $('case-note').disabled = c.status !== 'open';
  $('case-note').title = c.status === 'open' ? '' : 'Reopen the case to add notes';
  $('case-status').textContent = c.status === 'open' ? 'Close case' : 'Reopen case';
  state.caseShownStatus = c.status;
  fact(facts, 'Opened', el('span', null, `${shortTime(c.opened_at)} by ${c.opened_by || 'unknown'}`));
  fact(facts, 'Updated', el('span', null, shortTime(c.updated_at)));
  fact(facts, 'Alerts', ...c.alert_ids.map((a) => el('code', null, a)));
  fact(facts, 'Sessions', ...c.trace_ids.map((t) => {
    const b = el('button', 'chip mono', t);
    b.type = 'button';
    b.title = 'Open this session';
    b.addEventListener('click', () => openSession(t));
    return b;
  }));
  fact(facts, 'Exports', el('span', null, String(c.exports || 0)));
  if (!d.notes.length) notes.append(el('li', 'muted', 'No notes yet.'));
  for (const n of d.notes) {
    const li = el('li', null, n.text);
    const what = n.event === 'status' ? (n.status === 'closed' ? ' · on closing' : ' · on reopening') : '';
    li.append(el('div', 'by', `${n.actor || 'unknown'} · ${shortTime(n.ts)}${what}`));
    notes.append(li);
  }
  $('case-timeline-head').textContent = `Timeline · ${plural(d.total, 'signed record')}`
    + (d.truncated ? ` (newest ${d.timeline.length} shown; the export has all)` : '');
  if (!d.timeline.length) tl.append(el('li', 'muted', 'No records.'));
  const catalog = state.data ? state.data.catalog : new Map();
  for (const e of d.timeline) tl.append(caseStep(e, catalog));
}

function openCaseDialog(from) {
  const alertIds = from.alert_ids || [];
  const traceIds = from.trace_ids || [];
  state.caseFrom = { alert_ids: alertIds, trace_ids: traceIds };
  const parts = [];
  if (alertIds.length) parts.push(plural(alertIds.length, 'selected alert'));
  if (traceIds.length) parts.push(`session ${traceIds.join(', ')}`);
  $('case-target').textContent = parts.length
    ? `From ${parts.join(' and ')}.${alertIds.length ? ' Its alerts are marked escalated.' : ''}`
    : 'An empty case: add notes now, link alerts or sessions through the API.';
  let title = '';
  if (alertIds.length && state.data) {
    const a = state.data.alerts.find((x) => x.alert_id === alertIds[0]);
    if (a) title = `${(a.signals || []).join(', ')} on ${a.agent_id || 'unknown agent'}`;
  } else if (traceIds.length) {
    title = `Session ${traceIds[0]}`;
  }
  $('case-title-input').value = title.slice(0, CASE_TITLE_MAX);
  $('case-open-note').value = '';
  $('case-err').textContent = '';
  $('case-dialog').showModal();
  $('case-title-input').focus();
}

async function submitCase() {
  const from = state.caseFrom || { alert_ids: [], trace_ids: [] };
  const title = $('case-title-input').value.trim();
  const note = $('case-open-note').value.trim();
  if (!title || title.length > CASE_TITLE_MAX) { $('case-err').textContent = `Give the case a title of up to ${CASE_TITLE_MAX} characters.`; return; }
  if (note.length > CASE_NOTE_MAX) { $('case-err').textContent = `The note is at most ${CASE_NOTE_MAX} characters.`; return; }
  $('case-save').disabled = true;
  const sess = state.session;
  try {
    const r = await act('/v1/cases', { title, alert_ids: from.alert_ids, trace_ids: from.trace_ids, ...(note ? { note } : {}) });
    $('case-dialog').close();
    if (from.alert_ids.length) state.selected.clear();
    state.caseFilter = 'open';
    state.caseId = r.case.case_id;
    selectTab('cases');
    await load();
    if (sess !== state.session) return;
    $('case-msg').textContent = 'Case opened.';
  } catch (err) {
    if (err instanceof StaleSession) return;
    if (err instanceof AuthError) { $('case-dialog').close(); signOut(err.message); return; }
    $('case-err').textContent = 'Not opened: ' + err.message;
  } finally {
    if (sess === state.session) $('case-save').disabled = false;
  }
}

const NOTE_MODES = {
  note: { title: 'Add a note', label: 'Note (up to 4000 characters, signed on the ledger)', save: 'Save note' },
  close: { title: 'Close case', label: 'Resolution note (optional)', save: 'Close case' },
  reopen: { title: 'Reopen case', label: 'Why it is reopened (optional)', save: 'Reopen case' },
};

function openCaseNote(mode) {
  if (!state.caseShown || !NOTE_MODES[mode]) return;
  state.caseNoteMode = mode;
  state.caseNoteFor = state.caseShown;
  $('case-note-title').textContent = NOTE_MODES[mode].title;
  $('case-note-label').textContent = NOTE_MODES[mode].label;
  $('case-note-save').textContent = NOTE_MODES[mode].save;
  $('case-note-text').value = '';
  $('case-note-err').textContent = '';
  $('case-note-dialog').showModal();
  $('case-note-text').focus();
}

async function submitCaseNote() {
  const id = state.caseNoteFor;
  const mode = state.caseNoteMode;
  const text = $('case-note-text').value.trim();
  if (!id || !mode) return;
  if (mode === 'note' && !text) { $('case-note-err').textContent = 'Write a note first.'; return; }
  if (text.length > CASE_NOTE_MAX) { $('case-note-err').textContent = `At most ${CASE_NOTE_MAX} characters.`; return; }
  $('case-note-save').disabled = true;
  const sess = state.session;
  try {
    if (mode === 'note') {
      await act(`/v1/cases/${encodeURIComponent(id)}/notes`, { text });
    } else {
      await act(`/v1/cases/${encodeURIComponent(id)}/status`, { status: mode === 'close' ? 'closed' : 'open', ...(text ? { note: text } : {}) });
    }
    $('case-note-dialog').close();
    // Keep the case in view whatever the filter, so the message is about the case shown.
    if (mode !== 'note' && state.caseFilter !== 'all') state.caseFilter = 'all';
    await load();
    if (sess !== state.session) return;
    $('case-msg').textContent = mode === 'note' ? 'Note added.' : mode === 'close' ? 'Case closed.' : 'Case reopened.';
  } catch (err) {
    if (err instanceof StaleSession) return;
    if (err instanceof AuthError) { $('case-note-dialog').close(); signOut(err.message); return; }
    $('case-note-err').textContent = 'Not recorded: ' + err.message;
  } finally {
    if (sess === state.session) $('case-note-save').disabled = false;
  }
}

// Download the case export (its records as stored, plus the signed export record). Any reader may.
async function exportCase() {
  const id = state.caseShown;
  if (!id) return;
  const sess = state.session;  // a sign-out while it downloads drops it (a refresh does not)
  $('case-export').disabled = true;
  $('case-msg').textContent = '';
  try {
    let resp;
    try {
      resp = await KIT.send('GET', `/v1/cases/${encodeURIComponent(id)}/export`, { token: SESSION.token() });
    } catch (err) {
      if (err instanceof KIT.NetworkError) throw new ActionError('the node did not answer');
      throw err;
    }
    if (resp.status === 401) throw new AuthError('Token rejected.');
    const text = await resp.text();
    if (!resp.ok) {
      let j = null;
      try { j = JSON.parse(text); } catch { j = null; }
      throw new ActionError(detailText(j) || `HTTP ${resp.status}`);
    }
    if (sess !== state.session) return;
    const doc = JSON.parse(text);
    const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
    const a = el('a');
    a.href = url;
    a.download = `agentxdr-case-${String(doc.case_id || id).replace(/[^A-Za-z0-9_-]/g, '')}.json`;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
    $('case-msg').textContent = `Exported ${plural((doc.records || []).length, 'record')} and the signed export record. `
      + 'Check it with: agentxdr verify-case <file> --public-key <this node\'s key>'
      + (state.me && state.me.tenant ? ' --ledger <this tenant\'s ledger export>.' : '.');
    loadCase();
  } catch (err) {
    if (sess !== state.session) return;
    if (err instanceof AuthError) { signOut(err.message); return; }
    $('case-msg').textContent = 'Not exported: ' + err.message;
  } finally {
    if (sess === state.session) $('case-export').disabled = false;
  }
}

function selectTab(name) {
  state.tab = name;
  for (const t of TABS) {
    $('tab-' + t).setAttribute('aria-selected', String(t === name));
    $('view-' + t).hidden = t !== name;
  }
  // Keep the address on .../console/cases while the Cases view is open (same page, no reload).
  const base = window.location.pathname.replace(CASES_PATH, '').replace(/\/+$/, '');
  const want = name === 'cases' ? `${base}/cases` : base;
  if (want && want !== window.location.pathname) window.history.replaceState(null, '', want);
  if (name === 'cases' && state.data) loadCase();
}

function openSession(trace) {
  if (!trace) return;
  state.trace = trace;
  state.traceWanted = trace;
  renderSessions(state.data);
  selectTab('sessions');
}

function resetSession() {
  state.session += 1;  // answers to anything asked before this are dropped
  state.signinSeq += 1;  // and a sign-in still in flight does not finish
  state.data = null;
  state.me = null;
  state.selected.clear();
  state.triageIds = null;
  state.releaseClass = null;
  state.undoId = null;
  state.caseFrom = null;
  state.caseNoteMode = null;
  state.caseNoteFor = null;
  state.caseId = null;
  state.traceWanted = null;
  state.trace = null;
  // Nothing the last token was shown stays on the page, not even hidden (it may have been
  // another tenant's): every data panel, message, dialog field and the header.
  renderCaseDetail(null, 'Select a case.');
  clearStepUp();
  for (const id of ['triage-dialog', 'release-dialog', 'case-dialog', 'case-note-dialog']) if ($(id).open) $(id).close();
  for (const id of SESSION_PANELS) $(id).replaceChildren();
  for (const id of SESSION_TEXTS) $(id).textContent = '';
  for (const id of ['triage-form', 'case-form', 'case-note-form', 'release-form']) $(id).reset();
  // A request still in flight belongs to the last session: the next one starts with its
  // buttons enabled and the case buttons at rest.
  for (const id of ['case-export', 'triage-save', 'release-go', 'case-save', 'case-note-save', 'case-status']) {
    $(id).disabled = false;
  }
  $('case-status').textContent = '';
  $('case-note').disabled = false;
  $('case-note').title = '';
  // Filters start over too: the next tenant sees its own lists unfiltered.
  state.sevFilter = 'all';
  state.statusFilter = 'all';
  state.caseFilter = 'open';
}

// Panels and texts filled from a signed-in token's answers (the catalog and playbooks are
// the node's, the same for every tenant). Each render function rebuilds its panel whole.
const SESSION_PANELS = ['meta', 'foot', 'catalog-rows', 'playbook-rows', 'tiles', 'sev-filter', 'status-filter', 'bulk-bar', 'alert-rows', 'case-filter',
                        'case-list', 'session-list', 'session-head', 'timeline', 'holds-head', 'hold-rows', 'contained',
                        'rollbacks',
                        'response-rows', 'health-head', 'health-rows'];
const SESSION_TEXTS = ['catalog-head', 'playbooks-head', 'triage-title', 'updated', 'session-count', 'case-msg', 'responses-msg', 'rollbacks-msg', 'triage-target',
                       'triage-err', 'case-target', 'case-err', 'case-note-err', 'release-what', 'release-target',
                       'release-err'];

function showSignin(message) {
  if (state.timer) { clearInterval(state.timer); state.timer = null; }
  $('app').hidden = true;
  $('signin').hidden = false;
  $('auth-err').textContent = message || '';
  $('token').focus();
}

async function load() {
  if (!SESSION.signedIn()) { showSignin(''); return; }
  // Only the newest load may touch state: a slow response for an old token
  // must not sign out (or render over) a token entered after it.
  const gen = ++state.gen;
  let fresh;
  try {
    const [health, stats, alerts, feed, catalog, verify, holds, verdicts, responses, playbooks, cases, rollbacks] = await Promise.all([
      KIT.send('GET', '/health').then((r) => r.json()),
      api('/v1/stats'), api(`/v1/alerts?limit=${ALERT_LIMIT}`), api(`/v1/feed?limit=${FEED_LIMIT}`),
      api('/v1/catalog'), api('/v1/ledger/verify'), api(`/v1/holds?limit=${LIST_LIMIT}`),
      api(`/v1/verdicts?limit=${LIST_LIMIT}`), api(`/v1/responses?limit=${LIST_LIMIT}`), api('/v1/playbooks'),
      api(`/v1/cases?limit=${LIST_LIMIT}`), MEMORY_ROLLBACK ? api('/v1/memory/rollbacks') : null,
    ]);
    const cat = new Map((catalog.detections || []).map((e) => [e.id, e]));
    fresh = { health, stats, verify, alerts: alerts.alerts || [], sessions: buildSessions(feed.events || []),
              catalog: cat, catalogVersion: catalog.version, holds: holds.holds || [], verdicts: verdicts.verdicts || [],
              responses: { responses: responses.responses || [], contained: responses.contained || [],
                           owed: responses.owed || [], containment_link: Boolean(responses.containment_link) },
              rollbacks: rollbacks && { memory_link: Boolean(rollbacks.memory_link), held: rollbacks.held || [], owed: rollbacks.owed || [] },
              playbooks: { version: playbooks.version, containment_link: Boolean(playbooks.containment_link),
                           playbooks: playbooks.playbooks || [] },
              cases: (cases.cases || []).map((c) => ({ ...c, alert_ids: c.alert_ids || [], trace_ids: c.trace_ids || [] })) };
  } catch (err) {
    if (gen !== state.gen) return;
    if (err instanceof AuthError) { signOut(err.message); return; }
    $('updated').textContent = 'refresh failed: ' + err.message;
    // Signed in but the first load failed: end the session (recording why) and clear it.
    if (!state.data) signOut('Could not reach the node: ' + err.message, 'error');
    return;
  }
  if (gen !== state.gen) return;
  const first = !state.data;
  state.data = fresh;
  $('auth-err').textContent = '';
  $('signin').hidden = true;
  $('app').hidden = false;
  const d = state.data;
  renderHeader(d);
  renderTiles(d);
  renderAlerts(d);
  renderSessions(d);
  renderHolds(d);
  renderResponses(d);
  renderPlaybooks(d);
  renderCatalog(d);
  renderHealth(d);
  renderCases(d);
  if (first) selectTab(state.tab);
  // The case detail is read only while the Cases view is open (and when it is opened).
  else if (state.tab === 'cases') loadCase();
  $('foot').textContent = can('release')
    ? 'Operator: you can triage alerts, work cases and release classes this node contained (this asks for your token again and a reason). Every action is a signed ledger record.'
    : can('triage')
      ? 'Analyst: you can triage alerts and work cases; each change is a signed ledger record. Release needs an operator.'
      : 'Auditor: read-only view; you can export a case.';
  if (!state.timer) state.timer = setInterval(() => { if (!document.hidden) load(); }, REFRESH_MS);
}

document.addEventListener('DOMContentLoaded', () => {
  if (CASES_PATH.test(window.location.pathname)) state.tab = 'cases';
  $('auth').addEventListener('submit', (ev) => {
    ev.preventDefault();
    const tok = $('token').value.trim();
    $('token').value = '';
    if (!tok) { showSignin('Paste a token first.'); return; }
    signIn(tok);
  });
  $('refresh').addEventListener('click', () => load());
  $('signout').addEventListener('click', () => signOut('Signed out.', 'user'));
  // Closing or reloading the page drops the token; record that as the session's end.
  window.addEventListener('pagehide', () => { if (SESSION.signedIn()) recordSignout(SESSION.token(), 'unload'); });
  // A page restored from the back/forward cache was signed out when it was hidden: it
  // does not resume that session (it may have been another tenant's).
  window.addEventListener('pageshow', (ev) => {
    if (!ev.persisted) return;
    SESSION.end();
    state.gen += 1;
    resetSession();
    showSignin('Signed out when this page was left. Sign in again.');
  });
  for (const t of TABS) $('tab-' + t).addEventListener('click', () => selectTab(t));
  $('triage-form').addEventListener('submit', (ev) => { ev.preventDefault(); submitTriage(); });
  $('triage-cancel').addEventListener('click', () => $('triage-dialog').close());
  $('release-form').addEventListener('submit', (ev) => { ev.preventDefault(); submitRelease(); });
  $('release-cancel').addEventListener('click', () => { clearStepUp(); $('release-dialog').close(); });
  // Escape closes a dialog without its Cancel button: clear the step-up either way.
  $('release-dialog').addEventListener('close', clearStepUp);
  $('case-new').addEventListener('click', () => openCaseDialog({}));
  $('case-form').addEventListener('submit', (ev) => { ev.preventDefault(); submitCase(); });
  $('case-cancel').addEventListener('click', () => $('case-dialog').close());
  $('case-note').addEventListener('click', () => openCaseNote('note'));
  $('case-status').addEventListener('click', () => {
    openCaseNote(state.caseShownStatus === 'closed' ? 'reopen' : 'close');
  });
  $('case-note-form').addEventListener('submit', (ev) => { ev.preventDefault(); submitCaseNote(); });
  $('case-note-cancel').addEventListener('click', () => $('case-note-dialog').close());
  $('case-export').addEventListener('click', () => exportCase());
  load();
});
