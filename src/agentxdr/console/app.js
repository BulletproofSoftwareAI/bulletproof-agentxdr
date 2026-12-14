// AgentXDR analyst console: read-only, token-gated, built on the node's public
// read APIs (/health, /v1/stats, /v1/alerts, /v1/feed, /v1/catalog,
// /v1/ledger/verify). Its only writes are POST /v1/console/signin and
// /v1/console/signout, which record who used the console and why it ended. Every value shown is caller- or ledger-supplied, so the
// DOM is built with textContent only, never an HTML-parsing sink (the tests
// enforce this).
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
const SEVERITIES = ['high', 'medium', 'low'];
const RANK = { low: 0, medium: 1, high: 2 };

const state = { sevFilter: 'all', trace: null, tab: 'alerts', data: null, timer: null, gen: 0 };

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
    throw new AuthError('This token lacks the auditor or operator role.');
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
  state.data = null;
  showSignin(message);
}

function idleSignOut(tok) {
  recordSignout(tok, 'idle');
  state.gen += 1;
  state.data = null;
  showSignin('Signed out after a period without activity. Sign in again.');
}

async function signIn(tok) {
  SESSION.hold(tok);
  try {
    const me = await api('/v1/console/signin', 'POST');
    SESSION.start(me.idle_timeout_s);
  } catch (err) {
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
                          pill(`${c.judge_unparseable || 0} unparseable`, c.judge_unparseable ? 'sev-medium' : '')] : [],
         judge.enabled ? `model: ${judge.model}` : 'tier 3 disabled (no AGENTXDR_JUDGE_URL)'),
    tile('Alert delivery', c.alerts_delivered || 0,
         [pill(`${c.alerts_failed || 0} failed`, c.alerts_failed ? 'bad' : ''), pill(`${c.alerts_dropped || 0} dropped`, c.alerts_dropped ? 'bad' : '')],
         'webhook deliveries (0 when no webhook is set)'),
    tile('Graph', d.stats.graph === 'MemgraphGraph' ? 'Memgraph' : 'in-memory', [], 'session and delegation correlation'),
  );
}

function renderAlerts(d) {
  const bar = $('sev-filter');
  bar.replaceChildren(el('span', 'label', 'Severity'));
  for (const s of ['all', ...SEVERITIES]) {
    const n = s === 'all' ? d.alerts.length : d.alerts.filter((a) => sev(a.severity) === s).length;
    const b = el('button', 'chip', `${s} (${n})`);
    b.type = 'button';
    b.setAttribute('aria-pressed', String(state.sevFilter === s));
    b.addEventListener('click', () => { state.sevFilter = s; renderAlerts(state.data); });
    bar.append(b);
  }
  const rows = $('alert-rows');
  rows.replaceChildren();
  const shown = d.alerts.filter((a) => state.sevFilter === 'all' || sev(a.severity) === state.sevFilter)
    .sort((a, b) => (RANK[b.severity] ?? 0) - (RANK[a.severity] ?? 0) || b.seq - a.seq);
  if (!shown.length) {
    const td = el('td', 'empty', d.alerts.length ? 'No alerts at this severity.' : 'No alerts yet. Detections at or above the threshold appear here.');
    td.colSpan = 6;
    const tr = el('tr');
    tr.append(td);
    rows.append(tr);
    return;
  }
  for (const a of shown) {
    const tr = el('tr', 'clickable');
    tr.tabIndex = 0;
    tr.title = 'Open this session';
    const sig = el('td');
    for (const s of a.signals || []) sig.append(el('code', null, s), document.createTextNode(' '));
    tr.append(el('td', null, shortTime(a.ts)), el('td'), sig, el('td', null, a.agent_id || '—'),
              el('td', 'mono', a.trace_id || '—'), el('td', 'muted', a.mode));
    tr.children[1].append(sevPill(a.severity));
    const open = () => openSession(a.trace_id);
    tr.addEventListener('click', open);
    tr.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') open(); });
    rows.append(tr);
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
  if (!state.trace || !d.sessions.some((s) => s.trace === state.trace)) state.trace = d.sessions.length ? d.sessions[0].trace : null;
  for (const s of d.sessions) {
    const item = el('div', 'sitem');
    item.tabIndex = 0;
    item.setAttribute('aria-current', String(s.trace === state.trace));
    const t = el('div', 't');
    t.append(el('span', 'mono', s.trace), s.maxRank >= 0 ? sevPill(SEVERITIES[2 - s.maxRank]) : pill('clean', 'ok'));
    item.append(t, el('div', 's', `${s.steps.length} step${s.steps.length === 1 ? '' : 's'} · ${[...s.agents].join(', ') || 'unknown agent'} · ${shortTime(s.lastTs)}`));
    const pick = () => { state.trace = s.trace; renderSessions(state.data); };
    item.addEventListener('click', pick);
    item.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') pick(); });
    list.append(item);
  }
  const head = $('session-head');
  const tl = $('timeline');
  tl.replaceChildren();
  const sess = d.sessions.find((s) => s.trace === state.trace);
  if (!sess) { head.replaceChildren(el('span', 'label', 'Timeline')); return; }
  const nDet = sess.steps.reduce((n, s) => n + s.detections.length, 0);
  head.replaceChildren(el('span', 'label', 'Session'), el('code', null, sess.trace),
                       pill(`${sess.steps.length} step${sess.steps.length === 1 ? '' : 's'}`), nDet ? pill(`${nDet} detection${nDet === 1 ? '' : 's'}`, 'sev-medium') : pill('no detections', 'ok'));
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

function selectTab(name) {
  state.tab = name;
  for (const t of ['alerts', 'sessions', 'catalog']) {
    $('tab-' + t).setAttribute('aria-selected', String(t === name));
    $('view-' + t).hidden = t !== name;
  }
}

function openSession(trace) {
  if (!trace) return;
  state.trace = trace;
  renderSessions(state.data);
  selectTab('sessions');
}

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
    const [health, stats, alerts, feed, catalog, verify] = await Promise.all([
      KIT.send('GET', '/health').then((r) => r.json()),
      api('/v1/stats'), api(`/v1/alerts?limit=${ALERT_LIMIT}`), api(`/v1/feed?limit=${FEED_LIMIT}`),
      api('/v1/catalog'), api('/v1/ledger/verify'),
    ]);
    const cat = new Map((catalog.detections || []).map((e) => [e.id, e]));
    fresh = { health, stats, verify, alerts: alerts.alerts || [], sessions: buildSessions(feed.events || []),
                   catalog: cat, catalogVersion: catalog.version };
  } catch (err) {
    if (gen !== state.gen) return;
    if (err instanceof AuthError) { SESSION.end(); showSignin(err.message); return; }
    $('updated').textContent = 'refresh failed: ' + err.message;
    if (!state.data) {
      // Signed in but the first load failed: end the session and record why.
      recordSignout(SESSION.token(), 'error');
      SESSION.end();
      showSignin('Could not reach the node: ' + err.message);
    }
    return;
  }
  if (gen !== state.gen) return;
  state.data = fresh;
  $('auth-err').textContent = '';
  $('signin').hidden = true;
  $('app').hidden = false;
  const d = state.data;
  renderHeader(d);
  renderTiles(d);
  renderAlerts(d);
  renderSessions(d);
  renderCatalog(d);
  $('foot').textContent = 'Read-only view. Detections are recorded in shadow mode; nothing here acts on an agent.';
  if (!state.timer) state.timer = setInterval(() => { if (!document.hidden) load(); }, REFRESH_MS);
}

document.addEventListener('DOMContentLoaded', () => {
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
  for (const t of ['alerts', 'sessions', 'catalog']) $('tab-' + t).addEventListener('click', () => selectTab(t));
  load();
});
