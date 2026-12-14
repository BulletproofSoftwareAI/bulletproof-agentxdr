// Behaviour test for the shared console kit (kit.js), run by tests/test_console_kit.py under Node.
// It loads kit.js into a sandbox with a fake window, a fake clock and a recording fetch, so no
// browser is needed. Prints "ok <n>" on success; exits 1 with the failing check otherwise.
"use strict";
const fs = require("fs");
const vm = require("vm");

const kitPath = process.argv[2];
let now = 1_000_000;
let timers = [];
const listeners = {};
const fetches = [];

function makeWindow() {
  return {
    location: { origin: "http://node.local:8440" },
    addEventListener(ev, fn) { (listeners[ev] = listeners[ev] || []).push(fn); },
    removeEventListener(ev, fn) { listeners[ev] = (listeners[ev] || []).filter((f) => f !== fn); },
  };
}
function fire(ev) { (listeners[ev] || []).slice().forEach((fn) => fn({ type: ev })); }
function advance(ms, runTimers = true) {
  const end = now + ms;
  if (!runTimers) { now = end; return; }
  for (;;) {
    const due = timers.filter((t) => t.next <= end).sort((a, b) => a.next - b.next)[0];
    if (!due) break;
    now = due.next; due.next += due.every; due.fn();
  }
  now = end;
}
function load() {
  timers = []; for (const k of Object.keys(listeners)) delete listeners[k];
  const window = makeWindow();
  const FakeDate = class extends Date { static now() { return now; } };
  const ctx = {
    window, URL, URLSearchParams, TypeError, Error, Number, Math, String, Object,
    Date: FakeDate,
    setInterval(fn, every) { const t = { fn, every, next: now + every }; timers.push(t); return t; },
    clearInterval(t) { timers = timers.filter((x) => x !== t); },
    fetch: async (url, opts) => { fetches.push({ url, opts }); return { status: 200 }; },
  };
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(kitPath, "utf8"), ctx);
  return ctx.window.BulletproofConsoleKit;
}

let n = 0;
function check(cond, what) { n += 1; if (!cond) { console.error("FAIL: " + what); process.exit(1); } }

(async () => {
  // 1. Idle limit passes with no input: onIdle once, token forgotten, listeners removed.
  let K = load(); let idled = [];
  let s = K.createSession({ onIdle: (t) => idled.push(t) });
  s.hold("tok-1"); s.start(60);
  check(s.token() === "tok-1", "token held after start");
  advance(59_000); check(idled.length === 0, "not idle before the limit");
  advance(20_000); check(idled.length === 1 && idled[0] === "tok-1", "onIdle fired once with the token");
  check(s.token() === null && !s.signedIn(), "token forgotten on idle");
  check((listeners.pointerdown || []).length === 0 && timers.length === 0, "listeners and timer removed");

  // 2. Input before the limit extends the session.
  K = load(); idled = [];
  s = K.createSession({ onIdle: (t) => idled.push(t) });
  s.hold("tok-2"); s.start(60);
  advance(50_000); fire("keydown"); advance(50_000);
  check(idled.length === 0 && s.token() === "tok-2", "input resets the idle clock");
  advance(30_000); check(idled.length === 1, "idle after input stops");

  // 3. Sleep or a frozen tab: the clock jumps past the limit with no timer run; the first input
  //    ends the session instead of reviving it.
  K = load(); idled = [];
  s = K.createSession({ onIdle: (t) => idled.push(t) });
  s.hold("tok-3"); s.start(60);
  advance(3_600_000, false); fire("pointerdown");
  check(idled.length === 1 && s.token() === null, "input after the limit ends the session");

  // 4. Waking the page (visibilitychange, pageshow, focus) checks at once.
  for (const ev of ["visibilitychange", "pageshow", "focus"]) {
    K = load(); idled = [];
    s = K.createSession({ onIdle: (t) => idled.push(t) });
    s.hold("tok-4"); s.start(60);
    advance(120_000, false); fire(ev);
    check(idled.length === 1, "wake event " + ev + " ends an expired session");
  }

  // 5. A limit of exactly 0 turns idle sign-out off; a missing or garbled one uses the default.
  K = load(); idled = [];
  s = K.createSession({ onIdle: (t) => idled.push(t) });
  s.hold("tok-5"); s.start(0); advance(86_400_000);
  check(idled.length === 0 && s.token() === "tok-5", "0 turns idle sign-out off");
  for (const bad of [undefined, null, "x", -5, NaN]) {
    K = load(); idled = [];
    s = K.createSession({ onIdle: (t) => idled.push(t) });
    s.hold("tok-6"); s.start(bad);
    advance(899_000); check(idled.length === 0, "default limit not reached for " + String(bad));
    advance(30_000); check(idled.length === 1, "default limit applies for " + String(bad));
  }

  // 6. Polling does not count as activity: a request is not input.
  K = load(); idled = [];
  s = K.createSession({ onIdle: (t) => idled.push(t) });
  s.hold("tok-7"); s.start(60);
  for (let i = 0; i < 10; i++) { await K.send("GET", "/v1/feed", { token: s.token() }); advance(10_000); }
  check(idled.length === 1, "requests do not keep the session alive");

  // 7. send(): header-only token, no ambient credentials, same origin only.
  K = load(); fetches.length = 0;
  await K.send("POST", "/v1/freeze", { token: "tok-8", body: { a: 1 }, query: { x: "1" } });
  const f = fetches[0];
  check(f.url === "/v1/freeze?x=1", "query appended");
  check(f.opts.headers.Authorization === "Bearer tok-8", "token in the Authorization header");
  check(f.opts.credentials === "omit" && f.opts.redirect === "error" && f.opts.cache === "no-store", "fetch options");
  check(f.opts.body === '{"a":1}' && f.opts.headers["Content-Type"] === "application/json", "JSON body");
  await K.send("GET", "/health");
  check(!("Authorization" in fetches[1].opts.headers), "no token, no Authorization header");
  for (const bad of ["//evil.example/x", "/\\evil.example/x", "http://evil.example/", "v1/x", "", null]) {
    let threw = false;
    try { await K.send("GET", bad); } catch (e) { threw = e instanceof TypeError; }
    check(threw, "refuses non-same-origin path " + JSON.stringify(bad));
  }
  check(fetches.length === 2, "refused paths are never fetched");

  // 8. Escaping covers the five HTML-significant characters.
  check(K.esc(`<a href="x">'&'</a>`) === "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;", "esc");
  check(K.esc(null) === "" && K.esc(undefined) === "", "esc of nothing");

  // 9. The namespace is frozen.
  check(Object.isFrozen(K), "kit namespace frozen");
  console.log("ok " + n);
})();
