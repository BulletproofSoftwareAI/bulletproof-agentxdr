/* Bulletproof console kit, version 1.
 *
 * The security-critical parts shared by the Authz Broker and AgentXDR consoles: where the API token
 * lives, idle sign-out, how a request is sent, and HTML escaping. This file is copied byte for byte
 * into each product (source of truth: bulletproof-authz-broker, src/aab/console/kit.js); a test in each
 * repo pins its SHA-256, so a copy edited on one side fails that repo's tests. Change it in the broker
 * first, then copy it and update both pins.
 *
 * Rules it keeps:
 * - The token is held in one variable inside this closure: never in localStorage, sessionStorage, a
 *   cookie or the URL. Reloading the page signs you out.
 * - Requests send the token only in the Authorization header, never ambient credentials
 *   (credentials "omit"), never follow a redirect, and are never cached.
 * - Only a person's own input (pointer, key, wheel, touch) counts as activity. Background polling
 *   does not keep an idle session alive.
 */
(() => {
"use strict";

const VERSION = "1";
const ACTIVITY = ["pointerdown", "keydown", "wheel", "touchstart"];
const CHECK_EVERY_MS = 15000;

const ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ESCAPES[c]);

class NetworkError extends Error {
  constructor() { super("network"); this.kind = "network"; }
}

/* One signed-in session. onIdle(token) is called once when the idle limit passes; the session has
 * already forgotten the token by then, and the token is handed over only so the console can record
 * the sign-out at the node. */
function createSession({ onIdle } = {}) {
  let token = null;
  let idleMs = 0;
  let last = 0;
  let timer = null;
  const touch = () => { last = Date.now(); };
  const stopWatching = () => {
    if (timer !== null) { clearInterval(timer); timer = null; }
    ACTIVITY.forEach((ev) => window.removeEventListener(ev, touch, true));
  };
  const end = () => { token = null; stopWatching(); };
  const check = () => {
    if (token === null || idleMs <= 0 || Date.now() - last < idleMs) return;
    const was = token;
    end();
    if (onIdle) onIdle(was);
  };
  return Object.freeze({
    token: () => token,
    signedIn: () => token !== null,
    /* Hold the token while the node is asked who it belongs to; no idle clock yet. */
    hold(t) { stopWatching(); token = t || null; },
    /* Start the idle clock (seconds from the node; 0 or less turns idle sign-out off). */
    start(idleSeconds) {
      stopWatching();
      idleMs = Math.max(0, Number(idleSeconds) || 0) * 1000;
      touch();
      if (token !== null && idleMs > 0) {
        ACTIVITY.forEach((ev) => window.addEventListener(ev, touch, { capture: true, passive: true }));
        timer = setInterval(check, CHECK_EVERY_MS);
      }
    },
    end,
    remainingMs: () => (token === null || idleMs <= 0 ? null : Math.max(0, idleMs - (Date.now() - last)))
  });
}

/* Send one request to this node. Returns the Response for any HTTP status; throws NetworkError only
 * when the node cannot be reached. token may be null (public routes such as /health). */
async function send(method, path, { token = null, query = null, body, accept = "application/json", keepalive = false } = {}) {
  if (typeof path !== "string" || !path.startsWith("/") || path.startsWith("//")) throw new TypeError("same-origin path only");
  const url = path + (query ? "?" + new URLSearchParams(query).toString() : "");
  const headers = { Accept: accept };
  if (token) headers.Authorization = "Bearer " + token;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  try {
    return await fetch(url, {
      method, headers, body: body !== undefined ? JSON.stringify(body) : undefined,
      cache: "no-store", credentials: "omit", redirect: "error", referrerPolicy: "no-referrer", keepalive
    });
  } catch (_e) {
    throw new NetworkError();
  }
}

window.BulletproofConsoleKit = Object.freeze({ VERSION, esc, createSession, send, NetworkError });
})();
