"""Alerting: detections at or above a severity threshold become alerts.

Every alert is a signed ``alert`` record in the ledger (readable at
``GET /v1/alerts``). When ``AGENTXDR_ALERT_WEBHOOK`` is set, each alert is also
POSTed in the suite's event-router wire shape (category ``security``, type
``agentxdr.alert``) from a bounded background queue: best effort, never blocking
ingest; a full queue or a failed POST is counted, not retried forever.
"""

from __future__ import annotations

import hashlib
import json
import queue
import threading
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any, Optional

import httpx

RANK = {"low": 0, "medium": 1, "high": 2}


class Alerter:
    def __init__(self, threshold: str = "high", webhook: Optional[str] = None,
                 token: Optional[str] = None, max_queue: int = 1000,
                 client: Optional[httpx.Client] = None):
        if threshold not in RANK:
            raise ValueError(f"alert threshold must be one of {sorted(RANK)}")
        self.threshold = threshold
        self.webhook = webhook
        self.counters: dict[str, int] = defaultdict(int)
        self.delivery_ok: Optional[bool] = None  # outcome of the last webhook post (None: none yet)
        self.emitted: Optional[EmittedAlerts] = None  # the node's record of what it sent (C3.3)
        self._headers = {"Authorization": f"Bearer {token}"} if token else {}
        self._client = client or httpx.Client(timeout=5.0)
        self._q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=max_queue)
        if webhook:
            threading.Thread(target=self._worker, name="agentxdr-alerts", daemon=True).start()

    def qualifies(self, detections: list[dict[str, Any]]) -> list[dict[str, Any]]:
        floor = RANK[self.threshold]
        return [d for d in detections if RANK.get(d.get("severity", "low"), 0) >= floor]

    def build(self, *, record_id: str, trace_id: str, agent_id: str, mode: str,
              detections: list[dict[str, Any]], tenant: Optional[str] = None) -> dict[str, Any]:
        alert = {"record_id": record_id, "trace_id": trace_id, "agent_id": agent_id,
                 "mode": mode, "signals": sorted({d["signal"] for d in detections}),
                 "severity": max((d["severity"] for d in detections), key=lambda s: RANK[s]),
                 "detections": detections}
        # C3.3: a business unit's alert names its tenant, so the webhook and SIEM can route
        # it; the default tenant's alerts keep their single-tenant shape.
        if tenant is not None:
            alert["tenant"] = tenant
        return alert

    def emit(self, alert: dict[str, Any]) -> None:
        self.counters["alerts"] += 1
        if not self.webhook:
            return
        if self.emitted is not None:  # sent out: it may come back on the event-router feed
            self.emitted.add(alert)
        try:
            self._q.put_nowait(alert)
        except queue.Full:
            self.counters["alerts_dropped"] += 1

    def _worker(self) -> None:
        while True:
            alert = self._q.get()
            event = {
                "category": "security", "type": "agentxdr.alert", "source": "agentxdr",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "correlation_id": alert["trace_id"], "payload": alert,
            }
            try:
                self._client.post(self.webhook, json=event, headers=self._headers).raise_for_status()
                self.counters["alerts_delivered"] += 1
                self.delivery_ok = True
            except Exception:  # noqa: BLE001 - best effort
                self.counters["alerts_failed"] += 1
                self.delivery_ok = False
            finally:
                self._q.task_done()

    def drain(self, timeout_s: float = 5.0) -> None:
        """Wait for queued webhook posts (tests, shutdown)."""
        done = threading.Event()

        def _join() -> None:
            self._q.join()
            done.set()

        threading.Thread(target=_join, daemon=True).start()
        done.wait(timeout_s)


class EmittedAlerts:
    """Digests of the alerts this node emitted, every tenant's (C3.3), so the event-router
    feed can tell this node's own alert relayed back (its webhook pointed at that router)
    from a step. Only an exact copy of an emitted alert matches: a row that merely claims
    the type ``agentxdr.alert`` is a step like any other. Bounded; thread-safe."""

    def __init__(self, maxlen: int = 100_000):
        self._order: deque[str] = deque()
        self._set: set[str] = set()
        self._max = maxlen
        self._lock = threading.Lock()

    @staticmethod
    def digest(alert: Any) -> str:
        return hashlib.sha256(json.dumps(alert, sort_keys=True, separators=(",", ":"),
                                         ensure_ascii=False).encode()).hexdigest()

    def add(self, alert: dict[str, Any]) -> None:
        d = self.digest(alert)
        with self._lock:
            if d in self._set:
                return
            self._set.add(d)
            self._order.append(d)
            while len(self._order) > self._max:
                self._set.discard(self._order.popleft())

    def relayed(self, row: dict[str, Any]) -> bool:
        """True when a routing-log row's payload is exactly an alert this node emitted."""
        raw = row.get("payload_json")
        if not isinstance(raw, str):
            return False
        try:
            payload = json.loads(raw)
        except ValueError:
            return False
        if not isinstance(payload, dict):
            return False
        d = self.digest(payload)
        with self._lock:
            return d in self._set
