"""Normalizer: raw telemetry -> the canonical agent-event.

Standalone: a pure library (map a dict, get an AgentEvent).
Integrated: fed by the collector from the event-router feed and OTel spans.
"""

from .schema import from_broker_record, from_otel_span, from_router_event, from_routing_row, is_foreign_row  # noqa: F401
