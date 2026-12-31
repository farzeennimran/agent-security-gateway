"""Metrics for Prometheus and traces for Jaeger. Neither ever includes message text."""

import os
import time
from contextlib import contextmanager

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from prometheus_client import Counter, Histogram

REQUESTS = Counter("gateway_requests_total", "Requests by route and HTTP status", ["route", "status"])
BLOCKS = Counter("gateway_guardrail_blocks_total", "Content stopped by a guardrail", ["stage", "rail"])
TOOL_DECISIONS = Counter("gateway_tool_decisions_total", "Policy decisions on tool calls", ["tool", "effect", "rule"])
TOKENS = Counter("gateway_tokens_total", "Tokens used", ["model", "direction"])
COST = Counter("gateway_llm_cost_usd_total", "Model cost at list price, as reported by LiteLLM", ["model"])
STAGE_SECONDS = Histogram(
    "gateway_stage_seconds", "Time spent in each stage", ["stage"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60),
)  # fmt: skip

_tracer = trace.get_tracer("gateway")


def setup_tracing() -> None:
    if os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT"):
        provider = TracerProvider(resource=Resource.create({"service.name": "gateway"}))
        provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
        trace.set_tracer_provider(provider)


@contextmanager
def stage(name: str, **attributes: str | int | bool):
    """Times one step and records it as both a metric and a trace span."""
    started = time.perf_counter()
    with _tracer.start_as_current_span(name, attributes=attributes, record_exception=False) as span:
        try:
            yield span
        finally:
            STAGE_SECONDS.labels(name).observe(time.perf_counter() - started)
