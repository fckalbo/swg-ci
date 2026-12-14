"""OpenTelemetry tracing bootstrap for the FastAPI app (OTLP gRPC export)."""

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

from . import config

tracing_tracer = None


def init_tracing(app):
    """Initialize OpenTelemetry tracing and instrument FastAPI; fail-open on setup issues.

    Args:
        app: FastAPI application instance to instrument when tracing is enabled.

    Returns:
        None.

    Side effects:
        Sets module-global ``tracing_tracer``; may print status to stdout; registers OTLP exporter.

    Raises:
        None (setup errors are logged/printed and tracing is disabled).
    """
    global tracing_tracer
    if not config.TRACING_ENABLED:
        print("ℹ️ Tracing disabled")
        return
    try:
        resource = Resource.create({"service.name": config.OTEL_SERVICE_NAME})
        provider = TracerProvider(resource=resource)
        exporter = OTLPSpanExporter(
            endpoint=config.OTEL_EXPORTER_OTLP_ENDPOINT,
            insecure=True,
        )
        provider.add_span_processor(BatchSpanProcessor(exporter))
        trace.set_tracer_provider(provider)
        tracing_tracer = trace.get_tracer(__name__)
        FastAPIInstrumentor.instrument_app(app)
        print(f"✅ OpenTelemetry tracing enabled (endpoint={config.OTEL_EXPORTER_OTLP_ENDPOINT})")
    except Exception as e:
        tracing_tracer = None
        print(f"⚠️ Tracing setup failed, continuing without tracing: {e}")


def get_tracer():
    """Return the module tracer, or None when tracing is disabled or setup failed."""
    return tracing_tracer
