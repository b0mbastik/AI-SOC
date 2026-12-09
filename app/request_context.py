"""The middleware creates the log context dict per request.

Child tasks copy the context but share the same dict object, so fields set deep in the call
stack (provider request id, incident id, error class) become visible to the request logger.
"""

from contextvars import ContextVar

log_context: ContextVar[dict[str, str] | None] = ContextVar("log_context", default=None)


def start_log_context() -> dict[str, str]:
    context: dict[str, str] = {}
    log_context.set(context)
    return context


def set_log_field(key: str, value: str) -> None:
    context = log_context.get()
    if context is not None:
        context[key] = value
