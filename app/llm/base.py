"""Provider-independent interface to the language model.

Application code depends on the LLMClient Protocol, never on a provider SDK directly. This keeps
tests deterministic and offline (they use FakeLLM), allows swapping providers, and gives timeouts,
retries and error translation a single home.
"""

from collections.abc import AsyncIterator
from typing import Literal, Protocol, TypedDict


class Message(TypedDict):
    role: Literal["user", "assistant"]
    content: str


class LLMError(Exception):
    """Base class for provider failures. Endpoints translate it into a clean HTTP error."""


class LLMTimeoutError(LLMError):
    pass


class LLMRateLimitError(LLMError):
    pass


class LLMRefusalError(LLMError):
    """The model refused to answer."""


class LLMOutputTruncatedError(LLMError):
    """Output stopped at max_tokens; treat it as invalid output, not a provider failure."""


class LLMClient(Protocol):
    async def complete(self, system: str, messages: list[Message]) -> str:
        """Return the model's full text reply."""
        ...

    def stream(self, system: str, messages: list[Message]) -> AsyncIterator[str]:
        """Yield the model's reply in text chunks as they arrive."""
        ...
