"""Anthropic SDK boundary with a deadline and provider-independent failures."""

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx2 as httpx
from anthropic import (
    APIConnectionError,
    APIStatusError,
    APITimeoutError,
    AsyncAnthropic,
    AuthenticationError,
    PermissionDeniedError,
    RateLimitError,
)

from app.config import settings
from app.llm.base import (
    LLMError,
    LLMOutputTruncatedError,
    LLMRateLimitError,
    LLMRefusalError,
    LLMTimeoutError,
    Message,
)
from app.request_context import set_log_field

logger = logging.getLogger(__name__)


def _record_request_id(request_id: str | None) -> None:
    if request_id is not None:
        set_log_field("provider_request_id", request_id)


def _check_stop_reason(stop_reason: str | None) -> None:
    if stop_reason == "refusal":
        raise LLMRefusalError("Model refused the request") from None
    if stop_reason == "max_tokens":
        raise LLMOutputTruncatedError("Model output was truncated") from None


class AnthropicLLM:
    def __init__(
        self,
        client: AsyncAnthropic,
        *,
        model: str,
        max_tokens: int,
        effort: str,
        deadline_seconds: float,
    ):
        self.client = client
        self.model = model
        self.max_tokens = max_tokens
        self.effort = effort
        self.deadline_seconds = deadline_seconds

    @classmethod
    def from_settings(cls, http_client: httpx.AsyncClient | None = None) -> "AnthropicLLM":
        client = AsyncAnthropic(
            api_key=settings.anthropic_api_key or None,
            timeout=settings.llm_timeout_seconds,
            max_retries=settings.llm_max_retries,
            http_client=http_client,
        )
        return cls(
            client,
            model=settings.model,
            max_tokens=settings.max_output_tokens,
            effort=settings.llm_effort,
            deadline_seconds=settings.llm_deadline_seconds,
        )

    async def aclose(self) -> None:
        await self.client.close()

    @asynccontextmanager
    async def _request_scope(self) -> AsyncIterator[None]:
        try:
            async with asyncio.timeout(self.deadline_seconds):
                yield
        except APITimeoutError:
            raise LLMTimeoutError("Model request timed out") from None
        except RateLimitError as error:
            _record_request_id(error.request_id)
            raise LLMRateLimitError("Model rate limit exceeded") from None
        except (AuthenticationError, PermissionDeniedError) as error:
            _record_request_id(error.request_id)
            logger.error(
                "Anthropic server misconfiguration: %s status=%s",
                type(error).__name__,
                error.status_code,
            )
            raise LLMError("Model provider request failed") from None
        except APIStatusError as error:
            _record_request_id(error.request_id)
            raise LLMError("Model provider request failed") from None
        except APIConnectionError:
            raise LLMError("Model provider request failed") from None
        except TimeoutError:
            raise LLMTimeoutError("Model request timed out") from None

    async def complete(self, system: str, messages: list[Message]) -> str:
        async with self._request_scope():
            response = await self.client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                system=system,
                messages=messages,
                output_config={"effort": self.effort},
            )
            _record_request_id(response._request_id)
            _check_stop_reason(response.stop_reason)
            return "".join(block.text for block in response.content if block.type == "text")

    async def stream(self, system: str, messages: list[Message]) -> AsyncIterator[str]:
        async with self._request_scope():
            async with self.client.messages.stream(
                model=self.model,
                max_tokens=self.max_tokens,
                system=system,
                messages=messages,
                output_config={"effort": self.effort},
            ) as stream:
                _record_request_id(stream.request_id)
                async for text in stream.text_stream:
                    yield text
                response = await stream.get_final_message()
                _check_stop_reason(response.stop_reason)
