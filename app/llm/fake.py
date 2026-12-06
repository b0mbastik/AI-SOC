"""Scripted, offline LLMClient for tests."""

from collections import deque
from collections.abc import AsyncIterator

from app.llm.base import Message


class FakeLLM:
    """Returns (or raises) a queue of scripted responses, one per call, and records every call."""

    def __init__(self, responses: list[str | Exception]):
        self.responses = deque(responses)
        self.calls: list[tuple[str, list[Message]]] = []

    async def complete(self, system: str, messages: list[Message]) -> str:
        self.calls.append((system, snapshot := [message.copy() for message in messages]))
        if not self.responses:
            raise AssertionError(
                f"FakeLLM ran out of scripted responses after {len(self.calls)} calls. Last call: {system}, {snapshot}"
            )
        response = self.responses.popleft()
        if isinstance(response, Exception):
            raise response
        return response

    async def stream(self, system: str, messages: list[Message]) -> AsyncIterator[str]:
        reply = await self.complete(system, messages)
        for chunk in range(0, len(reply), 8):
            yield reply[chunk : chunk + 8]
