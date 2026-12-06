"""Tests for the FakeLLM test double."""

import pytest

from app.llm.base import LLMTimeoutError
from app.llm.fake import FakeLLM

MSGS = [{"role": "user", "content": "hello"}]


async def test_returns_scripted_responses_in_order():
    fake = FakeLLM(["first", "second"])
    assert await fake.complete("sys", MSGS) == "first"
    assert await fake.complete("sys", MSGS) == "second"


async def test_raises_scripted_exceptions():
    fake = FakeLLM([LLMTimeoutError("slow")])
    with pytest.raises(LLMTimeoutError):
        await fake.complete("sys", MSGS)


async def test_fails_loudly_when_out_of_responses():
    fake = FakeLLM([])
    with pytest.raises(AssertionError):
        await fake.complete("sys", MSGS)


async def test_records_calls_including_failed_ones():
    fake = FakeLLM(["ok", LLMTimeoutError("slow")])
    await fake.complete("sys-1", MSGS)
    with pytest.raises(LLMTimeoutError):
        await fake.complete("sys-2", MSGS)
    assert [system for system, _ in fake.calls] == ["sys-1", "sys-2"]


async def test_recorded_messages_are_a_snapshot():
    fake = FakeLLM(["ok"])
    history = [{"role": "user", "content": "hello"}]
    await fake.complete("sys", history)
    history.append({"role": "assistant", "content": "ok"})  # caller keeps using its list
    _, recorded = fake.calls[0]
    assert len(recorded) == 1


async def test_stream_yields_the_response_in_several_chunks():
    text = "This is a reasonably long streamed answer about a suspicious login."
    fake = FakeLLM([text])
    chunks = [chunk async for chunk in fake.stream("sys", MSGS)]
    assert len(chunks) > 1
    assert "".join(chunks) == text
    assert len(fake.calls) == 1


async def test_stream_raises_scripted_exceptions():
    fake = FakeLLM([LLMTimeoutError("slow")])
    with pytest.raises(LLMTimeoutError):
        async for _ in fake.stream("sys", MSGS):
            pass
