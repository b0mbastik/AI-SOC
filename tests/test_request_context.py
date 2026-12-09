"""Request log fields share a dict across child tasks and stay isolated across requests."""

import asyncio

import pytest

from app.request_context import log_context, set_log_field, start_log_context


@pytest.fixture(autouse=True)
def isolated_context():
    token = log_context.set(None)
    yield
    log_context.reset(token)


def test_setting_field_without_context_is_a_noop():
    assert log_context.get() is None
    set_log_field("incident_id", "incident-1")
    assert log_context.get() is None


def test_start_creates_a_fresh_context_and_fields_can_be_updated():
    first = start_log_context()
    assert first == {}
    assert log_context.get() is first
    set_log_field("incident_id", "incident-1")
    assert first == {"incident_id": "incident-1"}
    set_log_field("incident_id", "incident-2")
    assert first == {"incident_id": "incident-2"}
    second = start_log_context()
    assert second == {}
    assert second is not first
    assert log_context.get() is second
    assert first == {"incident_id": "incident-2"}


async def test_child_task_fields_are_visible_to_parent():
    context = start_log_context()

    async def child():
        assert log_context.get() is context
        set_log_field("provider_request_id", "request-1")

    await asyncio.create_task(child())
    assert context == {"provider_request_id": "request-1"}


async def test_separate_request_contexts_are_isolated():
    parent = start_log_context()

    async def request(incident_id):
        context = start_log_context()
        set_log_field("incident_id", incident_id)
        await asyncio.sleep(0)
        assert log_context.get() is context
        assert context == {"incident_id": incident_id}
        return context

    first, second = await asyncio.gather(request("incident-1"), request("incident-2"))
    assert first is not second
    assert log_context.get() is parent
    assert parent == {}
