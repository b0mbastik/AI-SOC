"""Incident isolation, turn locking, bounded history and LRU eviction."""

import asyncio
import weakref
from dataclasses import FrozenInstanceError
from uuid import UUID

import pytest

from app.config import settings
from app.schemas import IncidentAnalysis, SecurityAlert
from app.store import (
    IncidentBusyError,
    IncidentNotFoundError,
    IncidentStore,
    InMemoryIncidentStore,
)


@pytest.fixture
def store() -> IncidentStore:
    return InMemoryIncidentStore()


@pytest.fixture
def alert() -> SecurityAlert:
    return SecurityAlert(source="Entra ID", event="Unusual login", context={"devices": ["new"]})


@pytest.fixture
def analysis() -> IncidentAnalysis:
    return IncidentAnalysis(
        category="Authentication",
        severity="HIGH",
        summary="Suspicious login requires investigation.",
        recommended_actions=["Check MFA"],
        missing_information=["Travel status"],
    )


async def test_create_get_and_unique_uuid4_ids(store, alert, analysis):
    first_id = await store.create("alice", alert, analysis)
    second_id = await store.create("alice", alert, analysis)
    assert first_id != second_id
    for incident_id in (first_id, second_id):
        assert UUID(incident_id).version == 4
        assert UUID(incident_id).hex == incident_id
        record = await store.get("alice", incident_id)
        assert record.alert == alert
        assert record.assessments == (analysis,)
        assert record.latest == analysis
        assert record.notes == ()
    assert await store.get("alice", "missing") is None
    assert await store.get("bob", first_id) is None


async def test_records_are_detached_frozen_snapshots(store, alert, analysis):
    incident_id = await store.create("alice", alert, analysis)
    snapshot = await store.get("alice", incident_id)
    with pytest.raises(FrozenInstanceError):
        snapshot.notes = ("changed",)
    alert.context["devices"].append("input changed")
    analysis.recommended_actions.append("input changed")
    snapshot.alert.context["devices"].append("snapshot changed")
    snapshot.latest.recommended_actions.append("snapshot changed")
    stored = await store.get("alice", incident_id)
    assert stored.alert.context == {"devices": ["new"]}
    assert stored.latest.recommended_actions == ["Check MFA"]


async def test_missing_and_foreign_incidents_raise_identical_errors(store, alert, analysis):
    incident_id = await store.create("alice", alert, analysis)
    errors = []
    for analyst_id, requested_id in (("alice", "missing"), ("bob", incident_id)):
        with pytest.raises(IncidentNotFoundError) as exc:
            await store.begin_turn(analyst_id, requested_id)
        errors.append(exc.value)
    assert type(errors[0]) is type(errors[1])
    assert errors[0].args == errors[1].args


async def test_busy_turn_fails_fast_and_release_allows_another_turn(store, alert, analysis):
    incident_id = await store.create("alice", alert, analysis)
    lease = await store.begin_turn("alice", incident_id)
    assert lease.analyst_id == "alice"
    assert lease.incident_id == incident_id
    assert lease.record == await store.get("alice", incident_id)
    try:
        with pytest.raises(IncidentBusyError):
            await asyncio.wait_for(store.begin_turn("alice", incident_id), timeout=1)
    finally:
        lease.release()
    next_lease = await store.begin_turn("alice", incident_id)
    next_lease.release()


async def test_release_is_idempotent_even_when_a_new_turn_has_started(store, alert, analysis):
    incident_id = await store.create("alice", alert, analysis)
    lease = await store.begin_turn("alice", incident_id)
    lease.release()
    lease.release()
    next_lease = await store.begin_turn("alice", incident_id)
    try:
        lease.release()
        with pytest.raises(IncidentBusyError):
            await store.begin_turn("alice", incident_id)
    finally:
        next_lease.release()


async def test_commit_appends_structured_state_and_keeps_lease_held(store, alert, analysis):
    incident_id = await store.create("alice", alert, analysis)
    lease = await store.begin_turn("alice", incident_id)
    updated = IncidentAnalysis.model_validate(
        {**analysis.model_dump(), "summary": "MFA confirmed", "severity": "LOW"}
    )
    try:
        await store.commit_turn(lease, "The employee confirmed MFA.", updated)
        stored = await store.get("alice", incident_id)
        assert stored.alert == alert
        assert stored.assessments == (analysis, updated)
        assert stored.latest == updated
        assert stored.notes == ("The employee confirmed MFA.",)
        assert lease.record.assessments == (analysis,)
        assert lease.record.notes == ()
        with pytest.raises(IncidentBusyError):
            await store.begin_turn("alice", incident_id)
        updated.recommended_actions.append("input changed")
        stored.latest.recommended_actions.append("snapshot changed")
        assert (await store.get("alice", incident_id)).latest.recommended_actions == ["Check MFA"]
    finally:
        lease.release()


@pytest.mark.parametrize("limit", [0, 1, 2])
async def test_history_is_capped_oldest_first_and_keeps_alert_and_latest(
    store, alert, analysis, monkeypatch, limit
):
    incident_id = await store.create("alice", alert, analysis)
    monkeypatch.setattr(settings, "max_history_messages", limit)
    assessments = []
    for turn in range(4):
        assessment = analysis.model_copy(update={"summary": f"Assessment {turn}"})
        assessments.append(assessment)
        lease = await store.begin_turn("alice", incident_id)
        try:
            await store.commit_turn(lease, f"Note {turn}", assessment)
        finally:
            lease.release()
    stored = await store.get("alice", incident_id)
    assert stored.notes == tuple(f"Note {turn}" for turn in range(4 - limit, 4))
    assert stored.assessments == tuple(assessments[-max(1, limit) :])
    assert stored.latest == assessments[-1]
    assert stored.alert == alert


@pytest.mark.parametrize("operation", ["begin", "commit", "get"])
async def test_lru_recency_is_updated_by_turns_but_not_get(
    store, alert, analysis, monkeypatch, operation
):
    monkeypatch.setattr(settings, "max_incidents_per_analyst", 2)
    oldest = await store.create("alice", alert, analysis)
    other = await store.create("alice", alert, analysis)
    if operation == "get":
        await store.get("alice", oldest)
    else:
        lease = await store.begin_turn("alice", oldest)
        try:
            if operation == "commit":
                # Make the other record newer, so only the commit can refresh the oldest.
                other_lease = await store.begin_turn("alice", other)
                other_lease.release()
                await store.commit_turn(lease, "Follow-up", analysis)
        finally:
            lease.release()
    newest = await store.create("alice", alert, analysis)
    survivor, evicted = (other, oldest) if operation == "get" else (oldest, other)
    assert await store.get("alice", survivor) is not None
    assert await store.get("alice", evicted) is None
    assert await store.get("alice", newest) is not None
    with pytest.raises(IncidentNotFoundError):
        await store.begin_turn("alice", evicted)


async def test_busy_record_is_skipped_when_evicting(store, alert, analysis, monkeypatch):
    monkeypatch.setattr(settings, "max_incidents_per_analyst", 2)
    busy_id = await store.create("alice", alert, analysis)
    lease = await store.begin_turn("alice", busy_id)
    idle_id = await store.create("alice", alert, analysis)
    try:
        newest = await store.create("alice", alert, analysis)
        assert await store.get("alice", busy_id) is not None
        assert await store.get("alice", idle_id) is None
        assert await store.get("alice", newest) is not None
        await store.commit_turn(lease, "Still present", analysis)
    finally:
        lease.release()


async def test_all_busy_allows_overrun_and_later_create_restores_cap(
    store, alert, analysis, monkeypatch
):
    monkeypatch.setattr(settings, "max_incidents_per_analyst", 1)
    busy_id = await store.create("alice", alert, analysis)
    lease = await store.begin_turn("alice", busy_id)
    try:
        overrun_id = await store.create("alice", alert, analysis)
        assert await store.get("alice", busy_id) is not None
        assert await store.get("alice", overrun_id) is not None
    finally:
        lease.release()
    newest = await store.create("alice", alert, analysis)
    assert await store.get("alice", busy_id) is None
    assert await store.get("alice", overrun_id) is None
    assert await store.get("alice", newest) is not None


async def test_incident_cap_is_read_at_create_time_and_is_per_analyst(
    store, alert, analysis, monkeypatch
):
    monkeypatch.setattr(settings, "max_incidents_per_analyst", 2)
    alice_first = await store.create("alice", alert, analysis)
    alice_second = await store.create("alice", alert, analysis)
    bob_id = await store.create("bob", alert, analysis)
    monkeypatch.setattr(settings, "max_incidents_per_analyst", 1)
    alice_newest = await store.create("alice", alert, analysis)
    assert await store.get("alice", alice_first) is None
    assert await store.get("alice", alice_second) is None
    assert await store.get("alice", alice_newest) is not None
    assert await store.get("bob", bob_id) is not None


async def test_delete_and_delete_all_are_idempotent_and_scoped(store, alert, analysis):
    first = await store.create("alice", alert, analysis)
    second = await store.create("alice", alert, analysis)
    bob_id = await store.create("bob", alert, analysis)
    await store.delete("bob", first)
    await store.delete("unknown", first)
    assert await store.get("alice", first) is not None
    await store.delete("alice", first)
    await store.delete("alice", first)
    assert await store.get("alice", first) is None
    assert await store.get("alice", second) is not None
    await store.delete_all("unknown")
    await store.delete_all("alice")
    await store.delete_all("alice")
    assert await store.get("alice", second) is None
    assert await store.get("bob", bob_id) is not None


@pytest.mark.parametrize("delete_all", [False, True])
async def test_commit_after_delete_does_not_resurrect_record(store, alert, analysis, delete_all):
    incident_id = await store.create("alice", alert, analysis)
    lease = await store.begin_turn("alice", incident_id)
    if delete_all:
        await store.delete_all("alice")
    else:
        await store.delete("alice", incident_id)
    try:
        with pytest.raises(IncidentNotFoundError):
            await store.commit_turn(lease, "Do not resurrect", analysis)
        assert await store.get("alice", incident_id) is None
        with pytest.raises(IncidentNotFoundError):
            await store.begin_turn("alice", incident_id)
    finally:
        lease.release()
        lease.release()


async def test_different_keys_hold_leases_at_the_same_time(store, alert, analysis):
    first = await store.create("alice", alert, analysis)
    second = await store.create("alice", alert, analysis)
    foreign = await store.create("bob", alert, analysis)
    leases = await asyncio.wait_for(
        asyncio.gather(
            store.begin_turn("alice", first),
            store.begin_turn("alice", second),
            store.begin_turn("bob", foreign),
        ),
        timeout=1,
    )
    try:
        for lease in leases:
            await store.commit_turn(lease, "Independent turn", analysis)
            with pytest.raises(IncidentBusyError):
                await store.begin_turn(lease.analyst_id, lease.incident_id)
    finally:
        for lease in leases:
            lease.release()


async def test_same_incident_id_is_scoped_by_analyst(store, alert, analysis, monkeypatch):
    monkeypatch.setattr("app.store.uuid4", lambda: UUID(int=1))
    alice_id = await store.create("alice", alert, analysis)
    bob_id = await store.create("bob", alert, analysis)
    assert alice_id == bob_id
    alice_lease = await store.begin_turn("alice", alice_id)
    bob_lease = await store.begin_turn("bob", bob_id)
    try:
        await store.commit_turn(alice_lease, "Alice's note", analysis)
        assert (await store.get("bob", bob_id)).notes == ()
        await store.delete("alice", alice_id)
        await store.commit_turn(bob_lease, "Bob's note", analysis)
        assert (await store.get("bob", bob_id)).notes == ("Bob's note",)
        with pytest.raises(IncidentNotFoundError):
            await store.commit_turn(alice_lease, "Deleted", analysis)
    finally:
        alice_lease.release()
        bob_lease.release()


@pytest.mark.parametrize("removal", ["delete", "delete_all", "evict"])
async def test_removed_idle_records_do_not_retain_locks(
    store, alert, analysis, monkeypatch, removal
):
    monkeypatch.setattr(settings, "max_incidents_per_analyst", 1)
    incident_id = await store.create("alice", alert, analysis)
    lease = await store.begin_turn("alice", incident_id)
    lock_ref = weakref.ref(lease._lock)
    lease.release()
    del lease
    if removal == "delete":
        await store.delete("alice", incident_id)
    elif removal == "delete_all":
        await store.delete_all("alice")
    else:
        await store.create("alice", alert, analysis)
    assert lock_ref() is None
