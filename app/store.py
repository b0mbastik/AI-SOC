"""Structured incident state with per-incident turn leases and per-analyst LRU limits."""

import asyncio
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Protocol
from uuid import uuid4

from app.config import settings
from app.schemas import IncidentAnalysis, SecurityAlert


class IncidentNotFoundError(Exception):
    """The incident is missing or belongs to another analyst."""


class IncidentBusyError(Exception):
    """A turn is already in progress for this incident."""


@dataclass(frozen=True)
class IncidentRecord:
    """A detached snapshot; changing its models cannot change stored state."""

    alert: SecurityAlert
    assessments: tuple[IncidentAnalysis, ...]
    notes: tuple[str, ...]

    @property
    def latest(self) -> IncidentAnalysis:
        return self.assessments[-1]


@dataclass
class IncidentLease:
    analyst_id: str
    incident_id: str
    record: IncidentRecord
    _lock: asyncio.Lock = field(repr=False)
    _released: bool = field(default=False, init=False, repr=False)

    def release(self) -> None:
        if not self._released:
            self._lock.release()
            self._released = True


class IncidentStore(Protocol):
    async def create(
        self, analyst_id: str, alert: SecurityAlert, analysis: IncidentAnalysis
    ) -> str: ...

    async def get(self, analyst_id: str, incident_id: str) -> IncidentRecord | None: ...

    async def begin_turn(self, analyst_id: str, incident_id: str) -> IncidentLease: ...

    async def commit_turn(
        self, lease: IncidentLease, note: str, assessment: IncidentAnalysis
    ) -> None: ...

    async def delete(self, analyst_id: str, incident_id: str) -> None: ...

    async def delete_all(self, analyst_id: str) -> None: ...


@dataclass
class _MutableRecord:
    alert: SecurityAlert
    assessments: list[IncidentAnalysis]
    notes: list[str] = field(default_factory=list)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    def snapshot(self) -> IncidentRecord:
        return IncidentRecord(
            alert=self.alert.model_copy(deep=True),
            assessments=tuple(assessment.model_copy(deep=True) for assessment in self.assessments),
            notes=tuple(self.notes),
        )


class InMemoryIncidentStore:
    """For use within one event loop; unlocked lock acquisition does not yield."""

    def __init__(self) -> None:
        self._records: dict[str, OrderedDict[str, _MutableRecord]] = {}

    async def create(
        self, analyst_id: str, alert: SecurityAlert, analysis: IncidentAnalysis
    ) -> str:
        incident_id = uuid4().hex
        records = self._records.setdefault(analyst_id, OrderedDict())
        # Evict older idle records, keeping the newly returned ID usable even if all are busy.
        for old_id in list(records):
            if len(records) < settings.max_incidents_per_analyst:
                break
            if not records[old_id].lock.locked():
                del records[old_id]
        records[incident_id] = _MutableRecord(
            alert=alert.model_copy(deep=True), assessments=[analysis.model_copy(deep=True)]
        )
        return incident_id

    async def get(self, analyst_id: str, incident_id: str) -> IncidentRecord | None:
        record = self._records.get(analyst_id, {}).get(incident_id)
        return record.snapshot() if record is not None else None

    async def begin_turn(self, analyst_id: str, incident_id: str) -> IncidentLease:
        records = self._records.get(analyst_id)
        if records is None or incident_id not in records:
            raise IncidentNotFoundError
        record = records[incident_id]
        if record.lock.locked():
            raise IncidentBusyError
        await record.lock.acquire()
        records.move_to_end(incident_id)
        return IncidentLease(analyst_id, incident_id, record.snapshot(), record.lock)

    async def commit_turn(
        self, lease: IncidentLease, note: str, assessment: IncidentAnalysis
    ) -> None:
        records = self._records.get(lease.analyst_id)
        record = records.get(lease.incident_id) if records is not None else None
        if record is None or record.lock is not lease._lock:
            raise IncidentNotFoundError
        record.notes.append(note)
        record.assessments.append(assessment.model_copy(deep=True))
        limit = settings.max_history_messages
        del record.notes[: max(0, len(record.notes) - limit)]
        del record.assessments[: -max(1, limit)]
        records.move_to_end(lease.incident_id)

    async def delete(self, analyst_id: str, incident_id: str) -> None:
        records = self._records.get(analyst_id)
        if records is not None:
            records.pop(incident_id, None)
            if not records:
                del self._records[analyst_id]

    async def delete_all(self, analyst_id: str) -> None:
        self._records.pop(analyst_id, None)
