"""Shared streaming chat turn with validation before persistence."""

from collections.abc import AsyncIterator
from contextlib import aclosing
from dataclasses import dataclass

from pydantic import ValidationError

from app.analysis import AnalysisError
from app.config import settings
from app.llm.base import LLMClient, LLMOutputTruncatedError
from app.prompts import CHAT_SYSTEM_PROMPT, render_chat_repair, render_chat_turn
from app.schemas import ChatAssessment, ChatResponse
from app.splitter import AssessmentSplitter, extract_assessment
from app.store import IncidentLease, IncidentStore


@dataclass(frozen=True)
class TurnDelta:
    text: str


async def run_turn(
    llm: LLMClient, store: IncidentStore, lease: IncidentLease, message: str
) -> AsyncIterator[TurnDelta | ChatResponse]:
    """Yield prose followed by a committed response, releasing the lease on every exit."""
    try:
        record = lease.record
        content = render_chat_turn(record.alert, record.latest, record.notes, message)
        splitter = AssessmentSplitter(settings.max_assessment_chars)
        pieces = []
        truncated = False
        async with aclosing(
            llm.stream(system=CHAT_SYSTEM_PROMPT, messages=[{"role": "user", "content": content}])
        ) as stream:
            try:
                async for chunk in stream:
                    prose = splitter.feed(chunk)
                    if prose:
                        pieces.append(prose)
                        yield TurnDelta(prose)
            except LLMOutputTruncatedError:
                truncated = True

        remainder, result = splitter.finish()
        if remainder:
            pieces.append(remainder)
            yield TurnDelta(remainder)
        candidate = None if truncated or result.overflow else result.assessment

        for attempt in range(settings.max_repair_attempts + 1):
            if candidate is None or len(candidate) > settings.max_assessment_chars:
                errors = ["assessment: Missing, truncated or oversized assessment block."]
            else:
                try:
                    assessment = ChatAssessment.model_validate_json(candidate)
                    break
                except ValidationError as exc:
                    errors = [
                        f"{'.'.join(str(part) for part in error['loc'])}: {error['msg']}"
                        for error in exc.errors(
                            include_input=False, include_context=False, include_url=False
                        )[:3]
                    ]

            if attempt == settings.max_repair_attempts:
                raise AnalysisError("The model did not return a valid chat assessment")
            try:
                reply = await llm.complete(
                    system=CHAT_SYSTEM_PROMPT,
                    messages=[{"role": "user", "content": render_chat_repair(content, errors)}],
                )
            except LLMOutputTruncatedError:
                candidate = None
            else:
                candidate = extract_assessment(reply, settings.max_assessment_chars)

        answer = "".join(pieces)
        if len(answer) > settings.max_answer_chars:
            raise AnalysisError("The model's chat answer exceeds the character limit")
        previous_severity = record.latest.severity
        response = ChatResponse(
            incident_id=lease.incident_id,
            answer=answer,
            reasoning=assessment.reasoning,
            previous_severity=previous_severity,
            severity_changed=assessment.analysis.severity != previous_severity,
            analysis=assessment.analysis,
        )
        await store.commit_turn(lease, message, assessment.analysis)
        yield response
    finally:
        lease.release()


async def complete_turn(
    llm: LLMClient, store: IncidentStore, lease: IncidentLease, message: str
) -> ChatResponse:
    """Consume the shared turn, returning only its final response."""
    async with aclosing(run_turn(llm, store, lease, message)) as turn:
        async for item in turn:
            if isinstance(item, ChatResponse):
                return item
