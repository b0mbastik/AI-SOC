"""Structured incident analysis with schema validation and repair."""

from pydantic import ValidationError

from app.config import settings
from app.llm.base import LLMClient, LLMOutputTruncatedError, Message
from app.prompts import SYSTEM_PROMPT, render_alert
from app.schemas import IncidentAnalysis, SecurityAlert


class AnalysisError(Exception):
    """The model kept returning output that does not match the schema."""


async def analyse_alert(llm: LLMClient, alert: SecurityAlert) -> IncidentAnalysis:
    """Return a validated IncidentAnalysis for the alert.

    Invalid model output (bad JSON, wrong schema or truncation) is retried for correction,
    up to settings.max_repair_attempts times, after which AnalysisError is raised.
    Other LLMErrors are not retried here and propagate to the caller.
    """
    messages: list[Message] = [{"role": "user", "content": render_alert(alert)}]

    for attempt in range(settings.max_repair_attempts + 1):
        try:
            raw = await llm.complete(system=SYSTEM_PROMPT, messages=messages)
        except LLMOutputTruncatedError:
            if attempt == settings.max_repair_attempts:
                break
            messages.append(
                {
                    "role": "user",
                    "content": "The previous reply was cut off. Return only the complete JSON, more concisely.",
                }
            )
            continue

        candidate = raw.strip()
        lines = candidate.splitlines()

        if len(lines) >= 3 and lines[0] in ["```", "```json"] and lines[-1] == "```":
            candidate = "\n".join(lines[1:-1])

        try:
            return IncidentAnalysis.model_validate_json(candidate)
        except ValidationError as exc:
            if attempt == settings.max_repair_attempts:
                break

            errors = exc.errors(include_input=False, include_context=False, include_url=False)
            details = []
            for error in errors[:3]:
                if error["type"] == "extra_forbidden":
                    details.append("Remove fields absent from the response schema.")
                    continue
                path = ".".join(str(part) for part in error["loc"])
                details.append(f"{path}: {error['msg']}" if path else error["msg"])
            summary = "\n- ".join(details)
            messages.append({"role": "assistant", "content": raw})
            messages.append(
                {
                    "role": "user",
                    "content": f"Fix these validation errors.\n- {summary}\nReturn only the corrected JSON.",
                }
            )

    raise AnalysisError("The model did not return a valid incident analysis")
