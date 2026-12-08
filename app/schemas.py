"""Request and response models.

These models are the first line of defence: anything that gets past them reaches the LLM
(costs money, can carry prompt injection) or reaches the analyst (must be trustworthy).
Every limit comes from app.config.settings; there are no magic numbers here.
"""

import json
from enum import StrEnum
from typing import Annotated, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    field_validator,
    model_validator,
)

from app.config import settings


class Severity(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class SecurityAlert(BaseModel):
    """An incoming alert from any source (Entra ID, Splunk, SentinelOne, ...).

    Sources send different fields, so only `source` and `event` are required and any other
    JSON-compatible fields are allowed. Extra fields are still limited in count and size,
    because they are forwarded to the LLM and are a natural place to hide oversized or
    injected content. Nested values are measured by their serialized JSON length.
    """

    model_config = ConfigDict(extra="allow", str_strip_whitespace=True)
    __pydantic_extra__: dict[str, JsonValue] = Field(init=False)

    source: str = Field(min_length=1, max_length=settings.max_field_chars)
    event: str = Field(min_length=1, max_length=settings.max_field_chars)
    failed_attempts: int | None = Field(default=None, ge=0, strict=True)

    @field_validator("failed_attempts")
    @classmethod
    def validate_failed_attempts(cls, value: int | None) -> int:
        if value is None:
            raise ValueError("failed_attempts must be a non-negative integer")
        return value

    @model_validator(mode="after")
    def validate_provider_fields(self) -> Self:
        if len(self.model_fields_set) > settings.max_alert_fields:
            raise ValueError("Alert has too many fields")

        for name, value in self.__pydantic_extra__.items():
            if isinstance(value, (dict, list)):
                value = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
            if len(name) > settings.max_field_chars or (
                isinstance(value, str) and len(value) > settings.max_field_chars
            ):
                raise ValueError(f"Alert field {name!r} exceeds the character limit")
        return self


AnalysisText = Annotated[str, Field(min_length=1, max_length=settings.max_analysis_text_chars)]


class IncidentAnalysis(BaseModel):
    """The structured analysis returned by the model.

    Model output is untrusted, so validation is strict: no type coercion and no unknown
    fields. `severity` is non-strict only so that plain strings ("HIGH") map to the enum.
    """

    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)

    category: AnalysisText
    severity: Severity = Field(strict=False)
    summary: AnalysisText
    recommended_actions: list[AnalysisText] = Field(
        min_length=1, max_length=settings.max_list_items
    )
    missing_information: list[AnalysisText] = Field(max_length=settings.max_list_items)


class ChatRequest(BaseModel):
    """An analyst's follow-up message about an existing incident."""

    model_config = ConfigDict(str_strip_whitespace=True)

    incident_id: str = Field(
        min_length=1, max_length=settings.max_incident_id_chars, pattern=r"^[A-Za-z0-9_-]+$"
    )
    message: str = Field(min_length=1, max_length=settings.max_chat_message_chars)

class AnalyseResponse(BaseModel):
    incident_id: str
    analysis: IncidentAnalysis