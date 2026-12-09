"""Validation tests for model assessments and server chat responses."""

import json

import pytest
from pydantic import ValidationError

from app.config import settings
from app.schemas import ChatAssessment, ChatResponse, Severity
from tests.test_schemas import GOOD_ANALYSIS

GOOD_ASSESSMENT = {
    "reasoning": "MFA remains unverified, so the concern is unchanged.",
    "analysis": GOOD_ANALYSIS,
}


def test_chat_assessment_parses_json_and_strips_whitespace():
    assessment = ChatAssessment.model_validate_json(
        json.dumps({**GOOD_ASSESSMENT, "reasoning": "  Evidence is unchanged.  "})
    )
    assert assessment.reasoning == "Evidence is unchanged."
    assert assessment.analysis.severity is Severity.HIGH


@pytest.mark.parametrize("field", ["auto_remediate", "analyst_id", "incident_id"])
def test_chat_assessment_rejects_extra_fields(field):
    with pytest.raises(ValidationError):
        ChatAssessment.model_validate({**GOOD_ASSESSMENT, field: True})


@pytest.mark.parametrize("field", ["reasoning", "analysis"])
def test_chat_assessment_requires_both_fields(field):
    with pytest.raises(ValidationError):
        ChatAssessment.model_validate({k: v for k, v in GOOD_ASSESSMENT.items() if k != field})


@pytest.mark.parametrize("reasoning", [None, True, 7, b"Evidence", [], {}, "", "   "])
def test_chat_assessment_rejects_invalid_reasoning(reasoning):
    with pytest.raises(ValidationError):
        ChatAssessment.model_validate({**GOOD_ASSESSMENT, "reasoning": reasoning})


def test_chat_assessment_caps_reasoning():
    ChatAssessment.model_validate(
        {**GOOD_ASSESSMENT, "reasoning": "x" * settings.max_analysis_text_chars}
    )
    with pytest.raises(ValidationError):
        ChatAssessment.model_validate(
            {**GOOD_ASSESSMENT, "reasoning": "x" * (settings.max_analysis_text_chars + 1)}
        )


@pytest.mark.parametrize("analysis", [None, True, "HIGH", [], {**GOOD_ANALYSIS, "summary": 7}])
def test_chat_assessment_rejects_invalid_analysis(analysis):
    with pytest.raises(ValidationError):
        ChatAssessment.model_validate({**GOOD_ASSESSMENT, "analysis": analysis})


@pytest.mark.parametrize("answer", ["", "x" * settings.max_answer_chars])
def test_chat_response_accepts_empty_answer_and_length_limit(answer):
    response = ChatResponse(
        incident_id="inc-123",
        answer=answer,
        reasoning=GOOD_ASSESSMENT["reasoning"],
        previous_severity=Severity.HIGH,
        severity_changed=False,
        analysis=GOOD_ANALYSIS,
    )
    assert response.answer == answer
    assert response.previous_severity is Severity.HIGH
    assert response.severity_changed is False


def test_chat_response_rejects_oversized_answer():
    with pytest.raises(ValidationError):
        ChatResponse(
            incident_id="inc-123",
            answer="x" * (settings.max_answer_chars + 1),
            reasoning=GOOD_ASSESSMENT["reasoning"],
            previous_severity=Severity.HIGH,
            severity_changed=False,
            analysis=GOOD_ANALYSIS,
        )
