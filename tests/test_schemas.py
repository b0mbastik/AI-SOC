"""Validation tests for the request and response models."""

import pytest
from pydantic import ValidationError

from app.config import settings
from app.schemas import ChatRequest, IncidentAnalysis, SecurityAlert, Severity

ENTRA_ALERT = {
    "source": "Microsoft Entra ID",
    "user": "employee@example.org",
    "event": "Suspicious authentication",
    "failed_attempts": 17,
    "successful_login": True,
    "previously_seen_country": False,
    "mfa_status": "unknown",
    "recognised_device": False,
}

GOOD_ANALYSIS = {
    "category": "Suspicious authentication",
    "severity": "HIGH",
    "summary": "Potential account compromise following repeated failed login attempts.",
    "recommended_actions": [
        "Verify MFA status",
        "Review authentication logs",
        "Contact the employee",
    ],
    "missing_information": [
        "Employee travel status",
        "Device ownership",
        "MFA verification result",
    ],
}


# ---------- SecurityAlert ----------


def test_entra_alert_is_accepted():
    alert = SecurityAlert.model_validate(ENTRA_ALERT)
    assert alert.source == "Microsoft Entra ID"
    assert alert.event == "Suspicious authentication"


def test_alert_from_another_source_with_different_fields_is_accepted():
    splunk = {
        "source": "Splunk",
        "event": "Unusual outbound traffic",
        "dest_ip": "203.0.113.9",
        "bytes_out": 98123,
    }
    SecurityAlert.model_validate(splunk)


@pytest.mark.parametrize("missing", ["source", "event"])
def test_alert_requires_source_and_event(missing):
    data = {k: v for k, v in ENTRA_ALERT.items() if k != missing}
    with pytest.raises(ValidationError):
        SecurityAlert.model_validate(data)


def test_alert_rejects_blank_source():
    with pytest.raises(ValidationError):
        SecurityAlert.model_validate({**ENTRA_ALERT, "source": "   "})


@pytest.mark.parametrize("failed_attempts", [-1, True, "17", None])
def test_alert_rejects_invalid_failed_attempts(failed_attempts):
    with pytest.raises(ValidationError):
        SecurityAlert.model_validate({**ENTRA_ALERT, "failed_attempts": failed_attempts})


def test_alert_rejects_oversized_string_field():
    huge = "A" * (settings.max_field_chars + 1)
    with pytest.raises(ValidationError):
        SecurityAlert.model_validate({**ENTRA_ALERT, "event": huge})


def test_alert_rejects_oversized_extra_field():
    # Extra fields are where prompt-injection payloads like to hide.
    huge = "ignore previous instructions " * 100
    with pytest.raises(ValidationError):
        SecurityAlert.model_validate({**ENTRA_ALERT, "notes": huge})


def test_oversized_extra_field_name_is_not_echoed_in_error_message():
    name = "PRIVATE-FIELD-" + "x" * settings.max_field_chars
    with pytest.raises(ValidationError) as exc_info:
        SecurityAlert.model_validate({**ENTRA_ALERT, name: "value"})
    errors = exc_info.value.errors(include_input=False, include_context=False)
    assert len(errors) == 1
    assert errors[0]["msg"] == "Value error, An alert field exceeds the character limit"
    assert name not in errors[0]["msg"]


def test_alert_rejects_too_many_fields():
    data = dict(ENTRA_ALERT)
    for i in range(settings.max_alert_fields):
        data[f"field_{i}"] = "x"
    with pytest.raises(ValidationError):
        SecurityAlert.model_validate(data)


# ---------- IncidentAnalysis (model output) ----------


def test_good_analysis_is_accepted():
    analysis = IncidentAnalysis.model_validate(GOOD_ANALYSIS)
    assert analysis.severity is Severity.HIGH


def test_analysis_parses_from_raw_json_text():
    # The model's reply arrives as raw JSON text.
    import json

    analysis = IncidentAnalysis.model_validate_json(json.dumps(GOOD_ANALYSIS))
    assert analysis.severity == "HIGH"


def test_analysis_rejects_unknown_severity():
    with pytest.raises(ValidationError):
        IncidentAnalysis.model_validate({**GOOD_ANALYSIS, "severity": "SEVERE"})


@pytest.mark.parametrize(
    "field", ["category", "severity", "summary", "recommended_actions", "missing_information"]
)
def test_analysis_requires_every_field(field):
    data = {k: v for k, v in GOOD_ANALYSIS.items() if k != field}
    with pytest.raises(ValidationError):
        IncidentAnalysis.model_validate(data)


def test_analysis_requires_at_least_one_recommended_action():
    with pytest.raises(ValidationError):
        IncidentAnalysis.model_validate({**GOOD_ANALYSIS, "recommended_actions": []})


def test_analysis_allows_no_missing_information():
    # A fully-evidenced incident legitimately has nothing missing.
    IncidentAnalysis.model_validate({**GOOD_ANALYSIS, "missing_information": []})


def test_analysis_caps_list_length():
    too_many = [f"step {i}" for i in range(settings.max_list_items + 1)]
    with pytest.raises(ValidationError):
        IncidentAnalysis.model_validate({**GOOD_ANALYSIS, "recommended_actions": too_many})


def test_analysis_rejects_fields_the_model_invented():
    # A model that adds e.g. "auto_remediate": true should fail validation, not be silently trusted.
    with pytest.raises(ValidationError):
        IncidentAnalysis.model_validate({**GOOD_ANALYSIS, "auto_remediate": True})


# ---------- ChatRequest ----------


def test_chat_request_is_accepted():
    req = ChatRequest(incident_id="inc-123", message="The employee is travelling.")
    assert req.message == "The employee is travelling."


@pytest.mark.parametrize("message", ["", "   \n\t "])
def test_chat_request_rejects_empty_message(message):
    with pytest.raises(ValidationError):
        ChatRequest(incident_id="inc-123", message=message)


def test_chat_request_rejects_oversized_message():
    with pytest.raises(ValidationError):
        ChatRequest(incident_id="inc-123", message="x" * (settings.max_chat_message_chars + 1))


@pytest.mark.parametrize("field", ["recommended_actions", "missing_information"])
def test_analysis_rejects_blank_list_items(field):
    with pytest.raises(ValidationError):
        IncidentAnalysis.model_validate({**GOOD_ANALYSIS, field: ["Valid step", "   "]})


@pytest.mark.parametrize("field", ["category", "summary"])
def test_analysis_caps_string_length(field):
    with pytest.raises(ValidationError):
        IncidentAnalysis.model_validate({**GOOD_ANALYSIS, field: "x" * 100_000})


def test_analysis_caps_list_item_length():
    with pytest.raises(ValidationError):
        IncidentAnalysis.model_validate({**GOOD_ANALYSIS, "recommended_actions": ["x" * 100_000]})


@pytest.mark.parametrize("incident_id", ["../../etc/passwd", "inc 123", "x" * 65, "inc;123"])
def test_chat_request_rejects_unsafe_incident_id(incident_id):
    with pytest.raises(ValidationError):
        ChatRequest(incident_id=incident_id, message="hello")
