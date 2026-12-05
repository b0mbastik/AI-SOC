# AI-SOC

An AI-assisted backend for a small Security Operations Centre. It helps analysts with first-pass
triage of security alerts from sources such as Microsoft Entra ID, Splunk and SentinelOne.

The model **recommends**; the analyst **decides**. The goal is a reliable, secure and testable
application around a nondeterministic LLM: validated inputs, schema-enforced outputs, bounded
context, and tests that never call a real model.

## Status

| Area | State |
|---|---|
| Request/response validation (Pydantic) | ✅ Done |
| LLM integration with structured output | Planned |
| API endpoints: `POST /analyse`, `POST /chat`, `POST /stream` (SSE), `DELETE /history` | Planned |
| Per-analyst conversation history and reassessment | Planned |
| Retries, timeouts, rate-limit handling, safe logging | Planned |

## Data model

Defined in [`app/schemas.py`](app/schemas.py).

**`SecurityAlert`** is an incoming alert. Only `source` and `event` are required. Other
source-specific fields are accepted as JSON values, within limits on field count and size.

```json
{
  "source": "Microsoft Entra ID",
  "user": "employee@example.org",
  "event": "Suspicious authentication",
  "failed_attempts": 17,
  "successful_login": true,
  "previously_seen_country": false,
  "mfa_status": "unknown",
  "recognised_device": false
}
```

**`IncidentAnalysis`** is the structured analysis the model must return. It is validated strictly:
unknown fields are rejected and severity must be one of `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`.

```json
{
  "category": "Suspicious authentication",
  "severity": "HIGH",
  "summary": "Potential account compromise following repeated failed login attempts.",
  "recommended_actions": ["Verify MFA status", "Review authentication logs", "Contact the employee"],
  "missing_information": ["Employee travel status", "Device ownership", "MFA verification result"]
}
```

**`ChatRequest`** is an analyst's follow-up message about an existing incident.

## Configuration

All limits (field sizes, field count, message length, list lengths, history size, timeouts, retries)
live in [`app/config.py`](app/config.py). Each one can be overridden with an environment variable
prefixed `SOC_`, for example `SOC_MAX_CHAT_MESSAGE_CHARS=2000`, or with a `.env` file.

## Getting started

Requires Python 3.12+.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

## Project layout

```
app/
  config.py     settings and limits
  schemas.py    Pydantic models for alerts, analyses and chat requests
tests/
  test_schemas.py
```
