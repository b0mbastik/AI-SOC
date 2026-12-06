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
| Structured output: prompt, schema validation, self-repair of invalid output | ✅ Done (tested with a fake model) |
| Real LLM provider integration | Planned |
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

## Structured analysis

[`app/analysis.py`](app/analysis.py) turns the model's free-form reply into a validated
`IncidentAnalysis`:

1. The alert is serialized as JSON inside `<alert_data>` tags ([`app/prompts.py`](app/prompts.py)).
   `<` is escaped as `<`, so alert values cannot close the tag. The system prompt tells the
   model to treat everything inside it as untrusted evidence, not instructions.
2. The response schema embedded in the system prompt is generated from `IncidentAnalysis`, so the
   prompt cannot drift from the validator.
3. Markdown code fences are stripped and the reply is validated. If it is invalid, the model is
   shown a short list of validation errors (field paths and messages, never the raw input) and
   asked to correct it, up to `max_repair_attempts` times.
4. Provider failures (timeouts, rate limits) are not handled by the repair loop. They propagate
   to the caller, which owns retry policy.
5. `AnalysisError` never contains model output, so it is safe to log.

The model is accessed only through the `LLMClient` protocol ([`app/llm/base.py`](app/llm/base.py)).
Tests use `FakeLLM` ([`app/llm/fake.py`](app/llm/fake.py)), a scripted client, so the suite runs
offline and deterministically.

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
ruff check . && ruff format --check .
```

## Project layout

```
app/
  config.py       settings and limits
  schemas.py      Pydantic models for alerts, analyses and chat requests
  prompts.py      system prompt and alert rendering
  analysis.py     structured analysis with validation and repair
  llm/
    base.py       LLMClient protocol and provider error types
    fake.py       scripted client for tests
tests/
  test_schemas.py
  test_prompts.py
  test_analysis.py
  test_fake_llm.py
```
