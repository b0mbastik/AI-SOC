# AI-SOC

An AI-assisted backend for a small Security Operations Centre. It helps analysts with first-pass
triage of security alerts from sources such as Microsoft Entra ID, Splunk and SentinelOne.

The model **recommends**; the analyst **decides**. The backend validates inputs and model outputs,
bounds context, isolates incidents by analyst, and supports reassessment over JSON or SSE.

## Status

| Area | State |
|---|---|
| Request/response validation and structured output repair | ✅ Done |
| `POST /analyse` | ✅ Done |
| Structured incident store, analyst isolation and LRU eviction | ✅ Done |
| `POST /chat` and reassessment | ✅ Done |
| `DELETE /history` and `DELETE /history/{incident_id}` | ✅ Done |
| Anthropic provider and client lifecycle | ✅ Done |
| `POST /stream` (SSE) | ✅ Done |
| Hardening: limits, locking, retries, deadlines and error mapping | ✅ Done |
| Content-free request logging | ✅ Done |
| End-to-end triage scenario, counterfactual and manual demo | ✅ Done |

## Data model

Defined in [`app/schemas.py`](app/schemas.py).

**`SecurityAlert`** requires `source` and `event`: nonblank strings of at most `max_field_chars`
characters after whitespace stripping. Optional `failed_attempts`, when supplied, must be a strict
non-negative integer (not null or a boolean). Extra fields accept JSON values. The submitted field
count is capped by `max_alert_fields`; extra field names and string values are capped by
`max_field_chars`, with nested lists and objects measured as compact serialized JSON.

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

**`IncidentAnalysis`** requires every field below. Types are strict, unknown fields are rejected,
and severity is one of `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`. Category, summary and each list item are
nonblank strings capped by `max_analysis_text_chars`. Both lists are capped by `max_list_items`;
`recommended_actions` requires at least one item, while `missing_information` may be empty.

```json
{
  "category": "Suspicious authentication",
  "severity": "HIGH",
  "summary": "Potential account compromise following repeated failed login attempts.",
  "recommended_actions": ["Verify MFA status", "Review authentication logs"],
  "missing_information": ["Employee travel status", "Device ownership"]
}
```

## API

All five endpoints require `X-Analyst-ID` matching `[A-Za-z0-9_-]{1,64}`. Identity is checked before
other dependencies. POST bodies are JSON with `Content-Type: application/json`. Responses include
a generated `X-Request-ID` for log correlation. Limits below refer to the configuration table.

### `POST /analyse`

The body is a `SecurityAlert`, as above. A successful analysis creates an incident owned by the
calling analyst. The server generates a UUID4 hex `incident_id`; a similarly named alert field
does not choose the stored ID. Returns **200** with `AnalyseResponse`:

```json
{
  "incident_id": "3f2a872e77774d2ea9c2f6ef5d4f9001",
  "analysis": {
    "category": "Suspicious authentication",
    "severity": "HIGH",
    "summary": "The login requires investigation.",
    "recommended_actions": ["Verify MFA status"],
    "missing_information": ["Travel status"]
  }
}
```

Errors: **400, 401, 413, 422, 500, 502, 503, 504**, as defined below.

```bash
curl -X POST http://localhost:8000/analyse \
  -H 'Content-Type: application/json' \
  -H 'X-Analyst-ID: analyst-1' \
  -d '{"source":"Microsoft Entra ID","event":"Suspicious authentication","failed_attempts":17}'
```

### `POST /chat`

The body is `ChatRequest`. Both fields are required and whitespace is stripped. `incident_id`
uses only letters, digits, `_` and `-`, with length 1–`max_incident_id_chars`. `message` must be
nonblank and at most `max_chat_message_chars` characters.

```json
{
  "incident_id": "3f2a872e77774d2ea9c2f6ef5d4f9001",
  "message": "The employee confirmed travel and successful MFA on a new laptop."
}
```

Returns **200** with `ChatResponse`:

```json
{
  "incident_id": "3f2a872e77774d2ea9c2f6ef5d4f9001",
  "answer": "Verify the device and review the remaining authentication evidence.",
  "reasoning": "Confirmed travel and MFA reduce concern; device ownership remains unverified.",
  "previous_severity": "HIGH",
  "severity_changed": true,
  "analysis": {
    "category": "Suspicious authentication",
    "severity": "MEDIUM",
    "summary": "Mitigating evidence reduces concern, with device checks outstanding.",
    "recommended_actions": ["Verify device ownership"],
    "missing_information": ["Device ownership"]
  }
}
```

| Field | Contract |
|---|---|
| `incident_id` | The incident being reassessed |
| `answer` | Model prose, capped by `max_answer_chars`; may be empty |
| `reasoning` | Validated nonblank model explanation, capped by `max_analysis_text_chars` |
| `previous_severity` | **Computed by the server** from the latest stored assessment |
| `severity_changed` | **Computed by the server** by comparing the new and previous severities |
| `analysis` | The new validated `IncidentAnalysis` |

Errors: **400, 401, 404, 409, 413, 422, 500, 502, 503, 504**.

### `POST /stream`

Accepts exactly the same `ChatRequest` as `/chat` and performs the same turn. Returns **200** with
`Content-Type: text/event-stream; charset=utf-8`, `Cache-Control: no-cache` and
`X-Accel-Buffering: no`. Each event has an `event:` line, a `data:` line containing JSON, and a
blank line terminator.

On success, zero or more **`delta`** events contain `{"text":"..."}` prose fragments, followed by
one **`analysis`** event containing the full `ChatResponse` JSON (including `answer`), then
**`done`** with `{}`. Concatenating delta text gives the final answer. Assessment tags and buffered
assessment JSON are withheld from deltas.

Example event sequence:

```text
event: delta
data: {"text":"Review the verified MFA evidence."}

event: analysis
data: {"incident_id":"3f2a872e77774d2ea9c2f6ef5d4f9001","answer":"Review the verified MFA evidence.","reasoning":"Verified MFA reduces concern, but device ownership remains unknown.","previous_severity":"HIGH","severity_changed":true,"analysis":{"category":"Suspicious authentication","severity":"MEDIUM","summary":"Further device checks are required.","recommended_actions":["Verify device ownership"],"missing_information":["Device ownership"]}}

event: done
data: {}

```

Use `curl -N` with the `/chat` request body to consume the stream. On a failure after headers have
been sent, an **`error`** event contains `{"detail": ...}` and ends the stream immediately, with
no `done` event:

```text
event: delta
data: {"text":"Partial answer"}

event: error
data: {"detail":"The analysis model timed out"}

```

Pre-stream failures are plain HTTP JSON errors: **400, 401, 404, 409, 413, 422, 500**, or **503**
when the model is not configured. Model work runs inside the stream generator: failures that would
be **502, 503** (rate limiting), or **504** for `/chat` instead become `error` events under the
already-sent **200**. Mid-stream unexpected errors or deletion of the incident also become error
events. The HTTP status and headers, including `Retry-After`, cannot be changed at that point.

### `DELETE /history`

No request body. Deletes all incidents belonging to the calling analyst. Returns **204** with an
empty body, including when there is no history. Errors: **400, 401, 413, 500**. No model is needed.

### `DELETE /history/{incident_id}`

No request body. The path ID has the same character and length constraints as `ChatRequest`.
Deletes only the calling analyst's matching incident. Returns **204** with an empty body even if
the incident is missing or belongs to another analyst; repeated deletes are idempotent. Errors:
**400, 401, 413, 422, 500**. Deletion does not wait for a running turn; that turn cannot later
recreate the deleted record.

### HTTP errors

Every error body is `{"detail": ...}`. Usually `detail` is a generic string; validation uses a
list of objects with `loc`, `msg` and `type`, excluding submitted input. Raw model output and
exception messages are not returned.

| Status | Condition / detail |
|---|---|
| 400 | Non-numeric `Content-Length`: `Invalid Content-Length` (all endpoints) |
| 401 | Missing or invalid `X-Analyst-ID`: `Missing or invalid X-Analyst-ID header` (all endpoints) |
| 404 | Missing **or foreign** incident on `/chat` or `/stream`: identical `Incident not found` |
| 409 | Another turn holds that incident's lock: `A turn is already in progress for this incident` (`/chat`, `/stream`) |
| 413 | Declared `Content-Length` exceeds `max_request_bytes`: `Request body too large` (all endpoints) |
| 422 | Invalid JSON/body fields on POST, or invalid incident path ID on DELETE |
| 500 | Unexpected error: `Internal server error` |
| 502 | Invalid/exhausted assessment repair or truncated output: `The analysis model returned an invalid response` |
| 502 | Refusal: `The analysis model declined to answer`; other model failure: `The analysis model failed` |
| 503 | Rate limiting: `The analysis model is busy, retry later`, plus `Retry-After: <retry_after_seconds>` |
| 503 | No initialized model client: `The analysis model is not configured` (no `Retry-After`) |
| 504 | Timeout: `The analysis model timed out` |

The model-related HTTP errors apply to `/analyse` and `/chat`; `/stream` uses the pre-stream versus
mid-stream distinction above. DELETE endpoints never invoke the model. Size middleware runs before
endpoint validation and can reject requests before identity is checked.

## Design

[`app/store.py`](app/store.py) holds **structured state, rather than a transcript**: the original
alert, validated assessments and analyst notes, scoped by `(analyst_id, incident_id)`. Chat turns
rebuild context from the alert, latest assessment, retained notes and new message. Assistant prose
and reasoning are not stored as conversation messages.

A per-incident `asyncio.Lock` is acquired without waiting: competing `/chat` or `/stream` turns
receive 409. Different incidents can proceed concurrently. Locks are released on success, error
and cancellation. LRU eviction uses `max_incidents_per_analyst`, refreshing recency when turns begin
or commit. Busy incidents are skipped; if all existing incidents are busy, creation can temporarily
exceed the cap, and a later creation evicts idle records to restore it.

The store retains at most `max_history_messages` analyst notes, dropping the oldest first, and at
most `max(1, max_history_messages)` assessments after a turn. The original alert and latest
assessment are retained. Separately, `history_prompt_budget_chars` trims the oldest notes from the
rendered turn until it fits, including tags and JSON escaping. This is a **character-based**
approximation (roughly four characters per token), not a tokenizer or a hard total prompt limit.
The alert, latest assessment and current message are never dropped, even if they alone exceed the
budget; the system instructions are outside this count.

[`app/prompts.py`](app/prompts.py) keeps system instructions constant and embeds schemas generated
from the Pydantic models. Untrusted context is JSON inside `<alert_data>`, `<current_assessment>`,
`<analyst_notes>` and `<analyst_message>` tags. Literal `<` in each payload is escaped as `\u003c`
so content cannot close a data tag. Instructions tell the model to treat tagged content, including
prior assessments and analyst text, as evidence rather than instructions. This mitigates injection;
it does not establish that model recommendations are correct.

[`app/analysis.py`](app/analysis.py) validates `/analyse` output, tolerates Markdown fences, and
attempts schema repair up to `max_repair_attempts`. Validation feedback is limited to three errors,
without input values. This single-shot repair can replay the invalid response as an assistant
message; truncation instead requests a complete reply without replaying output.

[`app/turn.py`](app/turn.py) shares the chat and stream implementation. The model produces prose
followed by `<assessment>{"reasoning": ..., "analysis": ...}</assessment>`.
[`app/splitter.py`](app/splitter.py) handles tags split across chunks, emits prose and buffers the
assessment up to `max_assessment_chars`. Missing, invalid, oversized or truncated assessments get
non-streamed repair calls built from the same structured evidence and validation feedback, without
replaying failed model output. The answer length is also checked. The note and assessment are
persisted **only after a valid assessment and response**, before emitting the final analysis.
Failure before commit leaves state unchanged. A streaming client disconnect cancels/closes the
upstream iterator and releases the lease; a disconnect before commit persists nothing. Delivery
after commit is not transactional with the client.

[`app/llm/anthropic.py`](app/llm/anthropic.py) implements the provider-independent `LLMClient`
protocol. FastAPI's lifespan creates a shared Anthropic client and closes it at shutdown. Failed
client construction leaves the server running with model endpoints returning 503. The SDK owns
transport retries (`llm_max_retries`) and per-request timeout (`llm_timeout_seconds`); there is no
second transport retry loop. Each provider call has an outer `llm_deadline_seconds` deadline
covering SDK attempts, retry waits and streaming body consumption. A validation repair is a
separate provider call with its own deadline, so this is not a whole-turn deadline.

Requests send `model`, `max_tokens` and `output_config={"effort": settings.llm_effort}` (default
`low`). They do not set temperature, top_p, top_k, budget_tokens or an assistant prefill. Provider
errors are translated before reaching the API:

| Provider condition | Application error | HTTP result before streaming |
|---|---|---|
| `APITimeoutError` or outer deadline expiry | `LLMTimeoutError` | 504 |
| `RateLimitError` | `LLMRateLimitError` | 503 + `Retry-After` |
| `AuthenticationError` / `PermissionDeniedError` | `LLMError` (safe misconfiguration log) | 502 |
| Other `APIStatusError` or `APIConnectionError` | `LLMError` | 502 |
| Stop reason `refusal` | `LLMRefusalError` | 502 |
| Stop reason `max_tokens` | `LLMOutputTruncatedError` | Repair as invalid output; 502 if unrecovered |
| Schema/format/length failure after repair | `AnalysisError` | 502 |
| Unexpected exception | Generic error handler | 500 |

## Configuration

Every `Settings` field from [`app/config.py`](app/config.py) is listed below. Values are read from
the environment or `.env` with the `SOC_` prefix; environment values override `.env`. Configure
before starting the server, since settings and schema limits are initialized on import.

| Setting | Environment variable | Default | Purpose |
|---|---|---|---|
| `anthropic_api_key` | `SOC_ANTHROPIC_API_KEY` | `""` | Provider key; empty lets the SDK use its environment credentials |
| `model` | `SOC_MODEL` | `"claude-haiku-5-5"` | Anthropic model |
| `llm_effort` | `SOC_LLM_EFFORT` | `"low"` | Output effort: `low`, `medium`, `high`, `max` |
| `max_request_bytes` | `SOC_MAX_REQUEST_BYTES` | `65536` | Content-Length body limit (64 KiB) |
| `max_field_chars` | `SOC_MAX_FIELD_CHARS` | `500` | Alert string/extra key/nested JSON length limit |
| `max_alert_fields` | `SOC_MAX_ALERT_FIELDS` | `50` | Submitted alert field count |
| `max_chat_message_chars` | `SOC_MAX_CHAT_MESSAGE_CHARS` | `4000` | Analyst message length |
| `max_incident_id_chars` | `SOC_MAX_INCIDENT_ID_CHARS` | `64` | Incident ID length |
| `max_output_tokens` | `SOC_MAX_OUTPUT_TOKENS` | `1024` | Provider output token cap |
| `max_analysis_text_chars` | `SOC_MAX_ANALYSIS_TEXT_CHARS` | `1000` | Category, summary, reasoning or list item length |
| `max_list_items` | `SOC_MAX_LIST_ITEMS` | `10` | Items per analysis list |
| `max_answer_chars` | `SOC_MAX_ANSWER_CHARS` | `4000` | Chat answer length |
| `max_assessment_chars` | `SOC_MAX_ASSESSMENT_CHARS` | `8000` | Buffered assessment content length |
| `max_history_messages` | `SOC_MAX_HISTORY_MESSAGES` | `20` | Retained analyst notes per incident |
| `max_incidents_per_analyst` | `SOC_MAX_INCIDENTS_PER_ANALYST` | `50` | LRU incident cap, subject to busy-record exception |
| `history_prompt_budget_chars` | `SOC_HISTORY_PROMPT_BUDGET_CHARS` | `24000` | Rendered turn budget that trims older notes |
| `llm_timeout_seconds` | `SOC_LLM_TIMEOUT_SECONDS` | `30.0` | SDK timeout in seconds |
| `llm_max_retries` | `SOC_LLM_MAX_RETRIES` | `3` | SDK transport retries |
| `llm_deadline_seconds` | `SOC_LLM_DEADLINE_SECONDS` | `60.0` | Overall deadline per provider call, in seconds |
| `max_repair_attempts` | `SOC_MAX_REPAIR_ATTEMPTS` | `1` | Additional attempts to correct invalid model output |
| `retry_after_seconds` | `SOC_RETRY_AFTER_SECONDS` | `10` | Rate-limit response retry delay |
| `log_pseudonym_key` | `SOC_LOG_PSEUDONYM_KEY` | `""` | HMAC key; empty selects a random per-process key |

With no SOC key, the SDK can fall back to `ANTHROPIC_API_KEY`. Invalid provider credentials result
in a generic model failure when used, rather than an analyst authentication error.

## Logging

Application request logs use `key=value` metadata: `request_id`, HTTP `method`, `endpoint` (route
template when matched, raw path otherwise), `status`, `latency_ms`, and, when available, `analyst`,
`incident_id`, `error_class` and `provider_request_id`. Missing fields are omitted. The request ID
also appears in the `X-Request-ID` response header.

`analyst` is a pseudonym: the first 16 hexadecimal characters of HMAC-SHA256 of a valid analyst ID,
using `log_pseudonym_key` or a random per-process key. Setting a stable secret key gives stable
pseudonyms across restarts; without it they change on restart. Invalid analyst IDs are omitted.

Application logs never include alert payloads, analyst messages/notes, model output, prompts, API
keys, raw analyst IDs or raw exception messages. Unexpected HTTP failures log exception class and
traceback frame locations, without source lines, locals or exception text. Provider credential
failures log class and status; startup failures log only their class. Keep sensitive data out of
URLs, since unmatched paths are logged.

For SSE, the ordinary request log is written at **header time**, so its latency and status do not
represent full stream duration or success. A separate `event=stream_end` record carries the request
ID and available incident ID, error class and provider request ID after iteration ends.

## Testing

The default suite is offline and deterministic. [`FakeLLM`](app/llm/fake.py) scripts replies or
exceptions, records calls and emits eight-character stream chunks. API tests override model and
store dependencies. Provider tests exercise the real Anthropic SDK using `httpx.MockTransport`
(the adapter's SDK-compatible import is `httpx2`), including retries, SSE and deadlines, without
network calls. An autouse socket guard in [`tests/conftest.py`](tests/conftest.py) blocks external
connections, allowing loopback and Unix sockets.

Tests cover validation, repair, error mapping, isolation, concurrency, prompt escaping, history
limits, disconnect cleanup and logging. The end-to-end scenario proves the application plumbing
with scripted assessments; it does not prove real-model judgement.

```bash
.venv/bin/pytest -q
.venv/bin/ruff check app tests
.venv/bin/ruff format --check app tests
```

The registered `live` marker is skipped unless `SOC_RUN_LIVE=1`; live tests bypass the network
guard and call the real model. **They incur provider costs** and require credentials:

```bash
SOC_RUN_LIVE=1 .venv/bin/pytest -q -m live
```

## Getting started and manual demo

Requires Python 3.12+. From the repository root:

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
export SOC_ANTHROPIC_API_KEY='your-provider-key'
.venv/bin/uvicorn app.main:app --reload
```

The API is served at `http://127.0.0.1:8000`; interactive API documentation is at `/docs`.

Run the manual scenario from the repository root:

```bash
.venv/bin/python scripts/demo_scenario.py
```

**Cost warning:** the demo sends real requests to Anthropic. It uses an in-process `TestClient`
and the configured provider, so no separately running server is needed. It analyses a suspicious
login, follows up with confirmed travel/new laptop/successful MFA, then repeats with a counterfactual
where MFA failed, the device is unknown and travel is denied. It prints before/after severity,
`severity_changed` and reasoning. Actual model judgements may vary; repairs can add paid calls.

## Known limitations and production needs

- `X-Analyst-ID` is a trusted client header, **not real authentication**. Production identity must
  come from a verified token or equivalent authentication system.
- The in-memory store is per process and designed for one event loop. Restarting loses history;
  multiple workers need a shared store with coordinated turn locking and appropriate persistence.
- Body size checks rely on `Content-Length`. Chunked bodies bypass this limit and need a reverse
  proxy body limit (for example nginx `client_max_body_size`).
- SSE prose is provisional until a valid final assessment arrives. Deltas already sent cannot be
  retracted if the final assessment fails. Clients must handle `error` and disconnects explicitly.
- The stream request log is written at header time; use `stream_end` metadata for later failures.
- Busy incidents can temporarily exceed the LRU cap, and required context can exceed the character
  budget. These limits do not guarantee a hard process-memory or token ceiling.
- Schema validation and injection mitigations do not guarantee correct triage. Analyst review and
  real-model evaluation remain necessary before operational decisions.

## Project layout

```text
app/
  config.py         environment settings and limits
  schemas.py        alert, assessment and API models
  prompts.py        system instructions and tagged evidence rendering
  analysis.py       initial analysis validation and repair
  store.py          structured incidents, leases and LRU eviction
  turn.py           shared chat/stream turn and commit logic
  splitter.py       incremental prose/assessment separation
  main.py           endpoints, lifespan, dependencies and HTTP/SSE errors
  logging_utils.py  metadata formatting and analyst pseudonyms
  request_context.py per-request logging context
  llm/
    base.py         provider-independent protocol and errors
    anthropic.py    SDK adapter, retries, deadlines and error translation
    fake.py         scripted offline client
tests/              offline checks and opt-in live scenario
scripts/
  demo_scenario.py  manual paid-provider scenario and counterfactual
```
