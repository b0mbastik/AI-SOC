"""Central configuration. Every limit lives here, so tests and code share one source of truth.

Values can be overridden with environment variables (e.g. SOC_MAX_CHAT_MESSAGE_CHARS=2000)
or a .env file. Never hardcode secrets: the API key comes from the environment only.
"""

from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SOC_", env_file=".env", extra="ignore")

    # --- LLM provider ---
    anthropic_api_key: str = ""
    model: str = "claude-haiku-5-5"  # cheap + fast is right for triage while developing
    llm_effort: Literal["low", "medium", "high", "max"] = "low"  # output_config effort

    # --- Input limits (protect cost, latency and context window) ---
    max_request_bytes: int = 64 * 1024  # whole HTTP body, checked before JSON parsing
    max_field_chars: int = 500  # any single string field in an alert
    max_alert_fields: int = 50  # total keys in an alert
    max_chat_message_chars: int = 4000  # one analyst follow-up message
    max_incident_id_chars: int = 64

    # --- Output limits ---
    max_output_tokens: int = 1024
    max_analysis_text_chars: int = 1000  # category, summary, or one list item
    max_list_items: int = 10  # recommended_actions / missing_information
    max_answer_chars: int = 4000  # free-text chat answer cap
    max_assessment_chars: int = 8000  # buffered <assessment> block cap while streaming

    # --- History limits ---
    max_history_messages: int = 20  # stored analyst notes per incident; oldest dropped first
    max_incidents_per_analyst: int = 50  # per-analyst cap; least recently used incident evicted
    # Approximate prompt budget (~4 chars/token); trim older analyst notes to fit.
    history_prompt_budget_chars: int = 24000

    # --- Reliability ---
    llm_timeout_seconds: float = 30.0
    llm_max_retries: int = 3  # transport failures (timeouts, 429, 5xx)
    llm_deadline_seconds: float = 60.0  # overall request deadline covering SDK timeout × retries
    max_repair_attempts: int = 1  # model replied, but with invalid JSON / schema
    retry_after_seconds: int = 10  # Retry-After sent to clients when the provider rate-limits us

    log_pseudonym_key: str = ""  # keyed hash of analyst IDs; empty uses a random per-process key


settings = Settings()
