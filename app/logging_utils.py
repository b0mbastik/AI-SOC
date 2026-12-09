"""Content-free request logging helpers."""

import hashlib
import hmac
import json
import logging
import secrets

from app.config import settings

logger = logging.getLogger("app.request")
_process_key = secrets.token_bytes(32)


def pseudonymise(analyst_id: str) -> str:
    key = settings.log_pseudonym_key.encode() or _process_key
    return hmac.new(key, analyst_id.encode(), hashlib.sha256).hexdigest()[:16]


def format_fields(**fields) -> str:
    pairs = []
    for key, value in fields.items():
        if value is None:
            continue
        value = str(value)
        if any(character.isspace() for character in value) or '"' in value or "\\" in value:
            value = json.dumps(value)
        pairs.append(f"{key}={value}")
    return " ".join(pairs)
