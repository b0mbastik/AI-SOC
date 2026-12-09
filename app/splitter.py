"""Incrementally separate streamed prose from a buffered assessment."""

from dataclasses import dataclass

OPEN_TAG = "<assessment>"
CLOSE_TAG = "</assessment>"


@dataclass(frozen=True)
class SplitResult:
    assessment: str | None
    overflow: bool


def _tag_prefix_length(text: str, tag: str) -> int:
    for length in range(min(len(text), len(tag) - 1), 0, -1):
        if text.endswith(tag[:length]):
            return length
    return 0


class AssessmentSplitter:
    def __init__(self, max_buffer_chars: int) -> None:
        self._max_buffer_chars = max_buffer_chars
        self._pending = ""
        self._started = False
        self._opened = False
        self._closed = False
        self._buffer = ""
        self._overflow = False

    def feed(self, chunk: str) -> str:
        if self._closed or self._overflow:
            return ""
        if self._opened:
            self._buffer_assessment(chunk)
            return ""

        text = self._pending + chunk
        opening = text.find(OPEN_TAG)
        if opening >= 0:
            self._opened = True
            prose = text[:opening]
            self._pending = ""
            self._buffer_assessment(text[opening + len(OPEN_TAG) :])
        else:
            # A possible opening tag must stay private until it can be disambiguated.
            prefix_length = _tag_prefix_length(text, OPEN_TAG)
            boundary = len(text) - prefix_length
            prose = text[:boundary]
            self._pending = text[boundary:]

        if not self._started:
            prose = prose.lstrip()
        emitted = prose.rstrip()
        if not self._opened:
            self._pending = prose[len(emitted) :] + self._pending
        self._started = self._started or bool(emitted)
        return emitted

    def _buffer_assessment(self, chunk: str) -> None:
        text = self._buffer + chunk
        closing = text.find(CLOSE_TAG)
        if closing >= 0:
            self._closed = True
            text = text[:closing]
            content_length = len(text)
        else:
            # Closing delimiters do not consume the assessment content budget.
            content_length = len(text) - _tag_prefix_length(text, CLOSE_TAG)
        if content_length > self._max_buffer_chars:
            self._overflow = True
            self._buffer = ""
        else:
            self._buffer = text

    def finish(self) -> tuple[str, SplitResult]:
        prose = ""
        if not self._opened:
            prose = self._pending.rstrip()
            if not self._started:
                prose = prose.lstrip()
            self._pending = ""
        elif not self._closed and len(self._buffer) > self._max_buffer_chars:
            # An unfinished closing delimiter is content if the reply ends here.
            self._overflow = True
            self._buffer = ""
        assessment = self._buffer.strip() if self._closed and not self._overflow else None
        return prose, SplitResult(assessment=assessment, overflow=self._overflow)


def extract_assessment(text: str, max_buffer_chars: int) -> str | None:
    splitter = AssessmentSplitter(max_buffer_chars)
    splitter.feed(text)
    _, result = splitter.finish()
    stripped = text.strip()
    if OPEN_TAG not in text and stripped.startswith("{"):
        return stripped
    return result.assessment
