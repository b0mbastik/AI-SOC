"""Streaming boundaries must never expose the assessment as prose."""

import pytest

from app.splitter import CLOSE_TAG, OPEN_TAG, AssessmentSplitter, SplitResult, extract_assessment

ASSESSMENT = '{"severity": "HIGH"}'
PROSE = "  Investigate this alert. \n"
REPLY = f"{PROSE}{OPEN_TAG} \n{ASSESSMENT}\t{CLOSE_TAG} ignored"


def split_chunks(chunks: list[str], limit: int = 1000) -> tuple[list[str], SplitResult]:
    splitter = AssessmentSplitter(limit)
    outputs = [splitter.feed(chunk) for chunk in chunks]
    tail, result = splitter.finish()
    outputs.append(tail)
    return outputs, result


def test_whole_reply():
    outputs, result = split_chunks([REPLY])
    assert outputs == [PROSE.strip(), ""]
    assert result == SplitResult(assessment=ASSESSMENT, overflow=False)


def test_one_character_per_chunk():
    outputs, result = split_chunks(list(REPLY))
    assert "".join(outputs) == PROSE.strip()
    assert result == SplitResult(assessment=ASSESSMENT, overflow=False)


@pytest.mark.parametrize("position", range(len(OPEN_TAG) + 1))
def test_opening_tag_split_at_every_position(position):
    splitter = AssessmentSplitter(1000)
    assert splitter.feed(PROSE + OPEN_TAG[:position]) == PROSE.strip()
    assert splitter.feed(OPEN_TAG[position:] + ASSESSMENT + CLOSE_TAG) == ""
    assert splitter.finish() == ("", SplitResult(ASSESSMENT, False))


@pytest.mark.parametrize("position", range(len(REPLY) + 1))
def test_reply_split_at_every_position(position):
    outputs, result = split_chunks([REPLY[:position], REPLY[position:]])
    assert "".join(outputs) == PROSE.strip()
    assert result == SplitResult(ASSESSMENT, False)


def test_less_than_sign_is_prose():
    splitter = AssessmentSplitter(1000)
    assert splitter.feed("a <") == "a"
    assert splitter.feed(" b") == " < b"
    assert splitter.feed(" <assessX>") == " <assessX>"
    assert splitter.finish() == ("", SplitResult(None, False))


def test_trailing_text_and_later_blocks_are_ignored():
    splitter = AssessmentSplitter(len(ASSESSMENT))
    assert splitter.feed(f"Answer{OPEN_TAG}{ASSESSMENT}{CLOSE_TAG}trailing") == "Answer"
    assert splitter.feed(f"{OPEN_TAG}other{CLOSE_TAG}" * 100) == ""
    assert splitter.finish() == ("", SplitResult(ASSESSMENT, False))


def test_only_first_opening_tag_counts():
    outputs, result = split_chunks([f"Answer{OPEN_TAG}nested{OPEN_TAG}{CLOSE_TAG}"])
    assert "".join(outputs) == "Answer"
    assert result == SplitResult(f"nested{OPEN_TAG}", False)


def test_missing_close_tag():
    outputs, result = split_chunks([f"Answer{OPEN_TAG}{ASSESSMENT}"])
    assert "".join(outputs) == "Answer"
    assert result == SplitResult(None, False)


@pytest.mark.parametrize("prose", ["", " \n\t", " Answer \n", "a < b", " <asse", "a <assessment"])
def test_no_opening_tag(prose):
    outputs, result = split_chunks(list(prose))
    assert "".join(outputs) == prose.strip()
    assert result == SplitResult(None, False)


@pytest.mark.parametrize("as_characters", [False, True])
@pytest.mark.parametrize("close", ["", CLOSE_TAG])
def test_overflow(as_characters, close):
    reply = f"Answer{OPEN_TAG}{ASSESSMENT}{close}ignored"
    chunks = list(reply) if as_characters else [reply]
    outputs, result = split_chunks(chunks, limit=len(ASSESSMENT) - 1)
    assert "".join(outputs) == "Answer"
    assert result == SplitResult(None, True)


def test_overflow_stops_accumulating():
    splitter = AssessmentSplitter(2)
    assert splitter.feed(f"Answer{OPEN_TAG}abc") == "Answer"
    assert splitter.feed(f"ignored{CLOSE_TAG}more prose") == ""
    assert splitter.finish() == ("", SplitResult(None, True))


@pytest.mark.parametrize("limit", [0, 1, len(ASSESSMENT)])
def test_exact_buffer_limit_excludes_delimiters(limit):
    assessment = ASSESSMENT[:limit]
    outputs, result = split_chunks(list(f"{OPEN_TAG}{assessment}{CLOSE_TAG}"), limit)
    assert "".join(outputs) == ""
    assert result == SplitResult(assessment, False)


def test_buffer_limit_counts_whitespace_before_stripping():
    outputs, result = split_chunks([f"{OPEN_TAG}  {{}}  {CLOSE_TAG}"], limit=2)
    assert "".join(outputs) == ""
    assert result == SplitResult(None, True)


def test_unfinished_close_prefix_counts_as_content_at_finish():
    outputs, result = split_chunks([f"{OPEN_TAG}ab</assess"], limit=2)
    assert "".join(outputs) == ""
    assert result == SplitResult(None, True)


def test_false_close_prefix_counts_as_content():
    outputs, result = split_chunks([OPEN_TAG + "ab</asse", "X"], limit=2)
    assert "".join(outputs) == ""
    assert result == SplitResult(None, True)


@pytest.mark.parametrize("prose", ["", " \n\t", " \n Answer\t", " a \t b\n c \r\n", "a < b "])
@pytest.mark.parametrize("tagged", [False, True])
def test_whitespace_invariant(prose, tagged):
    reply = prose + (f"{OPEN_TAG}  {{}} \n{CLOSE_TAG}" if tagged else "")
    outputs, result = split_chunks(list(reply))
    assert "".join(outputs) == prose.strip()
    assert result == SplitResult("{}" if tagged else None, False)


def test_whitespace_waits_for_non_whitespace_prose():
    splitter = AssessmentSplitter(1000)
    assert splitter.feed(" \n") == ""
    assert splitter.feed("first \t") == "first"
    assert splitter.feed("\n") == ""
    assert splitter.feed("second  ") == " \t\nsecond"
    assert splitter.finish() == ("", SplitResult(None, False))


@pytest.mark.parametrize("reply", [ASSESSMENT, f" \n{ASSESSMENT}\t "])
def test_extract_bare_json(reply):
    assert extract_assessment(reply, 1000) == ASSESSMENT


def test_extract_tagged_reply():
    assert extract_assessment(REPLY, 1000) == ASSESSMENT


@pytest.mark.parametrize(
    "reply, limit",
    [
        ("ordinary prose", 1000),
        (f"{OPEN_TAG}{ASSESSMENT}", 1000),
        (f"{{}}{OPEN_TAG}{ASSESSMENT}{CLOSE_TAG}", 1),
    ],
)
def test_extract_invalid_reply(reply, limit):
    assert extract_assessment(reply, limit) is None
