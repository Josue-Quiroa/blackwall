"""Offline tests for ConversationMemory and LLM token utility fallbacks."""

from unittest.mock import AsyncMock

import pytest

from pentestagent.llm.memory import ConversationMemory
from pentestagent.llm.utils import count_tokens, truncate_to_tokens


def _msg(role: str, content: str) -> dict:
    return {"role": role, "content": content}


def test_encoder_falls_back_once_when_tiktoken_fails_offline(monkeypatch):
    """Offline tiktoken failure should fall back once and not retry per call."""
    import tiktoken

    call_count = 0

    def fail_get_encoding(name: str):
        nonlocal call_count
        call_count += 1
        raise ConnectionError(f"offline: cannot download {name}")

    monkeypatch.setattr(tiktoken, "get_encoding", fail_get_encoding)

    mem = ConversationMemory(max_tokens=1000, reserve_ratio=0.8)
    messages = [
        _msg("user", "scan target 10.0.0.1 for open ports"),
        _msg("assistant", "starting port scan now"),
    ]

    total = mem.get_total_tokens(messages)
    result = mem.get_messages(messages)
    fits = mem.fits_in_context(messages)

    assert total > 0
    assert result == messages
    assert fits is True
    assert mem.encoder is None
    assert call_count == 1


@pytest.mark.asyncio
async def test_get_messages_with_summary_works_offline_with_cache_and_incremental_delta(
    monkeypatch,
):
    """Summary caching and incremental delta must work offline without tiktoken."""
    import tiktoken

    def fail_get_encoding(name: str):
        raise ConnectionError(f"offline: cannot download {name}")

    monkeypatch.setattr(tiktoken, "get_encoding", fail_get_encoding)

    mem = ConversationMemory(
        max_tokens=200,
        reserve_ratio=1.0,
        recent_to_keep=2,
        summarize_threshold=0.1,
    )
    llm_call = AsyncMock(return_value="first-summary")
    history = [_msg("user", f"msg-{i} " + "word " * 20) for i in range(10)]

    await mem.get_messages_with_summary(history, llm_call)
    assert llm_call.call_count == 1

    # Same history reuses cached summary.
    await mem.get_messages_with_summary(history, llm_call)
    assert llm_call.call_count == 1

    # Appending one message summarizes only the newly aged-out message.
    llm_call.return_value = "second-summary"
    history.append(_msg("user", "msg-10 " + "word " * 20))
    result = await mem.get_messages_with_summary(history, llm_call)

    assert llm_call.call_count == 2
    second_prompt = llm_call.call_args_list[1].args[0]
    assert "msg-8" in second_prompt
    assert "msg-0" not in second_prompt
    summary_text = result[0]["content"]
    assert "first-summary" in summary_text
    assert "second-summary" in summary_text


def test_llm_utils_count_and_truncate_fall_back_offline(monkeypatch):
    """count_tokens and truncate_to_tokens must fall back locally when offline."""
    import tiktoken

    def fail_get_encoding(name: str):
        raise ConnectionError(f"offline: cannot download {name}")

    monkeypatch.setattr(tiktoken, "get_encoding", fail_get_encoding)

    counted = count_tokens("hello world from blackwall")
    assert counted == int(4 * 1.3)

    truncated = truncate_to_tokens("one two three four five six", max_tokens=3)
    assert truncated == "one two"
