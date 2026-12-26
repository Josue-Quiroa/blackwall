"""Tests for PAYG budget pricing table, fail-closed unpriced guard, and shared ledger."""

import concurrent.futures
import json
import logging
import os
from unittest.mock import patch

import pytest

from pentestagent.llm.budget import (
    BudgetCircuitBreaker,
    BudgetExceededError,
    BudgetLimits,
    PricingTable,
    estimate_call_cost,
)

_BUDGET_ENV_KEYS = (
    "MAX_COST_USD",
    "PENTESTAGENT_MAX_COST_USD",
    "MAX_STEPS",
    "PENTESTAGENT_MAX_STEPS",
    "PENTESTAGENT_PRICING_FILE",
    "PENTESTAGENT_MODEL_PRICING_JSON",
    "PENTESTAGENT_BUDGET_LEDGER",
    "INPUT_COST_PER_MILLION",
    "OUTPUT_COST_PER_MILLION",
    "COST_PER_MILLION",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
)


def _clean_env(**overrides: str) -> dict[str, str]:
    base = {k: v for k, v in os.environ.items() if k not in _BUDGET_ENV_KEYS}
    base.update(overrides)
    return base


_EXPECTED_NANOGPT_RATES = [
    ("z-ai/glm-5.3-flash-cybersecurity", 0.15, 0.50),
    ("z-ai/glm-5.3-flash-apex-abliterated", 0.15, 0.50),
    ("z-ai/glm-5.3-flash-uncensored", 0.20, 0.80),
    ("z-ai/glm-5.3-uncensored", 0.55, 1.40),
    ("z-ai/glm-5.3:thinking", 0.60, 1.10),
    ("deepseek/deepseek-v4.1-flash-1214-uncensored", 0.165, 0.66),
    ("openuncensored/deepseek-v4.1-flash-1214-uncensored", 0.12, 0.45),
    ("dealignai/qwen4-35b-a3b-abliterated", 0.05, 0.16),
    ("orca/orcacyber-zero-1.5", 3.00, 7.50),
]


@pytest.mark.parametrize("model,in_rate,out_rate", _EXPECTED_NANOGPT_RATES)
@pytest.mark.parametrize("prefix", ["", "openai/"])
def test_default_nanogpt_rates_match_with_and_without_openai_prefix(
    model, in_rate, out_rate, prefix
):
    full_model = f"{prefix}{model}".upper()  # verify case-insensitive matching
    table = PricingTable.from_sources()
    prompt_tokens = 200_000
    completion_tokens = 100_000
    expected = (prompt_tokens * in_rate + completion_tokens * out_rate) / 1_000_000.0

    with (
        patch.dict(os.environ, _clean_env(), clear=True),
        patch("litellm.completion_cost", return_value=0.0),
        patch("litellm.cost_per_token", side_effect=Exception("unknown model")),
    ):
        cost, source = estimate_call_cost(
            full_model, prompt_tokens, completion_tokens, pricing_table=table
        )

    assert source == "pricing_table"
    assert cost == pytest.approx(expected, rel=1e-9)


def test_pricing_file_and_inline_env_override_and_glob_specificity(tmp_path):
    pricing_file = tmp_path / "pricing.json"
    pricing_file.write_text(
        json.dumps(
            {
                "openai/z-ai/glm-5.3-*": {"input": 1.0, "output": 2.0},
                "openai/z-ai/glm-5.3-flash-*": {
                    "input_per_million": 0.4,
                    "output_per_million": 0.8,
                },
            }
        ),
        encoding="utf-8",
    )
    inline = json.dumps(
        {
            "deepseek/deepseek-v4.1-*": {"input": 0.3, "output": 0.9},
            "openai/z-ai/glm-5.3-flash-cybersecurity": {"input": 0.11, "output": 0.22},
        }
    )
    env = _clean_env(
        PENTESTAGENT_PRICING_FILE=str(pricing_file),
        PENTESTAGENT_MODEL_PRICING_JSON=inline,
    )
    with patch.dict(os.environ, env, clear=True):
        table = PricingTable.from_sources()
        # Inline exact overrides file glob.
        cost_exact, src_exact = estimate_call_cost(
            "openai/z-ai/glm-5.3-flash-cybersecurity",
            1_000_000,
            1_000_000,
            pricing_table=table,
        )
        assert src_exact == "pricing_table"
        assert cost_exact == pytest.approx(0.33)

        # More-specific file glob beats broader file glob.
        cost_flash, _ = estimate_call_cost(
            "openai/z-ai/glm-5.3-flash-custom",
            1_000_000,
            1_000_000,
            pricing_table=table,
        )
        assert cost_flash == pytest.approx(1.2)

        # Inline glob matches both with and without openai/ prefix.
        cost_ds, _ = estimate_call_cost(
            "openai/deepseek/deepseek-v4.1-experimental",
            1_000_000,
            1_000_000,
            pricing_table=table,
        )
        assert cost_ds == pytest.approx(1.2)


def test_env_flat_rate_fallback():
    env_split = _clean_env(
        INPUT_COST_PER_MILLION="2.0",
        OUTPUT_COST_PER_MILLION="6.0",
    )
    with (
        patch.dict(os.environ, env_split, clear=True),
        patch("litellm.completion_cost", side_effect=Exception("unknown")),
        patch("litellm.cost_per_token", side_effect=Exception("unknown")),
    ):
        cost, source = estimate_call_cost(
            "openai/custom/unknown-model", 500_000, 500_000
        )
    assert source == "env_rate"
    assert cost == pytest.approx(4.0)

    env_unified = _clean_env(COST_PER_MILLION="5.0")
    with (
        patch.dict(os.environ, env_unified, clear=True),
        patch("litellm.completion_cost", return_value=0.0),
        patch("litellm.cost_per_token", side_effect=Exception("unknown")),
    ):
        cost2, source2 = estimate_call_cost(
            "openai/custom/unknown-model", 200_000, 300_000
        )
    assert source2 == "env_rate"
    assert cost2 == pytest.approx(2.5)


def test_litellm_cost_used_for_known_model_and_falls_back_when_zero():
    with (
        patch.dict(os.environ, _clean_env(), clear=True),
        patch("litellm.completion_cost", return_value=0.042),
    ):
        cost, source = estimate_call_cost(
            "gpt-4o", 1000, 500, response={"id": "resp-1"}
        )
    assert source == "litellm"
    assert cost == pytest.approx(0.042)

    with (
        patch.dict(os.environ, _clean_env(), clear=True),
        patch("litellm.completion_cost", return_value=0.0),
        patch("litellm.cost_per_token", side_effect=Exception("unknown")),
    ):
        cost2, source2 = estimate_call_cost(
            "openai/z-ai/glm-5.3-flash-cybersecurity",
            1_000_000,
            0,
            response={"id": "resp-2"},
        )
    assert source2 == "pricing_table"
    assert cost2 == pytest.approx(0.15)


def test_unpriced_model_fails_closed_when_max_cost_active():
    breaker = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=1.0),
        pricing_table=PricingTable.from_sources(include_defaults=True),
    )
    with (
        patch.dict(os.environ, _clean_env(), clear=True),
        patch("litellm.completion_cost", return_value=0.0),
        patch("litellm.cost_per_token", side_effect=Exception("unknown model")),
    ):
        with pytest.raises(BudgetExceededError) as exc_info:
            breaker.check_before_call(model="openai/mystery/expensive-99b")

    assert exc_info.value.limit_type == "unpriced_model"
    assert "mystery/expensive-99b" in exc_info.value.reason


def test_unpriced_model_allowed_with_warning_when_max_cost_not_configured(caplog):
    breaker = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_steps=5),
        pricing_table=PricingTable.from_sources(include_defaults=True),
    )
    with (
        caplog.at_level(logging.WARNING, logger="pentestagent.llm.budget"),
        patch.dict(os.environ, _clean_env(), clear=True),
        patch("litellm.completion_cost", return_value=0.0),
        patch("litellm.cost_per_token", side_effect=Exception("unknown model")),
    ):
        breaker.check_before_call(model="openai/mystery/free-local")
        rec = breaker.record_call(
            model="openai/mystery/free-local",
            prompt_tokens=100,
            completion_tokens=50,
        )

    assert rec.cost_usd == 0.0
    assert rec.pricing_source == "zero_unknown"
    assert any("mystery/free-local" in m for m in caplog.messages)


@pytest.mark.parametrize("bad_cost", [0, -0.5, float("nan"), float("inf"), "abc"])
def test_invalid_max_cost_usd_fails_closed(bad_cost):
    with patch.dict(os.environ, _clean_env(MAX_COST_USD=str(bad_cost)), clear=True):
        with pytest.raises(ValueError):
            BudgetCircuitBreaker.from_env_and_cli()


@pytest.mark.parametrize("bad_steps", [0, -3, "abc", 1.5])
def test_invalid_max_steps_fails_closed(bad_steps):
    if isinstance(bad_steps, float):
        with pytest.raises(ValueError):
            BudgetLimits(max_steps=bad_steps)  # type: ignore[arg-type]
    else:
        with patch.dict(os.environ, _clean_env(MAX_STEPS=str(bad_steps)), clear=True):
            with pytest.raises(ValueError):
                BudgetCircuitBreaker.from_env_and_cli()


def test_secret_safe_traces_and_ledger(tmp_path, caplog):
    ledger_path = tmp_path / "budget.json"
    env = _clean_env(
        OPENAI_API_KEY="sk-super-secret-999",
        ANTHROPIC_API_KEY="sk-ant-secret-888",
        MAX_COST_USD="1.0",
    )
    fake_response = {
        "headers": {
            "Authorization": "Bearer sk-super-secret-999",
            "x-api-key": "sk-ant-secret-888",
        }
    }
    with (
        caplog.at_level(logging.INFO, logger="pentestagent.llm.budget"),
        patch.dict(os.environ, env, clear=True),
        patch("litellm.completion_cost", return_value=0.0),
        patch("litellm.cost_per_token", side_effect=Exception("unknown")),
    ):
        breaker = BudgetCircuitBreaker.from_env_and_cli(ledger_path=ledger_path)
        breaker.record_call(
            model="openai/z-ai/glm-5.3-flash-cybersecurity",
            prompt_tokens=1000,
            completion_tokens=500,
            response=fake_response,
        )
        snap_text = json.dumps(breaker.snapshot().to_dict())

    ledger_text = ledger_path.read_text(encoding="utf-8")
    combined = "\n".join(caplog.messages) + "\n" + snap_text + "\n" + ledger_text
    for forbidden in (
        "sk-super-secret-999",
        "sk-ant-secret-888",
        "Authorization",
        "Bearer",
        "x-api-key",
    ):
        assert forbidden not in combined


def test_shared_ledger_concurrent_updates_preserve_all_records(tmp_path):
    ledger_path = tmp_path / "shared_budget.json"
    b1 = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=10.0, max_steps=100),
        ledger_path=ledger_path,
        actor="parent",
    )
    b2 = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=10.0, max_steps=100),
        ledger_path=ledger_path,
        actor="child_1",
    )

    def _worker(args):
        breaker, idx = args
        breaker.record_call(
            model="openai/z-ai/glm-5.3-flash-cybersecurity",
            prompt_tokens=1000,
            completion_tokens=1000,
            source=f"gen_{idx}",
        )

    with (
        patch.dict(os.environ, _clean_env(), clear=True),
        patch("litellm.completion_cost", return_value=0.0),
        patch("litellm.cost_per_token", side_effect=Exception("unknown")),
    ):
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            tasks = [(b1 if i % 2 == 0 else b2, i) for i in range(20)]
            list(pool.map(_worker, tasks))

    snap1 = b1.snapshot()
    snap2 = b2.snapshot()
    expected_cost = 20 * ((1000 * 0.15 + 1000 * 0.50) / 1_000_000.0)
    assert snap1.total_steps == 20
    assert snap2.total_steps == 20
    assert snap1.total_cost_usd == pytest.approx(expected_cost)
    assert snap2.total_cost_usd == pytest.approx(expected_cost)
    assert (tmp_path / "shared_budget.json.lock").exists()
