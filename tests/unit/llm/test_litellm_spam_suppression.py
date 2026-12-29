"""Unit tests verifying LiteLLM stdout spam suppression during cost lookup."""

from __future__ import annotations

import os
from unittest.mock import patch

from pentestagent.llm.budget import _litellm_cost


def test_litellm_cost_suppresses_provider_list_stdout(capsys):
    def _noisy_completion_cost(*args, **kwargs):
        print("Provider List: https://docs.litellm.ai/docs/providers")
        return 0.0

    def _noisy_cost_per_token(*args, **kwargs):
        print("Provider List: https://docs.litellm.ai/docs/providers")
        raise ValueError("unknown model")

    env = {k: v for k, v in os.environ.items() if k != "PENTESTAGENT_DEBUG"}
    with (
        patch.dict(os.environ, env, clear=True),
        patch("litellm.completion_cost", side_effect=_noisy_completion_cost),
        patch("litellm.cost_per_token", side_effect=_noisy_cost_per_token),
    ):
        cost = _litellm_cost(
            "openai/z-ai/glm-5.3-flash-cybersecurity",
            1000,
            500,
            response={"id": "r1"},
        )

    captured = capsys.readouterr()
    assert cost is None
    assert "Provider List" not in captured.out
