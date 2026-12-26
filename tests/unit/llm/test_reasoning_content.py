"""Tests for preserving provider reasoning_content across turns."""

from types import SimpleNamespace

import pytest

from pentestagent.agents.base_agent import AgentMessage, BaseAgent, ToolResult
from pentestagent.llm.config import ModelConfig
from pentestagent.llm.llm import LLM, LLMResponse
from pentestagent.llm.memory import ConversationMemory
from pentestagent.tools import Tool, ToolSchema


@pytest.fixture(autouse=True)
def _offline_tiktoken(monkeypatch):
    """Avoid tiktoken network downloads in unit tests."""
    import tiktoken

    def _fail_get_encoding(name: str):
        raise OSError(f"offline test: cannot download {name}")

    monkeypatch.setattr(tiktoken, "get_encoding", _fail_get_encoding)


class _DummyAgent(BaseAgent):
    def get_system_prompt(self, mode: str = "agent") -> str:
        return "system"


@pytest.mark.asyncio
async def test_generate_captures_reasoning_content():
    async def fake_acompletion(**kwargs):
        message = SimpleNamespace(
            content="answer",
            tool_calls=None,
            reasoning_content="step-by-step reasoning",
        )
        choice = SimpleNamespace(message=message, finish_reason="stop")
        return SimpleNamespace(choices=[choice], usage=None, model=kwargs["model"])

    llm = LLM.__new__(LLM)
    llm.model = "openai/deepseek-v4-flash"
    llm.config = ModelConfig()
    llm.memory = ConversationMemory(max_tokens=100_000)
    llm._litellm = SimpleNamespace(acompletion=fake_acompletion)

    response = await llm.generate(
        system_prompt="system",
        messages=[{"role": "user", "content": "hello"}],
    )

    assert response.reasoning_content == "step-by-step reasoning"


def test_agent_message_roundtrips_reasoning_content():
    message = AgentMessage(
        role="assistant",
        content="",
        reasoning_content="hidden chain",
    )

    llm_message = message.to_llm_format()
    assert llm_message["reasoning_content"] == "hidden chain"

    restored = AgentMessage.from_dict(message.to_dict())
    assert restored.reasoning_content == "hidden chain"

    plain = AgentMessage(role="assistant", content="plain")
    assert "reasoning_content" not in plain.to_llm_format()


@pytest.mark.asyncio
async def test_assist_loop_keeps_reasoning_content_in_history():
    async def fake_generate(**kwargs):
        return LLMResponse(
            content="answer",
            tool_calls=None,
            usage=None,
            reasoning_content="chain to preserve",
        )

    agent = object.__new__(_DummyAgent)
    agent.tools = []
    agent.suggested_tools = []
    agent.conversation_history = []
    agent.state_manager = SimpleNamespace(transition_to=lambda state: None)
    agent.llm = SimpleNamespace(generate=fake_generate)

    messages = [msg async for msg in agent._assist_loop()]

    assert messages[-1].reasoning_content == "chain to preserve"
    llm_history = agent._format_messages_for_llm()
    assert llm_history[-1]["reasoning_content"] == "chain to preserve"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("message", "expected"),
    [
        (
            SimpleNamespace(
                content="ok",
                tool_calls=None,
                reasoning_content=None,
                reasoning="glm reasoning",
            ),
            "glm reasoning",
        ),
        (
            SimpleNamespace(
                content="ok",
                tool_calls=None,
                provider_specific_fields={"reasoning_content": "psf deepseek"},
            ),
            "psf deepseek",
        ),
        (
            SimpleNamespace(
                content="ok",
                tool_calls=None,
                provider_specific_fields={"reasoning": "psf glm"},
            ),
            "psf glm",
        ),
        (
            SimpleNamespace(
                content="ok",
                tool_calls=None,
                model_extra={"reasoning_content": "extra reasoning"},
            ),
            "extra reasoning",
        ),
        (
            SimpleNamespace(
                content="ok",
                tool_calls=None,
                reasoning_content="primary",
                reasoning="secondary",
            ),
            "primary",
        ),
    ],
)
async def test_generate_extracts_reasoning_from_openai_compatible_fallback_fields(
    message, expected
):
    async def fake_acompletion(**kwargs):
        choice = SimpleNamespace(message=message, finish_reason="stop")
        return SimpleNamespace(choices=[choice], usage=None, model=kwargs["model"])

    llm = LLM.__new__(LLM)
    llm.model = "openai/deepseek-reasoner"
    llm.config = ModelConfig(openai_api_base="https://nano-gpt.com/api/v1")
    llm.memory = ConversationMemory(max_tokens=100_000)
    llm._litellm = SimpleNamespace(acompletion=fake_acompletion)

    response = await llm.generate(
        system_prompt="system",
        messages=[{"role": "user", "content": "hello"}],
    )

    assert response.reasoning_content == expected


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("model", "reasoning_field"),
    [
        ("openai/deepseek-reasoner", "reasoning_content"),
        ("openai/zai-org/GLM-4.7", "reasoning"),
    ],
)
async def test_multiturn_tool_calling_preserves_and_forwards_reasoning_content_on_nanogpt(
    model, reasoning_field
):
    captured_calls = []

    async def fake_acompletion(**kwargs):
        captured_calls.append(kwargs)
        if len(captured_calls) == 1:
            msg_kwargs = {
                "content": "",
                "tool_calls": [
                    SimpleNamespace(
                        id="call_1",
                        function=SimpleNamespace(
                            name="echo_tool",
                            arguments='{"target": "10.0.0.1"}',
                        ),
                    )
                ],
                reasoning_field: "step 1: scan port 80",
            }
            choice = SimpleNamespace(
                message=SimpleNamespace(**msg_kwargs),
                finish_reason="tool_calls",
            )
            return SimpleNamespace(choices=[choice], usage=None, model=model)

        msg_kwargs = {
            "content": "Port 80 is open.",
            "tool_calls": None,
            reasoning_field: "step 2: summarize",
        }
        choice = SimpleNamespace(
            message=SimpleNamespace(**msg_kwargs),
            finish_reason="stop",
        )
        return SimpleNamespace(choices=[choice], usage=None, model=model)

    llm = LLM.__new__(LLM)
    llm.model = model
    llm.config = ModelConfig(openai_api_base="https://nano-gpt.com/api/v1")
    llm.memory = ConversationMemory(max_tokens=100_000)
    llm._litellm = SimpleNamespace(acompletion=fake_acompletion)

    async def _echo(arguments: dict, runtime) -> str:
        return "port 80 open"

    dummy_tool = Tool(
        name="echo_tool",
        description="Echo test tool",
        schema=ToolSchema(properties={"target": {"type": "string"}}, required=["target"]),
        execute_fn=_echo,
        category="test",
    )

    async def _fake_execute_tools(tool_calls):
        return [
            ToolResult(
                tool_call_id="call_1",
                tool_name="echo_tool",
                result="port 80 open",
                success=True,
            )
        ]

    agent = object.__new__(_DummyAgent)
    agent.llm = llm
    agent.tools = [dummy_tool]
    agent.suggested_tools = []
    agent.conversation_history = []
    agent.state_manager = SimpleNamespace(transition_to=lambda state: None)
    agent._execute_tools = _fake_execute_tools

    _ = [msg async for msg in agent.interact("check target")]

    assert len(captured_calls) == 2
    assert captured_calls[0]["api_base"] == "https://nano-gpt.com/api/v1"
    assert captured_calls[1]["api_base"] == "https://nano-gpt.com/api/v1"

    turn2_messages = captured_calls[1]["messages"]
    assistant_idx = next(
        i
        for i, msg in enumerate(turn2_messages)
        if msg.get("role") == "assistant" and msg.get("tool_calls")
    )
    assistant_msg = turn2_messages[assistant_idx]
    assert assistant_msg["reasoning_content"] == "step 1: scan port 80"
    assert assistant_msg["tool_calls"][0]["id"] == "call_1"

    tool_msg = turn2_messages[assistant_idx + 1]
    assert tool_msg["role"] == "tool"
    assert tool_msg["tool_call_id"] == "call_1"

    assert agent.conversation_history[-1].reasoning_content == "step 2: summarize"
