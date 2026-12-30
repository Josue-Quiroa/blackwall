"""Property-based & fuzzing tests (Hypothesis) for Phase 2 security audit.

Covers:
- pentestagent.interface.cli._parse_nested_json
- mcp_servers.ad_guardian_mcp._sanitize_evidence
- pentestagent.mcp.tools.format_mcp_result
- pentestagent.knowledge.rag.RAGEngine._chunk_text
- pentestagent.interface.conversation_store.ConversationStore (conv_id validation)

All Hypothesis tests use ``@settings(max_examples=50, deadline=None)``.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import mcp_servers.ad_guardian_mcp as adg
import pentestagent.interface.cli as cli_module
from pentestagent.agents.base_agent import AgentMessage
from pentestagent.interface.conversation_store import ConversationStore
from pentestagent.knowledge.rag import Document, RAGEngine
from pentestagent.mcp.tools import format_mcp_result

# ---------------------------------------------------------------------------
# Shared fuzzing strategies
# ---------------------------------------------------------------------------

_WINDOWS_DEVICE_NAMES: tuple[str, ...] = (
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
)
_WINDOWS_RESERVED_SET: frozenset[str] = frozenset(_WINDOWS_DEVICE_NAMES)
_STRICT_CONV_ID_RE = re.compile(r"\A[A-Za-z0-9_-]{1,128}\Z")

_WINDOWS_TRAVERSAL_SAMPLES: list[str] = [
    r"..\secret",
    r"..\..\secret",
    r"..\..\windows\win.ini",
    r"..\ ",
    r"C:\Windows\System32\drivers\etc\hosts",
    r"C:/temp/evil",
    r"\\?\C:\foo\bar",
    r"\\server\share\file",
    r"../..\a/b",
    r"a/b\c",
    r"foo..bar",
    r"trailing.",
    r"trailing ",
    "valid_id\n",
    "valid_id\r\n",
    "abc\x00def",
    "NUL",
    "nul",
    "CON",
    "PRN",
    "AUX",
    "COM1",
    "LPT1",
    "NUL.json",
    "con.txt",
    "COM9",
    "lpt9",
]

_WEIRD_UNICODE_SAMPLES: list[str] = [
    "",
    "\x00",
    "\x00\x01\x02\x7f",
    "\ud800",
    "\udfff",
    "prefix\ud800middle\udcffsuffix",
    "\u202e\u2066RTL\u2069",
    "e\u0301\u0302\u0303",
    "NaN",
    "Infinity",
    "-Infinity",
    '{"a": "b"}',
    "{" * 64,
    "}" * 64,
]

_fuzz_text = st.one_of(
    st.text(max_size=120),
    st.sampled_from(_WINDOWS_TRAVERSAL_SAMPLES + _WEIRD_UNICODE_SAMPLES),
    st.text(
        alphabet=st.characters(
            min_codepoint=0,
            max_codepoint=0xFFFF,
            categories=("Cc", "Cf", "Cs", "Mn", "Lu", "Ll", "Nd", "Po"),
        ),
        max_size=60,
    ),
)

_fuzz_scalars = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-10**12, max_value=10**12),
    st.floats(allow_nan=True, allow_infinity=True),
    _fuzz_text,
)

_fuzz_nested = st.recursive(
    _fuzz_scalars,
    lambda children: st.one_of(
        st.lists(children, max_size=5),
        st.dictionaries(_fuzz_text, children, max_size=5),
    ),
    max_leaves=25,
)


def _check_sanitized_invariants(
    obj: Any, *, max_str_len: int, max_depth: int, depth: int = 0
) -> None:
    assert depth <= max_depth + 2, f"Depth exceeded bound: {depth} > {max_depth + 2}"
    if isinstance(obj, str):
        assert (
            len(obj) <= max_str_len
        ), f"String length {len(obj)} exceeds bound {max_str_len}"
    elif isinstance(obj, list):
        for item in obj:
            _check_sanitized_invariants(
                item, max_str_len=max_str_len, max_depth=max_depth, depth=depth + 1
            )
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                assert (
                    len(k) <= max_str_len
                ), f"Key length {len(k)} exceeds bound {max_str_len}"
            _check_sanitized_invariants(
                v, max_str_len=max_str_len, max_depth=max_depth, depth=depth + 1
            )


def _build_deep_dict(levels: int, key: str = "child", leaf: Any = "ok") -> dict:
    obj: Any = leaf
    for _ in range(levels):
        obj = {key: obj}
    return obj


def _build_deep_list(levels: int, leaf: Any = "ok") -> list:
    obj: Any = leaf
    for _ in range(levels):
        obj = [obj]
    return obj


# ---------------------------------------------------------------------------
# 1. pentestagent/interface/cli.py :: _parse_nested_json
# ---------------------------------------------------------------------------


class TestFuzzParseNestedJson:
    @staticmethod
    @pytest.mark.timeout(30)
    @settings(max_examples=50, deadline=None)
    @given(payload=_fuzz_nested, max_depth=st.integers(min_value=0, max_value=12))
    def test_fuzz_arbitrary_nested_inputs_terminate(payload: Any, max_depth: int):
        res = cli_module._parse_nested_json(payload, max_depth=max_depth)
        assert res is not None or payload is None

    @staticmethod
    @pytest.mark.timeout(30)
    @settings(max_examples=50, deadline=None)
    @given(raw=_fuzz_text)
    def test_fuzz_arbitrary_strings_terminate(raw: str):
        res = cli_module._parse_nested_json(raw)
        if raw.strip() == "null":
            assert res is None
        else:
            assert res is not None or "null" in raw

    @pytest.mark.timeout(30)
    def test_deep_nested_containers_and_escaped_json(self):
        deep = _build_deep_dict(1300)
        res = cli_module._parse_nested_json(deep, max_depth=8)
        assert isinstance(res, dict)

        # 14 levels of escaped JSON (~16 KB); with max_depth=6 recursion stops early.
        escaped = json.dumps({"leaf": "end"})
        for _ in range(14):
            escaped = json.dumps({"nested": escaped})
        res_escaped = cli_module._parse_nested_json(escaped, max_depth=6)
        assert isinstance(res_escaped, dict)
        node: Any = res_escaped
        depth = 0
        while isinstance(node, dict) and "nested" in node:
            node = node["nested"]
            depth += 1
        assert depth <= 6
        assert isinstance(node, str)

        # Deep unescaped JSON string (1500 levels, ~9 KB).
        deep_json_str = '{"a":' * 1500 + "1" + "}" * 1500
        res_deep_str = cli_module._parse_nested_json(deep_json_str, max_depth=8)
        assert res_deep_str is not None

    @pytest.mark.timeout(30)
    def test_special_floats_and_windows_strings(self):
        payload = {
            "nan": float("nan"),
            "inf": float("inf"),
            "ninf": float("-inf"),
            "paths": _WINDOWS_TRAVERSAL_SAMPLES,
            "surrogate": "\ud800\udfff",
        }
        res = cli_module._parse_nested_json(payload)
        assert isinstance(res, dict)
        assert res["paths"] == _WINDOWS_TRAVERSAL_SAMPLES


# ---------------------------------------------------------------------------
# 2. mcp_servers/ad_guardian_mcp.py :: _sanitize_evidence
# ---------------------------------------------------------------------------


class TestFuzzSanitizeEvidence:
    @staticmethod
    @pytest.mark.timeout(30)
    @settings(max_examples=50, deadline=None)
    @given(
        payload=st.one_of(
            _fuzz_nested,
            st.dictionaries(
                st.text(min_size=0, max_size=adg.MAX_EVIDENCE_FIELD_CHARS + 200),
                st.text(min_size=0, max_size=adg.MAX_EVIDENCE_FIELD_CHARS + 200),
                max_size=2,
            ),
        )
    )
    def test_fuzz_arbitrary_evidence_bounded(payload: Any):
        max_depth = 32
        res = adg._sanitize_evidence(payload, _max_depth=max_depth)
        _check_sanitized_invariants(
            res,
            max_str_len=adg.MAX_EVIDENCE_FIELD_CHARS + 64,
            max_depth=max_depth,
        )

    @pytest.mark.timeout(30)
    def test_deep_nesting_and_cycles_bounded(self):
        deep = _build_deep_dict(1300)
        res = adg._sanitize_evidence(deep, _max_depth=16)
        _check_sanitized_invariants(
            res,
            max_str_len=adg.MAX_EVIDENCE_FIELD_CHARS + 64,
            max_depth=16,
        )
        assert "[max depth exceeded]" in json.dumps(res)

        cyc_dict: dict[str, Any] = {"label": "loop"}
        cyc_dict["self"] = cyc_dict
        assert adg._sanitize_evidence(cyc_dict)["self"] == "[circular reference]"

        cyc_list: list[Any] = ["item"]
        cyc_list.append(cyc_list)
        assert adg._sanitize_evidence(cyc_list)[1] == "[circular reference]"


# ---------------------------------------------------------------------------
# 3. pentestagent/mcp/tools.py :: format_mcp_result
# ---------------------------------------------------------------------------


_mcp_item = st.one_of(
    st.fixed_dictionaries(
        {"type": st.just("text"), "text": st.one_of(_fuzz_scalars, _fuzz_nested)}
    ),
    st.fixed_dictionaries(
        {
            "type": st.just("image"),
            "mimeType": st.one_of(st.none(), _fuzz_text),
            "data": st.one_of(_fuzz_scalars, _fuzz_nested),
        }
    ),
    st.fixed_dictionaries(
        {"type": st.just("resource"), "uri": st.one_of(_fuzz_scalars, _fuzz_nested)}
    ),
    _fuzz_nested,
)

_mcp_payload = st.one_of(
    st.lists(_mcp_item, max_size=6),
    st.fixed_dictionaries({"content": st.one_of(st.lists(_mcp_item, max_size=4), _fuzz_nested)}),
    _fuzz_nested,
)


class TestFuzzFormatMcpResult:
    @staticmethod
    @pytest.mark.timeout(30)
    @settings(max_examples=50, deadline=None)
    @given(payload=_mcp_payload)
    def test_fuzz_always_returns_string(payload: Any):
        res = format_mcp_result(payload)
        assert isinstance(res, str)

    @pytest.mark.timeout(30)
    def test_deep_nested_content_dict_bounded(self):
        deep_content = _build_deep_dict(1500, key="content", leaf="leaf")
        res = format_mcp_result(deep_content)
        assert isinstance(res, str)
        assert "max depth exceeded" in res

    @pytest.mark.timeout(30)
    def test_deep_nested_non_content_dict_no_recursion_error(self):
        deep_data = _build_deep_dict(1500, key="data", leaf="leaf")
        res = format_mcp_result(deep_data)
        assert isinstance(res, str)
        assert "max depth exceeded" in res

    @pytest.mark.timeout(30)
    def test_deep_nested_list_no_recursion_error(self):
        deep_list = _build_deep_list(1500, leaf="leaf")
        res = format_mcp_result(deep_list)
        assert isinstance(res, str)
        assert "max depth exceeded" in res

    @pytest.mark.timeout(30)
    def test_deep_nested_dict_inside_text_item_no_recursion_error(self):
        deep_data = _build_deep_dict(1500, key="inner", leaf="leaf")
        res = format_mcp_result([{"type": "text", "text": deep_data}])
        assert isinstance(res, str)
        assert "max depth exceeded" in res


# ---------------------------------------------------------------------------
# 4. pentestagent/knowledge/rag.py :: RAGEngine._chunk_text
# ---------------------------------------------------------------------------


_fuzz_chunk_param = st.one_of(
    st.integers(min_value=-500, max_value=5000),
    st.floats(allow_nan=True, allow_infinity=True),
    st.none(),
    st.booleans(),
    st.text(max_size=10),
)


class TestFuzzRagChunkText:
    def _make_engine(self) -> RAGEngine:
        return object.__new__(RAGEngine)

    @staticmethod
    @pytest.mark.timeout(30)
    @settings(max_examples=50, deadline=None)
    @given(
        text=_fuzz_text,
        source=_fuzz_text,
        chunk_size=_fuzz_chunk_param,
        overlap=_fuzz_chunk_param,
    )
    def test_fuzz_chunk_text_terminates_cleanly(
        text: str, source: str, chunk_size: Any, overlap: Any
    ):
        engine = object.__new__(RAGEngine)
        docs = engine._chunk_text(
            text, source, chunk_size=chunk_size, overlap=overlap
        )
        assert isinstance(docs, list)
        for doc in docs:
            assert isinstance(doc, Document)
            assert isinstance(doc.content, str)
            assert doc.content.strip() == doc.content
            assert len(doc.content) > 0

    @pytest.mark.timeout(30)
    @pytest.mark.parametrize(
        "chunk_size,overlap",
        [
            (float("inf"), 10),
            (float("-inf"), 10),
            (float("nan"), 10),
            (100, float("inf")),
            (100, float("-inf")),
            (100, float("nan")),
            (True, False),
            (False, True),
        ],
    )
    def test_special_float_and_bool_params_do_not_crash(
        self, chunk_size: Any, overlap: Any
    ):
        engine = self._make_engine()
        docs = engine._chunk_text(
            "paragraph one\n\nparagraph two",
            r"C:\knowledge\doc.md",
            chunk_size=chunk_size,
            overlap=overlap,
        )
        assert isinstance(docs, list)
        assert len(docs) >= 1

    @pytest.mark.timeout(30)
    @pytest.mark.parametrize("bad_text", [None, 123, [], {}])
    def test_non_string_text_returns_empty(self, bad_text: Any):
        engine = self._make_engine()
        assert engine._chunk_text(bad_text, "src.txt") == []


# ---------------------------------------------------------------------------
# 5. pentestagent/interface/conversation_store.py :: conv_id validation
# ---------------------------------------------------------------------------


def _is_expected_safe_conv_id(conv_id: str) -> bool:
    return (
        isinstance(conv_id, str)
        and bool(_STRICT_CONV_ID_RE.match(conv_id))
        and conv_id.upper() not in _WINDOWS_RESERVED_SET
    )


class TestFuzzConversationIdValidation:
    @staticmethod
    @pytest.mark.timeout(30)
    @settings(max_examples=50, deadline=None)
    @given(conv_id=_fuzz_text)
    def test_fuzz_conv_id_validation_blocks_unsafe_ids(
        tmp_path_factory: pytest.TempPathFactory, conv_id: str
    ):
        root = tmp_path_factory.mktemp("conv_fuzz")
        outside = root / "outside.json"
        outside.write_text(
            json.dumps({"messages": [{"role": "user", "content": "SECRET"}]}),
            encoding="utf-8",
        )
        conv_dir = root / "conversations"
        store = ConversationStore(conv_dir)

        path = store._safe_conv_path(conv_id)
        if not _is_expected_safe_conv_id(conv_id):
            assert path is None, f"Unsafe conv_id accepted: {conv_id!r} -> {path}"
            assert store.load(conv_id) == []
        else:
            assert path is not None
            assert path.resolve().is_relative_to(conv_dir.resolve())

    @pytest.mark.timeout(30)
    @pytest.mark.parametrize("evil_id", _WINDOWS_TRAVERSAL_SAMPLES)
    def test_windows_traversal_and_reserved_names_rejected(
        self, tmp_path: Path, evil_id: str
    ):
        outside = tmp_path / "outside.json"
        outside.write_text(
            json.dumps({"messages": [{"role": "user", "content": "SECRET"}]}),
            encoding="utf-8",
        )
        conv_dir = tmp_path / "conversations"
        store = ConversationStore(conv_dir)

        assert store._safe_conv_path(evil_id) is None
        assert store.load(evil_id) == []

        saved_id = store.save(
            [AgentMessage(role="user", content="hello")], conv_id=evil_id
        )
        if saved_id is not None:
            assert saved_id != evil_id
            assert _is_expected_safe_conv_id(saved_id)

        assert "SECRET" in outside.read_text(encoding="utf-8")
        conv_resolved = conv_dir.resolve()
        for child in conv_dir.rglob("*"):
            assert child.resolve().is_relative_to(conv_resolved)
