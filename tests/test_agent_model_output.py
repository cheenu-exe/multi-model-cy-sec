import json
import sys
from types import SimpleNamespace

import pytest

from app.agents.base import Advice, _parse_model_output
from app.config import get_settings
from app.models import provider


class ReconOutput(Advice):
    surface_notes: str


def test_parse_json_object():
    raw = json.dumps({"summary": "Reviewed DNS evidence.", "surface_notes": "One authorized hostname."})
    assert _parse_model_output(raw, ReconOutput)["surface_notes"] == "One authorized hostname."


def test_parse_markdown_fenced_json():
    raw = ' ```json\n{"summary":"Reviewed.","surface_notes":"No additional evidence."}\n``` '
    assert _parse_model_output(raw, ReconOutput)["summary"] == "Reviewed."


def test_parse_json_after_short_preamble():
    raw = 'Result follows:\n{"summary":"Reviewed.","surface_notes":"Evidence only."}'
    assert _parse_model_output(raw, ReconOutput)["surface_notes"] == "Evidence only."


@pytest.mark.parametrize("metadata", [
    {"type": "object"},
    {"additionalProperties": False},
    {"title": "ReconAdvice"},
    {"properties": {"summary": {"type": "string"}}},
])
def test_strips_echoed_schema_metadata_from_complete_output(metadata):
    value = {
        "summary": "Reviewed.",
        "surface_notes": "Evidence only.",
        **metadata,
    }
    assert _parse_model_output(json.dumps(value), ReconOutput)["surface_notes"] == "Evidence only."


def test_still_rejects_other_unexpected_fields_with_type_marker():
    raw = json.dumps({
        "type": "object",
        "summary": "Reviewed.",
        "surface_notes": "Evidence only.",
        "unexpected": "must remain rejected",
    })
    with pytest.raises(provider.ProviderError, match="unexpected"):
        _parse_model_output(raw, ReconOutput)


@pytest.mark.parametrize("raw", [
    "",
    "not JSON",
    '{"summary": "missing required field"}',
    '{"summary":"ok","surface_notes":"ok","unexpected":"rejected"}',
    '[{"summary":"not an object"}]',
])
def test_reject_invalid_or_schema_drifting_output(raw):
    with pytest.raises(provider.ProviderError):
        _parse_model_output(raw, ReconOutput)


def test_generate_text_uses_plain_chat_completion(configure, monkeypatch):
    configure(
        MODEL_PROVIDER="openrouter",
        OPENROUTER_API_KEY="test-key-not-real",
        RECON_PROVIDER="openrouter",
        RECON_MODEL="openrouter/nvidia/nemotron-3.5-lightning:free",
    )
    calls = []

    def completion(**kwargs):
        calls.append(kwargs)
        return {
            "model": "nvidia/nemotron-3.5-lightning",
            "choices": [{"message": {"content": '{"summary":"ok","surface_notes":"bounded output"}'}}],
        }

    fake_litellm = SimpleNamespace(
        completion=completion,
        suppress_debug_info=False,
        turn_off_message_logging=False,
    )
    monkeypatch.setitem(sys.modules, "litellm", fake_litellm)
    profile = get_settings().profiles["recon"]
    text = provider.generate_text(profile, "system instructions", "assessment task")

    assert '"surface_notes":"bounded output"' in text
    assert len(calls) == 1
    assert calls[0]["model"] == "openrouter/nvidia/nemotron-3.5-lightning:free"
    assert calls[0]["api_base"] == "https://openrouter.ai/api/v1"
    assert calls[0]["api_key"] == "test-key-not-real"
    assert calls[0]["num_retries"] == 0
    assert calls[0]["reasoning"] == {"enabled": False}
    assert calls[0]["extra_body"] == {"models": ["openrouter/free"]}
    assert calls[0]["messages"][0]["role"] == "system"
    assert provider.last_used_model(profile) == "nvidia/nemotron-3.5-lightning"


def test_generate_text_rejects_empty_content(configure, monkeypatch):
    configure(
        MODEL_PROVIDER="openrouter",
        OPENROUTER_API_KEY="test-key-not-real",
        RECON_PROVIDER="openrouter",
        RECON_MODEL="openrouter/nvidia/nemotron-3.5-lightning:free",
    )
    fake_litellm = SimpleNamespace(
        completion=lambda **kwargs: {"choices": [{"message": {"content": ""}}]},
        suppress_debug_info=False,
        turn_off_message_logging=False,
    )
    monkeypatch.setitem(sys.modules, "litellm", fake_litellm)
    with pytest.raises(provider.ProviderError, match="empty text response"):
        provider.generate_text(get_settings().profiles["recon"], "system instructions", "assessment task")



def test_run_agent_uses_validated_text_output(configure, monkeypatch):
    from app.agents.base import run_agent
    from app.agents.recon_agent import SPEC
    from app.database import models
    from app.models.schemas import ReviewData

    configure(
        MODEL_PROVIDER="openrouter",
        OPENROUTER_API_KEY="test-key-not-real",
        RECON_PROVIDER="openrouter",
        RECON_MODEL="openrouter/nvidia/nemotron-3.5-lightning:free",
    )
    monkeypatch.setattr(
        provider,
        "generate_text",
        lambda profile, system_prompt, task: (
            '{"summary":"Reviewed recorded DNS observations.",'
            '"surface_notes":"One authorized hostname was present."}'
        ),
    )
    monkeypatch.setattr(models, "record_model_usage", lambda *args, **kwargs: None)

    stage = run_agent(SPEC, ReviewData())
    assert stage.status == "completed"
    assert stage.output["surface_notes"] == "One authorized hostname was present."
    assert stage.output["summary"] == "Reviewed recorded DNS observations."
