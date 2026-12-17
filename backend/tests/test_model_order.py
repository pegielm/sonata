"""A connection's first model is its default agent model: Test must not make a speech model the default."""

from app.main import order_models

GROQ = ["whisper-large-v3", "openai/gpt-oss-120b", "whisper-large-v3-turbo", "openai/gpt-oss-20b",
        "canopylabs/orpheus-v1-english", "meta-llama/llama-prompt-guard-2-86m", "qwen/qwen3.8-27b"]


def test_operator_listed_model_stays_the_default():
    out = order_models(["openai/gpt-oss-120b"], GROQ)
    assert out[0] == "openai/gpt-oss-120b" and sorted(out) == sorted(GROQ)


def test_without_a_listed_model_speech_and_guard_models_go_last():
    out = order_models([], GROQ)
    assert out[:3] == ["openai/gpt-oss-120b", "openai/gpt-oss-20b", "qwen/qwen3.8-27b"]
    assert set(out[3:]) == {"whisper-large-v3", "whisper-large-v3-turbo", "canopylabs/orpheus-v1-english",
                            "meta-llama/llama-prompt-guard-2-86m"}


def test_a_listed_model_the_provider_dropped_is_not_kept():
    assert "gone-model" not in order_models(["gone-model"], GROQ)


def test_openrouter_output_modalities_mark_non_chat_models():
    from app.provider_models import parse_models

    rows = parse_models({"data": [
        {"id": "google/lyria-4", "architecture": {"output_modalities": ["audio"]}},
        {"id": "x/image-model", "architecture": {"modality": "text->image"}},
        {"id": "nvidia/nemotron-3-ultra-550b-a55b:free", "architecture": {"output_modalities": ["text"]}},
        {"id": "plain-model"},
    ]})
    tout = {r["id"]: r.get("text_output") for r in rows}
    assert tout == {"google/lyria-4": False, "x/image-model": False,
                    "nvidia/nemotron-3-ultra-550b-a55b:free": True, "plain-model": None}
    non_chat = {i for i, v in tout.items() if v is False}
    out = order_models([], list(tout), non_chat)
    assert out[0] == "nvidia/nemotron-3-ultra-550b-a55b:free"
    assert out[-2:] == ["google/lyria-4", "x/image-model"]
