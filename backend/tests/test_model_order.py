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
