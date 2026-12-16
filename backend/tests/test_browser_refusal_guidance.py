"""P2: agents wasted turns installing Playwright after the browser tool refused (sandbox mode) or was unavailable;
both messages now say not to install it and what to use instead."""

from app import browser_tool, sandbox


def test_refusal_and_unavailable_messages_steer_to_http_request():
    for msg in (sandbox.BROWSER_REFUSAL, browser_tool.UNAVAILABLE):
        assert "Do NOT" in msg and "install" in msg and "http_request" in msg
