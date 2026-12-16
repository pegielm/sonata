"""P2: after sonata stops / interrupts a Claude agent (budget, operator, pause) the SDK logged "Fatal error in message
reader: Command failed with exit code 1" at ERROR level and the session ended as an error. It is the expected end."""

from __future__ import annotations

import logging

from app import live_agents


def test_sdk_line_is_demoted_only_after_an_expected_stop(caplog, monkeypatch):
    lg = logging.getLogger("claude_agent_sdk._internal.query")
    monkeypatch.setattr(live_agents, "_EXPECTED_EXIT_UNTIL", 0.0)
    with caplog.at_level(logging.INFO, logger="claude_agent_sdk._internal.query"):
        lg.error("Fatal error in message reader: Command failed with exit code 1")
        assert any(r.levelno == logging.ERROR for r in caplog.records)  # unexpected: still an error
        caplog.clear()
        live_agents.expect_cli_exit()
        lg.error("Fatal error in message reader: Command failed with exit code 1")
        assert not [r for r in caplog.records if r.levelno >= logging.ERROR]
        lg.error("Fatal error in message reader: some other failure")  # unrelated errors are untouched
        assert any(r.levelno == logging.ERROR for r in caplog.records)


def test_expected_exit_classification(monkeypatch):
    monkeypatch.setattr(live_agents, "_EXPECTED_EXIT_UNTIL", 0.0)
    assert not live_agents.is_expected_exit_error("Command failed with exit code 1")
    live_agents.expect_cli_exit()
    assert live_agents.is_expected_exit_error("Command failed with exit code 1 (exit code: 1)")
    assert not live_agents.is_expected_exit_error("rate limit exceeded")
